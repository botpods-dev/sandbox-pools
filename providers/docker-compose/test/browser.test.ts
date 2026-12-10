import assert from "node:assert/strict";
import http from "node:http";
import { afterEach, beforeEach, describe, it } from "node:test";
import type { PoolOp, PoolOpArgs } from "@botpods-dev/sandbox-pool-protocol";
import { DriverError, type OpOutput } from "@botpods-dev/sandbox-pool-agent";
import { DockerClient } from "../src/docker-api";
import { DockerDriver, type RegistrySyncEntry } from "../src/docker-driver";
import { loadBrowserSeccomp } from "../src/orchestrator";
import { DEFAULT_INSTANCE_TYPES, loadOrchestratorConfig, type DriverConfig } from "../src/config";
import { proxyHostPort, sanitizeTabs } from "../src/browser-sandbox";
import { FakeDocker } from "./fake-docker";

const SECCOMP = JSON.stringify({ defaultAction: "SCMP_ACT_ERRNO", syscalls: [] });

/** The action service as the connector sees it: bearer-token auth, protocol v1 JSON on POST /v1. */
class FakeService {
  server = http.createServer((req, res) => void this.handle(req, res));
  port = 0;
  requests: Array<{ method: string; url: string; auth: string | undefined; body: any }> = [];
  tokenFor: () => string | undefined = () => undefined;
  tabsOnFreeze: string[] = ["https://kept.example/", "chrome://settings", "about:blank"];
  frozen = 0;
  async start(): Promise<void> {
    await new Promise<void>((r) => this.server.listen(0, "127.0.0.1", r));
    this.port = (this.server.address() as any).port;
  }
  async stop(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise<void>((r) => this.server.close(() => r()));
  }
  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const text = Buffer.concat(chunks).toString("utf8");
    let body: any = null;
    try { body = JSON.parse(text); } catch { /* not json */ }
    this.requests.push({ method: req.method ?? "", url: req.url ?? "", auth: req.headers.authorization, body });
    const expected = this.tokenFor();
    if (!expected || req.headers.authorization !== `Bearer ${expected}`) return void res.writeHead(401).end('{"ok":false}');
    if (req.method !== "POST" || req.url !== "/v1") return void res.writeHead(404).end('{"ok":false}');
    if (body?.op === "profile_freeze") { this.frozen++; return void res.writeHead(200).end(JSON.stringify({ ok: true, tabs: this.tabsOnFreeze, browserVersion: "1" })); }
    res.writeHead(200, { "content-type": "application/json", "x-internal": "drop-me" });
    res.write('{"ok":true,');
    res.end('"url":"https://example.com/"}');
  }
}

const baseConfig = (over: Partial<DriverConfig> = {}): DriverConfig => ({
  poolId: "sbp_0123456789abcdef",
  image: "sandbox-pool:test",
  browserImage: "sandbox-pool-browser:test",
  browserSeccomp: SECCOMP,
  sandboxNetwork: "sandbox-pool-sandbox",
  caVolume: "sandbox-pool-ca",
  maxSandboxes: 3,
  proxyUrl: "http://egress-sandbox:3128",
  instances: DEFAULT_INSTANCE_TYPES,
  defaultInstance: "basic",
  defaultBrowserInstance: "standard-1",
  tmpfsMb: 256,
  stopTimeoutSeconds: 1,
  ...over,
});

const ensureArgs = (key: string, over: Partial<PoolOpArgs["sandbox.ensure"]> = {}): PoolOpArgs["sandbox.ensure"] => ({
  resource: "browser", key, persistence: "pool-volume", inactivityMs: 60_000, ...over,
});

const b64 = (v: unknown) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64");

describe("docker driver: browser sandboxes", () => {
  let fake: FakeDocker;
  let service: FakeService;
  let driver: DockerDriver;
  let clock = 1_000_000;
  let registry: RegistrySyncEntry[] = [];
  const ctrl = new AbortController();

  const mk = (cfg: DriverConfig = baseConfig({ browserServicePort: service.port })) =>
    new DockerDriver({
      docker: new DockerClient(fake.url),
      config: cfg,
      registry: { sync: async (e) => { registry = e; } },
      now: () => clock,
      sweepMs: 0,
    });
  const call = async <O extends PoolOp>(op: O, args: PoolOpArgs[O], d = driver): Promise<OpOutput<O>> => d.invoke(op, args, { signal: ctrl.signal });
  const fail = async (p: Promise<unknown>, code: string) => {
    await assert.rejects(p, (e: unknown) => e instanceof DriverError && e.code === code, `expected ${code}`);
  };
  const tokenOf = (key: string) => fake.browser(key)!.spec.Env.find((e: string) => e.startsWith("BROWSER_SERVICE_TOKEN="))!.split("=")[1] as string;
  const fetchOp = async (key: string, body: unknown, over: Partial<PoolOpArgs["port.fetch"]> = {}) => {
    const out = await call("port.fetch", { resource: "browser", key, port: service.port, method: "POST", path: "/v1", headers: [["content-type", "application/json"]], body: b64(body), ...over });
    let text = "";
    for await (const c of out.body!) text += Buffer.from(c).toString();
    return { result: out.result, text };
  };

  beforeEach(async () => {
    fake = new FakeDocker();
    await fake.start();
    service = new FakeService();
    await service.start();
    // every container's IP is loopback so the driver reaches the fake service; the token is the container's own env
    fake.ipOverride.set("sbx-br-b1", "127.0.0.1");
    fake.ipOverride.set("sbx-br-b2", "127.0.0.1");
    fake.ipOverride.set("sbx-br-shared", "127.0.0.1");
    fake.ipOverride.set("sbx-ws-shared", "127.0.0.2");
    service.tokenFor = () => {
      const c = fake.browser("b1") ?? fake.browser("b2") ?? fake.browser("shared");
      return c?.spec.Env.find((e: string) => e.startsWith("BROWSER_SERVICE_TOKEN="))?.split("=")[1];
    };
    clock = 1_000_000;
    registry = [];
    driver = mk();
    await driver.start();
  });
  afterEach(async () => {
    await driver.stop();
    await service.stop();
    await fake.stop();
  });

  it("advertises the browser capability only when a browser image is configured", () => {
    assert.deepEqual(driver.capabilities, ["workspace", "browser"]);
    assert.deepEqual(mk(baseConfig({ browserImage: undefined })).capabilities, ["workspace"]);
  });

  it("advertises mcp only when the pool enables it; with mcp off an mcp ensure is invalid_args", async () => {
    assert.equal((driver.capabilities as string[]).includes("mcp"), false, "the driver config has to turn mcp on");
    const launch = { command: "npx", args: [], env: {} };
    await fail(call("sandbox.ensure", ensureArgs("m1", { resource: "mcp", persistence: "none", launch }), driver), "invalid_args");
    assert.deepEqual(mk(baseConfig({ mcpEnabled: true })).capabilities, ["workspace", "browser", "mcp"]);
    const off = mk(baseConfig({ mcpEnabled: false }));
    await fail(call("sandbox.ensure", ensureArgs("m1", { resource: "mcp", persistence: "none", launch }), off), "invalid_args");
  });

  it("a browser or workspace ensure that carries a launch spec is invalid_args", async () => {
    const launch = { command: "npx", args: [], env: {} };
    await fail(call("sandbox.ensure", ensureArgs("b1", { launch })), "invalid_args");
    await fail(call("sandbox.ensure", { resource: "workspace", key: "w1", persistence: "pool-volume", inactivityMs: 60_000, launch }), "invalid_args");
  });

  it("without a browser image a browser ensure is invalid_args", async () => {
    const d = mk(baseConfig({ browserImage: undefined }));
    await d.start();
    await fail(call("sandbox.ensure", ensureArgs("b1"), d), "invalid_args");
  });

  it("the container spec: unprivileged, read-only, no capabilities, sandbox network only, volume br-<key>, the one seccomp relaxation", async () => {
    const spec = driver.buildBrowserSpec(ensureArgs("b1"), "a".repeat(64));
    const hc = spec.HostConfig as any;
    assert.equal(spec.Image, "sandbox-pool-browser:test");
    assert.equal(spec.User, "1000:1000");
    assert.equal(hc.NetworkMode, "sandbox-pool-sandbox");
    assert.deepEqual(hc.Binds, ["br-b1:/profile", "sandbox-pool-ca:/etc/pool-ca:ro"]);
    assert.equal(hc.ReadonlyRootfs, true);
    assert.deepEqual(hc.CapDrop, ["ALL"]);
    assert.deepEqual(hc.CapAdd, []);
    assert.equal(hc.Privileged, false);
    assert.deepEqual(hc.SecurityOpt, ["no-new-privileges:true", `seccomp=${SECCOMP}`]);
    assert.equal(hc.Init, true);
    assert.equal(hc.Memory, 4096 * 1024 * 1024, "defaults to the standard-1 class like the default browser instance");
    assert.ok(hc.PidsLimit >= 512);
    assert.ok(hc.Tmpfs["/etc/browser-ca"] && hc.Tmpfs["/etc/chromium/policies/managed"], "CA and proxy policy live on tmpfs, owned by the browser user");
    for (const d of ["/etc/chromium/policies/managed", "/etc/opt/chrome/policies/managed", "/etc/opt/chrome_for_testing/policies/managed"]) assert.ok(hc.Tmpfs[d], `managed policy dir ${d} is a tmpfs`);
    assert.ok(!hc.Binds.some((b: string) => b.startsWith("/")), "no host paths");
    assert.deepEqual(spec.Labels, {
      "sandbox-pool.pool": "sbp_0123456789abcdef", "sandbox-pool.resource": "browser", "sandbox-pool.key": "b1",
      "sandbox-pool.session": "", "sandbox-pool.epoch": "", "sandbox-pool.persistence": "pool-volume", "sandbox-pool.inactivity-ms": "60000",
    });
    assert.ok(spec.Env!.includes("ROLE=browser") && spec.Env!.includes("BROWSER_PROFILE_DIR=/profile") && spec.Env!.includes("POOL_PROXY_SERVER=egress-sandbox:3128"));
    assert.ok(spec.Env!.some((e) => /^BROWSER_SERVICE_TOKEN=[0-9a-f]{64}$/.test(e)));
    assert.ok(!spec.Env!.some((e) => /^https?_proxy=/i.test(e)), "Chromium does not see proxy variables; the policy sets the proxy");
    assert.equal((driver.buildBrowserSpec(ensureArgs("b1", { instance: "lite" }), "t") as any).HostConfig.Memory, 256 * 1024 * 1024);
    await assert.rejects(async () => driver.buildBrowserSpec(ensureArgs("b1", { instance: "nope" }), "t"), /unknown instance type: nope/);
    assert.equal((mk(baseConfig({ runtime: "runsc" })).buildBrowserSpec(ensureArgs("b1"), "t") as any).HostConfig.Runtime, "runsc");
  });

  it("seccomp source: a profile file is loaded compactly, `unconfined` passes through, garbage is fatal", async () => {
    assert.equal(await loadBrowserSeccomp("unconfined"), "unconfined");
    const shipped = await loadBrowserSeccomp(new URL("../seccomp-browser.json", import.meta.url).pathname);
    const profile = JSON.parse(shipped);
    assert.equal(profile.defaultAction, "SCMP_ACT_ERRNO");
    assert.ok(shipped.includes("unshare") && !shipped.includes("\n"));
    const userns = profile.syscalls.find((s: any) => s.action === "SCMP_ACT_ALLOW" && s.names.includes("unshare"));
    assert.ok(userns && !userns.includes?.caps && !userns.args?.length, "userns syscalls are allowed unconditionally");
    assert.ok(userns.names.includes("chroot"), "Chromium's namespace sandbox chroots without a container capability");
    await assert.rejects(loadBrowserSeccomp("/nonexistent/profile.json"));
    assert.equal(loadOrchestratorConfig({ POOL_IMAGE: "x" } as any).driver.browserImage, undefined);
    assert.equal(loadOrchestratorConfig({ POOL_IMAGE: "x", POOL_BROWSER_IMAGE: "b" } as any).driver.browserImage, "b");
    assert.equal(loadOrchestratorConfig({ POOL_IMAGE: "x" } as any).browserSeccomp, "/opt/pool/seccomp-browser.json");
  });

  it("ensure creates volume br-<key> and a container, waits for the authenticated service, registers the IP as a browser", async () => {
    const out = await call("sandbox.ensure", ensureArgs("b1"));
    assert.equal(out.result.restored, "fresh");
    assert.ok(fake.volumes.has("br-b1"));
    assert.equal(fake.browser("b1")!.running, true);
    assert.equal(fake.container("b1"), undefined, "the workspace namespace is untouched");
    assert.ok(service.requests.some((r) => r.body?.op === "ping" && r.auth === `Bearer ${tokenOf("b1")}`), "ready = a ping with the launch token");
    assert.deepEqual(registry.map((e) => [e.resource, e.key, e.ip]), [["browser", "b1", "127.0.0.1"]]);
    assert.deepEqual(driver.sandboxes(), [{ resource: "browser", key: "b1", running: true }]);
    assert.equal(driver.capacity().active, 1);
    assert.equal((await call("sandbox.ensure", ensureArgs("b1"))).result.restored, "warm");
  });

  it("a workspace and a browser may share one key without sharing anything else; capacity counts both", async () => {
    fake.ipOverride.set("sbx-br-shared", "127.0.0.1");
    await call("sandbox.ensure", { resource: "workspace", key: "shared", persistence: "pool-volume", inactivityMs: 60_000 });
    await call("sandbox.ensure", ensureArgs("shared"));
    assert.ok(fake.volumes.has("ws-shared") && fake.volumes.has("br-shared"));
    assert.equal(driver.capacity().active, 2);
    await call("sandbox.ensure", ensureArgs("b2"));
    await fail(call("sandbox.ensure", ensureArgs("b1")), "pool_capacity");
    await call("volume.delete", { resource: "browser", key: "shared" });
    assert.ok(fake.volumes.has("ws-shared") && !fake.volumes.has("br-shared"), "erasing the browser key leaves the workspace");
    assert.equal(driver.capacity().active, 2);
  });

  it("port.fetch relays only POST /v1 and the connector alone supplies the credential", async () => {
    await call("sandbox.ensure", ensureArgs("b1"));
    service.requests.length = 0;
    const { result, text } = await fetchOp("b1", { v: 1, op: "goto", browser: "x", url: "https://example.com/" }, {
      headers: [["authorization", "Bearer attacker"], ["content-type", "application/json"], ["x-evil", "1"]],
    });
    assert.equal(result.status, 200);
    assert.equal(text, '{"ok":true,"url":"https://example.com/"}');
    assert.deepEqual((result as { headers: Array<[string, string]> }).headers.map(([k]) => k.toLowerCase()), ["content-type"], "service headers are not forwarded");
    assert.equal(service.requests[0]!.auth, `Bearer ${tokenOf("b1")}`);
    assert.equal(service.requests[0]!.body.op, "goto");
    // Everything else is refused before it reaches the service.
    await fail(fetchOp("b1", { op: "ping" }, { path: "/v1/profile-archive", method: "GET" }), "invalid_args");
    await fail(fetchOp("b1", { op: "ping" }, { path: "/v1/profile-restore" }), "invalid_args");
    await fail(fetchOp("b1", { op: "ping" }, { method: "GET" }), "invalid_args");
    await fail(fetchOp("b1", { op: "ping" }, { port: 22 }), "invalid_args");
    await fail(fetchOp("b1", "not json"), "invalid_args");
    await fail(fetchOp("b1", [1]), "invalid_args");
    await fail(fetchOp("b1", { op: "x", pad: "y".repeat(256 * 1024) }), "invalid_args");
    await fail(fetchOp("b1", { op: "ping" }, { body: undefined }), "invalid_args");
    await fail(fetchOp("nobrowser", { op: "ping" }), "sandbox_not_found");
    assert.equal(service.requests.length, 1, "refused requests never reached the service");
  });

  it("save = idle stop: the profile is frozen onto the volume first, tabs survive, the next start restores the volume", async () => {
    await call("sandbox.ensure", ensureArgs("b1"));
    await fetchOp("b1", { v: 1, op: "goto", browser: "x", url: "https://kept.example/" });
    clock += 61_000;
    await driver.sweep();
    assert.equal(service.frozen, 1, "profile_freeze before the stop");
    assert.equal(fake.browser("b1")!.running, false);
    assert.ok(fake.volumes.has("br-b1"), "the profile volume stays");
    assert.deepEqual(JSON.parse(fake.volumes.get("br-b1")!.files.get("/profile/.pool-tabs.json")!.toString()), ["https://kept.example/"], "web tabs only");
    assert.equal(driver.capacity().active, 0);
    assert.deepEqual(registry, []);

    const again = await call("sandbox.ensure", ensureArgs("b1"));
    assert.equal(again.result.restored, "volume");
    service.requests.length = 0;
    await fetchOp("b1", { v: 1, op: "session_create", browser: "gen-2" });
    assert.deepEqual(service.requests[0]!.body.tabs, ["https://kept.example/"], "the tabs frozen at the stop are reopened");
    await fetchOp("b1", { v: 1, op: "session_create", browser: "gen-3" });
    assert.equal(service.requests[1]!.body.tabs, undefined, "consumed once");
    await fetchOp("b1", { v: 1, op: "session_create", browser: "gen-4", tabs: ["https://own.example/"] });
    assert.deepEqual(service.requests[2]!.body.tabs, ["https://own.example/"], "a caller's own tabs win");
  });

  it("an explicit stop freezes too; a failing freeze never blocks the stop", async () => {
    await call("sandbox.ensure", ensureArgs("b1"));
    service.tokenFor = () => "wrong"; // freeze is refused (401)
    assert.deepEqual((await call("sandbox.stop", { resource: "browser", key: "b1" })).result, { stopped: true });
    assert.equal(fake.browser("b1")!.running, false);
  });

  it("persistence none: idle destroys the container and the volume, nothing is restored", async () => {
    await call("sandbox.ensure", ensureArgs("b1", { persistence: "none" }));
    clock += 61_000;
    await driver.sweep();
    assert.equal(fake.browser("b1"), undefined);
    assert.equal(fake.volumes.has("br-b1"), false);
    assert.equal(service.frozen, 0, "nothing to save for an ephemeral browser");
    assert.equal((await call("sandbox.ensure", ensureArgs("b1", { persistence: "none" }))).result.restored, "fresh");
    await call("sandbox.destroy", { resource: "browser", key: "b1" });
    assert.equal(fake.volumes.has("br-b1"), false);
  });

  it("actions extend the idle window, liveness checks do not", async () => {
    await call("sandbox.ensure", ensureArgs("b1"));
    clock += 50_000;
    await fetchOp("b1", { v: 1, op: "ping" });
    clock += 20_000;
    await driver.sweep();
    assert.equal(fake.browser("b1")!.running, false, "a ping is not browser activity");
    await call("sandbox.ensure", ensureArgs("b1"));
    clock += 50_000;
    await fetchOp("b1", { v: 1, op: "goto", browser: "x", url: "https://a.example/" });
    clock += 20_000;
    await driver.sweep();
    assert.equal(fake.browser("b1")!.running, true);
  });

  it("volume.delete (the erase that must survive an offline pool) removes the container and br-<key> and is idempotent", async () => {
    await call("sandbox.ensure", ensureArgs("b1"));
    assert.deepEqual((await call("volume.delete", { resource: "browser", key: "b1" })).result, { deleted: true });
    assert.equal(fake.browser("b1"), undefined);
    assert.equal(fake.volumes.has("br-b1"), false);
    assert.deepEqual((await call("volume.delete", { resource: "browser", key: "b1" })).result, { deleted: false });
    assert.equal(driver.capacity().active, 0);
  });

  it("attach fences by epoch and the registry entry carries the attached session and epoch", async () => {
    await call("sandbox.ensure", ensureArgs("b1"));
    await call("sandbox.attach", { resource: "browser", key: "b1", sessionId: "ses_1", epoch: 2 });
    assert.deepEqual(registry[0], { ip: "127.0.0.1", resource: "browser", key: "b1", sessionId: "ses_1", epoch: 2 });
    await call("sandbox.attach", { resource: "browser", key: "b1", sessionId: "ses_1", epoch: 1 }); // stale: no-op
    assert.equal(registry[0]!.epoch, 2);
    assert.deepEqual((await call("sandbox.detach", { resource: "browser", key: "b1", sessionId: "ses_1", epoch: 1 })).result, { detached: false, stale: true, killed: 0 });
    assert.deepEqual((await call("sandbox.detach", { resource: "browser", key: "b1", sessionId: "ses_1", epoch: 2 })).result, { detached: true, stale: false, killed: 0 });
    assert.equal(registry[0]!.sessionId, undefined);
    await fail(call("sandbox.attach", { resource: "browser", key: "b1", sessionId: "bad id", epoch: 1 }), "invalid_args");
  });

  it("an orchestrator restart adopts running browsers (token from the container) and keeps relaying", async () => {
    await call("sandbox.ensure", ensureArgs("b1"));
    const restarted = mk();
    await restarted.start();
    assert.deepEqual(restarted.sandboxes(), [{ resource: "browser", key: "b1", running: true }]);
    assert.equal((await restarted.invoke("sandbox.ensure", ensureArgs("b1"), { signal: ctrl.signal })).result.restored, "warm");
    service.requests.length = 0;
    const out = await restarted.invoke("port.fetch", { resource: "browser", key: "b1", port: service.port, method: "POST", path: "/v1", headers: [], body: b64({ v: 1, op: "title", browser: "x" }) }, { signal: ctrl.signal });
    assert.equal(out.result.status, 200);
    for await (const _ of out.body!) { /* drain */ }
    assert.equal(service.requests[0]!.auth, `Bearer ${tokenOf("b1")}`);
    await restarted.stop();
  });

  it("start failures: restore_failed when the volume existed and the slot is freed", async () => {
    await call("sandbox.ensure", ensureArgs("b1"));
    await call("sandbox.stop", { resource: "browser", key: "b1" });
    fake.failStart = true;
    await fail(call("sandbox.ensure", ensureArgs("b1")), "restore_failed");
    assert.equal(driver.capacity().active, 0);
  });

  it("helpers: proxy host:port and tab sanitising", () => {
    assert.equal(proxyHostPort("http://egress-sandbox:3128"), "egress-sandbox:3128");
    assert.equal(proxyHostPort("http://proxy.local"), "proxy.local:80");
    assert.deepEqual(sanitizeTabs(["https://a/", "chrome://x", "file:///etc/passwd", 5, "http://b/"]), ["https://a/", "http://b/"]);
    assert.equal(sanitizeTabs(Array.from({ length: 50 }, (_, i) => `https://t${i}/`)).length, 20);
    assert.deepEqual(sanitizeTabs("nope"), []);
  });
});
