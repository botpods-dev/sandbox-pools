import assert from "node:assert/strict";
import http from "node:http";
import { afterEach, beforeEach, describe, it } from "node:test";
import type { McpLaunchSpec, PoolOp, PoolOpArgs } from "@botpods-dev/sandbox-pool-protocol";
import { DriverError, IpRegistry, createRegistryApi, listen, type OpOutput } from "@botpods-dev/sandbox-pool-agent";
import { DockerClient } from "../src/docker-api";
import { DockerDriver, type RegistrySyncEntry } from "../src/docker-driver";
import { DEFAULT_INSTANCE_TYPES, loadOrchestratorConfig, type DriverConfig } from "../src/config";
import { launchHash, parseLaunch } from "../src/mcp-sandbox";
import { FakeDocker } from "./fake-docker";

describe("egress registry: mcp entries", () => {
  it("accepts mcp entries (full replace and single PUT) and still refuses unknown resources", async () => {
    const registry = new IpRegistry();
    const server = createRegistryApi(registry);
    const addr = await listen(server, { host: "127.0.0.1", port: 0 });
    const url = (p: string) => `http://127.0.0.1:${addr.port}${p}`;
    const put = (p: string, body: unknown) => fetch(url(p), { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    try {
      assert.equal((await put("/v1/registry", { entries: [{ ip: "10.0.0.5", resource: "mcp", key: "m1", sessionId: "ses_1", epoch: 3 }] })).status, 200);
      assert.equal(registry.get("10.0.0.5")?.resource, "mcp");
      assert.equal(registry.get("10.0.0.5")?.epoch, 3);
      assert.equal((await put("/v1/registry/10.0.0.6", { resource: "mcp", key: "m2" })).status, 200);
      assert.equal(registry.get("10.0.0.6")?.resource, "mcp");
      assert.equal((await put("/v1/registry/10.0.0.7", { resource: "other", key: "m3" })).status, 400);
      assert.equal((await put("/v1/registry", { entries: [{ ip: "10.0.0.8", resource: "other", key: "m4" }] })).status, 400);
      assert.equal(registry.get("10.0.0.7"), undefined);
    } finally {
      server.close();
      server.closeAllConnections();
    }
  });
});

const PH = (c: string) => `ph_${c.repeat(32)}`;

interface Seen {
  method: string;
  url: string;
  auth: string | undefined;
  headers: http.IncomingHttpHeaders;
  body: string;
}

/** The launcher as the connector sees it: GET /ready, POST /start {token,...}, then bearer-protected /mcp. */
class FakeLauncher {
  server = http.createServer((req, res) => void this.handle(req, res));
  port = 0;
  readyFailures = 0;
  startStatus = 200;
  events: string[] = [];
  starts: Array<{ token: string; command: string; args: string[]; env: Record<string, string> }> = [];
  mcp: Seen[] = [];
  startAuths: Array<string | undefined> = [];
  token: string | undefined;
  gate: Promise<void> = Promise.resolve();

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
    const url = req.url ?? "";
    if (req.method === "GET" && url === "/ready") {
      this.events.push("ready");
      if (this.readyFailures > 0) {
        this.readyFailures--;
        return void res.writeHead(503).end();
      }
      return void res.writeHead(200, { "content-type": "application/json" }).end('{"ready":true}');
    }
    if (req.method === "POST" && url === "/start") {
      this.events.push("start");
      if (this.startStatus !== 200) return void res.writeHead(this.startStatus).end("local MCP startup failed");
      const body = JSON.parse(text);
      this.startAuths.push(req.headers.authorization);
      if (req.headers.authorization !== `Bearer ${body.token}`) return void res.writeHead(401).end("unauthorized");
      this.starts.push(body);
      this.token = body.token;
      return void res.writeHead(200, { "content-type": "application/json" }).end('{"started":true}');
    }
    if (url.split("?")[0] === "/mcp") {
      this.mcp.push({ method: req.method ?? "", url, auth: req.headers.authorization, headers: req.headers, body: text });
      if (!this.token || req.headers.authorization !== `Bearer ${this.token}`) return void res.writeHead(401).end("unauthorized");
      if (url.includes("stream=1")) {
        res.writeHead(200, { "content-type": "text/event-stream", "mcp-session-id": "s1" });
        res.write("data: one\n\n");
        await this.gate;
        return void res.end("data: two\n\n");
      }
      return void res.writeHead(200, { "content-type": "application/json", "mcp-session-id": "s1", "x-upstream": "1" }).end('{"jsonrpc":"2.0","id":1,"result":{}}');
    }
    res.writeHead(404).end();
  }
}

const baseConfig = (over: Partial<DriverConfig> = {}): DriverConfig => ({
  poolId: "sbp_0123456789abcdef",
  image: "sandbox-pool:test",
  sandboxNetwork: "sandbox-pool-sandbox",
  caVolume: "sandbox-pool-ca",
  maxSandboxes: 3,
  proxyUrl: "http://egress-sandbox:3128",
  instances: DEFAULT_INSTANCE_TYPES,
  defaultInstance: "basic",
  defaultBrowserInstance: "standard-1",
  mcpEnabled: true,
  tmpfsMb: 256,
  stopTimeoutSeconds: 1,
  mcpReadyTimeoutMs: 500,
  ...over,
});

const launchA: McpLaunchSpec = { command: "npx", args: ["-y", "some-mcp-server"], env: { API_KEY: PH("a"), OTHER: PH("b") } };

const ensureArgs = (key: string, over: Partial<PoolOpArgs["sandbox.ensure"]> = {}): PoolOpArgs["sandbox.ensure"] => ({
  resource: "mcp", key, persistence: "none", inactivityMs: 60_000, launch: launchA, ...over,
});

const b64 = (v: unknown) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64");

describe("docker driver: mcp sandboxes", () => {
  let fake: FakeDocker;
  let svc: FakeLauncher;
  let driver: DockerDriver;
  let clock = 1_000_000;
  let registry: RegistrySyncEntry[] = [];
  const ctrl = new AbortController();

  const mk = (over: Partial<DriverConfig> = {}) =>
    new DockerDriver({
      docker: new DockerClient(fake.url),
      config: baseConfig({ mcpServicePort: svc.port, ...over }),
      registry: { sync: async (e) => { registry = e; } },
      now: () => clock,
      sweepMs: 0,
    });
  const call = async <O extends PoolOp>(op: O, args: PoolOpArgs[O], d = driver): Promise<OpOutput<O>> => d.invoke(op, args, { signal: ctrl.signal });
  const fail = async (p: Promise<unknown>, code: string) => {
    await assert.rejects(p, (e: unknown) => e instanceof DriverError && e.code === code, `expected ${code}`);
  };
  const fetchOp = async (key: string, over: Partial<PoolOpArgs["port.fetch"]> = {}) => {
    const out = await call("port.fetch", {
      resource: "mcp", key, port: svc.port, method: "POST", path: "/mcp", headers: [["content-type", "application/json"]],
      body: b64({ jsonrpc: "2.0", id: 1, method: "tools/list" }), ...over,
    });
    let text = "";
    for await (const c of out.body!) text += Buffer.from(c).toString();
    return { result: out.result as { status: number; headers: Array<[string, string]> }, text };
  };

  beforeEach(async () => {
    fake = new FakeDocker();
    await fake.start();
    svc = new FakeLauncher();
    await svc.start();
    // the launcher is reached on loopback, whatever the fake container's address would be
    for (const k of ["m1", "m2", "m3"]) fake.ipOverride.set(`sbx-mcp-${k}`, "127.0.0.1");
    clock = 1_000_000;
    registry = [];
    driver = mk();
    await driver.start();
  });
  afterEach(async () => {
    await driver.stop();
    await svc.stop();
    await fake.stop();
  });

  // ---------- configuration and capability ----------

  it("is advertised after workspace and browser when enabled, absent when disabled", () => {
    assert.deepEqual(driver.capabilities, ["workspace", "mcp"]);
    assert.deepEqual(mk({ browserImage: "b:test" }).capabilities, ["workspace", "browser", "mcp"]);
    assert.deepEqual(mk({ mcpEnabled: false }).capabilities, ["workspace"]);
  });

  it("configuration: POOL_MCP defaults on and off/0/false disable it; POOL_DEFAULT_MCP_INSTANCE falls back and is validated", () => {
    const env = (e: Record<string, string>) => loadOrchestratorConfig({ POOL_IMAGE: "x", ...e } as any).driver;
    assert.equal(env({}).mcpEnabled, true);
    for (const v of ["off", "0", "false", "OFF"]) assert.equal(env({ POOL_MCP: v }).mcpEnabled, false, v);
    assert.equal(env({ POOL_MCP: "on" }).mcpEnabled, true);
    assert.equal(env({}).defaultMcpInstance, "basic");
    assert.equal(env({ POOL_DEFAULT_INSTANCE: "lite" }).defaultMcpInstance, "lite");
    assert.equal(env({ POOL_DEFAULT_INSTANCE: "lite", POOL_DEFAULT_MCP_INSTANCE: "standard-1" }).defaultMcpInstance, "standard-1");
    assert.throws(() => env({ POOL_DEFAULT_MCP_INSTANCE: "nope" }), /POOL_DEFAULT_MCP_INSTANCE/);
  });

  it("with mcp off an mcp ensure is invalid_args and nothing is created", async () => {
    const off = mk({ mcpEnabled: false });
    await off.start();
    await fail(call("sandbox.ensure", ensureArgs("m1"), off), "invalid_args");
    assert.equal(fake.mcp("m1"), undefined);
  });

  // ---------- ensure validation ----------

  it("ensure validates the launch spec, persistence, key, inactivity and instance before creating anything", async () => {
    await fail(call("sandbox.ensure", ensureArgs("m1", { launch: undefined })), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("m1", { launch: { command: "npx", args: [], env: { API_KEY: "real-secret-value" } } })), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("m1", { launch: { command: "", args: [], env: {} } })), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("m1", { launch: { command: "npx", args: [1 as any], env: {} } })), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("m1", { persistence: "pool-volume" })), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("Bad_Key")), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("m1", { inactivityMs: 5 })), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("m1", { instance: "nope" })), "invalid_args");
    assert.equal(fake.mcp("m1"), undefined);
    assert.deepEqual(svc.events, []);
    assert.throws(() => parseLaunch(undefined), /launch is required/);
  });

  it("workspace and browser ensures reject a launch spec", async () => {
    await fail(call("sandbox.ensure", { resource: "workspace", key: "w1", persistence: "none", inactivityMs: 60_000, launch: launchA }), "invalid_args");
    const withBrowser = mk({ browserImage: "b:test", browserSeccomp: "unconfined" });
    await fail(call("sandbox.ensure", { resource: "browser", key: "b1", persistence: "none", inactivityMs: 60_000, launch: launchA }, withBrowser), "invalid_args");
  });

  // ---------- the container ----------

  it("the container spec: no volume, read-only, only the capabilities the launcher needs, sandbox network, proxy and CA, no secrets", () => {
    const hash = launchHash(launchA);
    const T = "c".repeat(64);
    const spec = driver.buildMcpSpec(ensureArgs("m1"), hash, T);
    const hc = spec.HostConfig as any;
    assert.equal(spec.Image, "sandbox-pool:test");
    assert.equal(spec.User, "0:0");
    assert.equal(spec.WorkingDir, "/workspace");
    assert.equal(hc.NetworkMode, "sandbox-pool-sandbox");
    assert.deepEqual(hc.Binds, ["sandbox-pool-ca:/etc/pool-ca:ro"], "no volume, only the CA");
    assert.equal(hc.ReadonlyRootfs, true);
    assert.deepEqual(hc.CapDrop, ["ALL"]);
    assert.deepEqual(hc.CapAdd, ["SETUID", "SETGID", "KILL"]);
    assert.equal(hc.Privileged, false);
    assert.deepEqual(hc.SecurityOpt, ["no-new-privileges:true"]);
    assert.equal(hc.Init, true);
    assert.equal(hc.Memory, 1024 * 1024 * 1024, "the pool default instance (basic)");
    assert.equal(hc.MemorySwap, hc.Memory);
    assert.equal(hc.NanoCpus, 250_000_000);
    assert.equal(hc.PidsLimit, 512);
    assert.ok(hc.Tmpfs["/tmp"].includes("size=256m") && hc.Tmpfs["/workspace"].includes("uid=1000"));
    // Package runners execute what they install under HOME; Docker's tmpfs default is noexec.
    assert.ok(hc.Tmpfs["/workspace"].split(",").includes("exec"), "HOME tmpfs must allow exec");
    assert.ok(!hc.Binds.some((b: string) => b.startsWith("/")), "no host paths");
    assert.deepEqual(spec.Labels, {
      "sandbox-pool.pool": "sbp_0123456789abcdef", "sandbox-pool.resource": "mcp", "sandbox-pool.key": "m1",
      "sandbox-pool.session": "", "sandbox-pool.epoch": "", "sandbox-pool.persistence": "none", "sandbox-pool.inactivity-ms": "60000",
      "sandbox-pool.launch-hash": hash,
    });
    assert.ok(spec.Env!.includes("ROLE=mcp") && spec.Env!.includes("HTTP_PROXY=http://egress-sandbox:3128") && spec.Env!.includes("https_proxy=http://egress-sandbox:3128"));
    assert.ok(spec.Env!.includes(`MCP_LAUNCH_TOKEN=${T}`), "the launch token is in the container Env");
    assert.ok(!spec.Env!.some((e) => e !== `MCP_LAUNCH_TOKEN=${T}` && /token|secret|ph_/i.test(e)) && !JSON.stringify(spec.Labels).includes("ph_"), "the launch env is not in the container metadata");
    assert.ok(!JSON.stringify(spec.Labels).includes(T) && spec.Cmd === undefined, "the token is not in labels or Cmd");
    assert.equal((driver.buildMcpSpec(ensureArgs("m1", { instance: "lite" }), hash, T) as any).HostConfig.Memory, 256 * 1024 * 1024);
    assert.equal((mk({ defaultMcpInstance: "standard-1" }).buildMcpSpec(ensureArgs("m1"), hash, T) as any).HostConfig.Memory, 4096 * 1024 * 1024);
    assert.equal((mk({ runtime: "runsc" }).buildMcpSpec(ensureArgs("m1"), hash, T) as any).HostConfig.Runtime, "runsc");
    assert.throws(() => driver.buildMcpSpec(ensureArgs("m1", { instance: "nope" }), hash, T), /unknown instance type: nope/);
  });

  it("ensure creates the container, registers it, polls /ready and then sends /start with a fresh token and the spec", async () => {
    svc.readyFailures = 2;
    const out = await call("sandbox.ensure", ensureArgs("m1"));
    assert.equal(out.result.restored, "fresh");
    assert.equal(fake.mcp("m1")!.running, true);
    assert.equal(fake.container("m1"), undefined, "the workspace namespace is untouched");
    assert.deepEqual(svc.events, ["ready", "ready", "ready", "start"], "ready is polled until it answers, then start, once");
    assert.equal(svc.starts.length, 1);
    const start = svc.starts[0]!;
    assert.match(start.token, /^[0-9a-f]{64}$/);
    assert.deepEqual({ command: start.command, args: start.args, env: start.env }, launchA);
    const spec = fake.mcp("m1")!.spec;
    assert.ok(spec.Env.includes(`MCP_LAUNCH_TOKEN=${start.token}`), "the container Env carries the same token the launcher is started with");
    assert.deepEqual(svc.startAuths, [`Bearer ${start.token}`], "/start is sent with the bearer");
    assert.ok(!JSON.stringify(spec.Labels).includes(start.token) && spec.Cmd === undefined, "the token is not in labels or Cmd");
    assert.ok(!JSON.stringify(out).includes(start.token), "nothing returned to the platform carries it");
    assert.deepEqual(registry.map((e) => [e.resource, e.key, e.ip]), [["mcp", "m1", "127.0.0.1"]]);
    assert.deepEqual(driver.sandboxes(), [{ resource: "mcp", key: "m1", running: true }]);
    assert.equal(driver.capacity().active, 1);
  });

  it("a launcher that never answers /ready fails the ensure, removes the container and frees the slot", async () => {
    svc.readyFailures = 10_000;
    await fail(call("sandbox.ensure", ensureArgs("m1")), "internal");
    assert.equal(fake.mcp("m1"), undefined);
    assert.equal(driver.capacity().active, 0);
    assert.deepEqual(registry, []);
    assert.equal(svc.starts.length, 0);
  });

  it("a server that fails to start fails the ensure with a DriverError and cleans up", async () => {
    svc.startStatus = 502;
    await fail(call("sandbox.ensure", ensureArgs("m1")), "internal");
    assert.equal(fake.mcp("m1"), undefined);
    assert.equal(driver.capacity().active, 0);
    assert.deepEqual(registry, []);
    svc.startStatus = 200;
    assert.equal((await call("sandbox.ensure", ensureArgs("m1"))).result.restored, "fresh", "the key is usable again");
  });

  it("a container that cannot be started fails the ensure and frees the slot", async () => {
    fake.failStart = true;
    await fail(call("sandbox.ensure", ensureArgs("m1")), "internal");
    assert.equal(driver.capacity().active, 0);
    assert.equal(fake.mcp("m1"), undefined);
  });

  it("ensure is idempotent for the same spec (env order does not matter) and recreates for a different one", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    const first = fake.mcp("m1")!.id;
    const reordered: McpLaunchSpec = { command: "npx", args: ["-y", "some-mcp-server"], env: { OTHER: PH("b"), API_KEY: PH("a") } };
    assert.equal((await call("sandbox.ensure", ensureArgs("m1", { launch: reordered }))).result.restored, "warm");
    assert.equal(fake.mcp("m1")!.id, first);
    assert.equal(svc.starts.length, 1, "a warm ensure does not start the server again");
    const firstToken = svc.starts[0]!.token;

    const changed: McpLaunchSpec = { ...launchA, args: ["-y", "some-mcp-server", "--flag"] };
    assert.equal((await call("sandbox.ensure", ensureArgs("m1", { launch: changed }))).result.restored, "fresh");
    assert.notEqual(fake.mcp("m1")!.id, first, "the old container was destroyed");
    assert.equal(svc.starts.length, 2);
    assert.notEqual(svc.starts[1]!.token, firstToken, "every container gets its own token");
    assert.deepEqual(svc.starts[1]!.args, changed.args);
    assert.equal(driver.capacity().active, 1);
  });

  it("capacity is shared with workspaces and browsers", async () => {
    await call("sandbox.ensure", { resource: "workspace", key: "w1", persistence: "none", inactivityMs: 60_000 });
    await call("sandbox.ensure", ensureArgs("m1"));
    await call("sandbox.ensure", ensureArgs("m2"));
    assert.equal(driver.capacity().active, 3);
    await fail(call("sandbox.ensure", ensureArgs("m3")), "pool_capacity");
    await call("sandbox.destroy", { resource: "mcp", key: "m2" });
    assert.equal((await call("sandbox.ensure", ensureArgs("m3"))).result.restored, "fresh");
  });

  // ---------- the relay ----------

  it("port.fetch relays only the MCP endpoint and the connector alone supplies the credential", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    const token = svc.starts[0]!.token;
    const { result, text } = await fetchOp("m1", {
      path: "/mcp?session=1",
      headers: [
        ["Authorization", "Bearer attacker"], ["proxy-authorization", "x"], ["Host", "evil.example"], ["cookie", "a=b"],
        ["content-type", "application/json"], ["accept", "application/json, text/event-stream"], ["mcp-session-id", "s1"],
      ],
    });
    assert.equal(result.status, 200);
    assert.equal(text, '{"jsonrpc":"2.0","id":1,"result":{}}');
    const names = result.headers.map(([k]) => k.toLowerCase());
    assert.ok(names.includes("content-type") && names.includes("mcp-session-id"), "protocol headers come back");
    assert.ok(!names.includes("transfer-encoding") && !names.includes("connection"), "hop-by-hop headers do not");
    const seen = svc.mcp[0]!;
    assert.equal(seen.method, "POST");
    assert.equal(seen.url, "/mcp?session=1");
    assert.equal(seen.auth, `Bearer ${token}`);
    assert.equal(seen.headers.cookie, undefined);
    assert.equal(seen.headers["proxy-authorization"], undefined);
    assert.notEqual(seen.headers.host, "evil.example");
    assert.equal(seen.headers["mcp-session-id"], "s1");
    assert.equal(seen.headers.accept, "application/json, text/event-stream");
    assert.equal(JSON.parse(seen.body).method, "tools/list");
    // GET and DELETE are relayed too (no body)
    assert.equal((await fetchOp("m1", { method: "GET", body: undefined })).result.status, 200);
    assert.equal((await fetchOp("m1", { method: "DELETE", body: undefined })).result.status, 200);
    assert.deepEqual(svc.mcp.map((r) => r.method), ["POST", "GET", "DELETE"]);
  });

  it("port.fetch refuses everything else before it reaches the launcher", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    const before = svc.mcp.length;
    await fail(fetchOp("m1", { port: 22 }), "invalid_args");
    await fail(fetchOp("m1", { port: 8081 }), "invalid_args");
    await fail(fetchOp("m1", { path: "/start" }), "invalid_args");
    await fail(fetchOp("m1", { path: "/ready", method: "GET", body: undefined }), "invalid_args");
    await fail(fetchOp("m1", { path: "/mcp/extra" }), "invalid_args");
    await fail(fetchOp("m1", { path: "/mcp/../start" }), "invalid_args");
    await fail(fetchOp("m1", { path: "/mcpx" }), "invalid_args");
    await fail(fetchOp("m1", { path: "/mcp#frag" }), "invalid_args");
    await fail(fetchOp("m1", { path: "/mcp?a b" }), "invalid_args");
    await fail(fetchOp("m1", { method: "PUT" }), "invalid_args");
    await fail(fetchOp("m1", { method: "post" }), "invalid_args");
    await fail(fetchOp("m1", { body: "***not base64***" }), "invalid_args");
    await fail(fetchOp("m1", { headers: [["x"]] as any }), "invalid_args");
    await fail(fetchOp("nobody"), "sandbox_not_found");
    await fail(fetchOp("Bad_Key"), "invalid_args");
    assert.equal(svc.mcp.length, before, "refused requests never reached the launcher");
    // a workspace fetch of the same key does not reach the mcp sandbox either
    await fail(call("port.fetch", { key: "m1", port: svc.port, method: "POST", path: "/mcp", headers: [] }), "sandbox_not_found");
  });

  it("port.fetch streams the response (server-sent events are not buffered)", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    let release!: () => void;
    svc.gate = new Promise<void>((r) => { release = r; });
    const out = await call("port.fetch", { resource: "mcp", key: "m1", port: svc.port, method: "GET", path: "/mcp?stream=1", headers: [["accept", "text/event-stream"]] });
    assert.equal((out.result as any).status, 200);
    assert.ok((out.result as any).headers.some(([k, v]: [string, string]) => k.toLowerCase() === "content-type" && v === "text/event-stream"));
    const it = out.body![Symbol.asyncIterator]();
    const first = await it.next();
    assert.equal(first.done, false);
    assert.equal(Buffer.from(first.value as Uint8Array).toString(), "data: one\n\n", "the first event arrives while the response is still open");
    release();
    const second = await it.next();
    assert.equal(Buffer.from(second.value as Uint8Array).toString(), "data: two\n\n");
    assert.equal((await it.next()).done, true);
  });

  // ---------- attachments ----------

  it("attach fences by epoch and the registry entry carries the attached session and epoch", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    await call("sandbox.attach", { resource: "mcp", key: "m1", sessionId: "ses_1", epoch: 2 });
    assert.deepEqual(registry[0], { ip: "127.0.0.1", resource: "mcp", key: "m1", sessionId: "ses_1", epoch: 2 });
    await call("sandbox.attach", { resource: "mcp", key: "m1", sessionId: "ses_1", epoch: 1 }); // stale: no-op
    assert.equal(registry[0]!.epoch, 2);
    assert.deepEqual((await call("sandbox.detach", { resource: "mcp", key: "m1", sessionId: "ses_1", epoch: 1 })).result, { detached: false, stale: true, killed: 0 });
    assert.deepEqual((await call("sandbox.detach", { resource: "mcp", key: "m1", sessionId: "ses_1", epoch: 2 })).result, { detached: true, stale: false, killed: 0 });
    assert.equal(registry[0]!.sessionId, undefined);
    await fail(call("sandbox.attach", { resource: "mcp", key: "m1", sessionId: "bad id", epoch: 1 }), "invalid_args");
    await fail(call("sandbox.attach", { resource: "mcp", key: "m2", sessionId: "ses_1", epoch: 1 }), "sandbox_not_found");
  });

  // ---------- stop, destroy, delete ----------

  it("stop, destroy and volume.delete remove the container, forget the token and free the slot, and are idempotent", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    assert.deepEqual((await call("sandbox.stop", { resource: "mcp", key: "m1" })).result, { stopped: true });
    assert.equal(fake.mcp("m1"), undefined);
    assert.equal(driver.capacity().active, 0);
    assert.deepEqual(registry, []);
    await fail(fetchOp("m1"), "sandbox_not_found");
    assert.deepEqual((await call("sandbox.stop", { resource: "mcp", key: "m1" })).result, { stopped: false });
    assert.deepEqual((await call("sandbox.destroy", { resource: "mcp", key: "m1" })).result, {});

    await call("sandbox.ensure", ensureArgs("m1"));
    assert.deepEqual((await call("sandbox.destroy", { resource: "mcp", key: "m1" })).result, {});
    assert.equal(fake.mcp("m1"), undefined);
    assert.deepEqual((await call("sandbox.destroy", { resource: "mcp", key: "m1" })).result, {});

    await call("sandbox.ensure", ensureArgs("m1"));
    assert.deepEqual((await call("volume.delete", { resource: "mcp", key: "m1" })).result, { deleted: true });
    assert.deepEqual((await call("volume.delete", { resource: "mcp", key: "m1" })).result, { deleted: false });
    assert.equal(fake.volumes.size, 0, "an mcp sandbox never has a volume");
    assert.equal(driver.capacity().active, 0);
  });

  it("process and file ops on an mcp key are invalid_args", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    await fail(call("process.spawn", { key: "m1", argv: ["echo", "hi"] }), "invalid_args");
    await fail(call("files.read", { key: "m1", path: "/workspace/x" }), "invalid_args");
    await fail(call("files.list", { key: "m1", path: "/workspace" }), "invalid_args");
  });

  // ---------- idle, reconcile ----------

  it("an idle sandbox is destroyed by the sweep; relayed traffic and open streams extend the window", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    clock += 50_000;
    await fetchOp("m1");
    clock += 20_000;
    await driver.sweep();
    assert.equal(fake.mcp("m1")!.running, true, "a request restarts the idle window");

    // an open response stream is activity however long it stays silent
    let release!: () => void;
    svc.gate = new Promise<void>((r) => { release = r; });
    const out = await call("port.fetch", { resource: "mcp", key: "m1", port: svc.port, method: "GET", path: "/mcp?stream=1", headers: [] });
    const it = out.body![Symbol.asyncIterator]();
    await it.next();
    clock += 120_000;
    await driver.sweep();
    assert.equal(fake.mcp("m1")!.running, true);
    release();
    while (!(await it.next()).done) { /* drain */ }

    clock += 61_000;
    await driver.sweep();
    assert.equal(fake.mcp("m1"), undefined, "no volume, no stop: the container is gone");
    assert.equal(driver.capacity().active, 0);
    assert.deepEqual(registry, []);
    assert.equal((await call("sandbox.ensure", ensureArgs("m1"))).result.restored, "fresh");
  });

  it("an orchestrator restart cannot address a running mcp container (the token was in memory) and removes it", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    assert.equal(fake.mcp("m1")!.running, true);
    const restarted = mk();
    await restarted.start();
    assert.equal(fake.mcp("m1"), undefined, "reclaimed by reconcile");
    assert.deepEqual(restarted.sandboxes(), []);
    assert.deepEqual(registry, []);
    assert.equal((await call("sandbox.ensure", ensureArgs("m1"), restarted)).result.restored, "fresh", "a new ensure starts clean");
    assert.equal(svc.starts.length, 2);
    await restarted.stop();
  });

  it("reconcile keeps containers this process started and reclaims stopped ones", async () => {
    await call("sandbox.ensure", ensureArgs("m1"));
    await call("sandbox.ensure", ensureArgs("m2"));
    await driver.sweep(); // reconcile with both known
    assert.equal(fake.mcp("m1")!.running, true);
    assert.equal(fake.mcp("m2")!.running, true);
    fake.mcp("m2")!.running = false; // crashed behind our back
    await driver.sweep();
    assert.equal(fake.mcp("m2"), undefined);
    assert.deepEqual(driver.sandboxes(), [{ resource: "mcp", key: "m1", running: true }]);
    assert.deepEqual(registry.map((e) => e.key), ["m1"]);
    assert.equal(driver.capacity().active, 1);
  });

  it("launchHash is stable and sensitive to every part of the spec", () => {
    const h = launchHash(launchA);
    assert.match(h, /^[0-9a-f]{64}$/);
    assert.equal(launchHash({ ...launchA, env: { OTHER: PH("b"), API_KEY: PH("a") } }), h);
    assert.notEqual(launchHash({ ...launchA, command: "uvx" }), h);
    assert.notEqual(launchHash({ ...launchA, args: [] }), h);
    assert.notEqual(launchHash({ ...launchA, env: { API_KEY: PH("c"), OTHER: PH("b") } }), h);
  });
});
