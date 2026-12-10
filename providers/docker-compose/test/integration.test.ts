/**
 * End-to-end test against a real Docker host. Skipped unless POOL_IT_DOCKER=1 and the
 * `docker` CLI with the compose plugin works. It builds the image, brings the compose bundle up against an in-process
 * fake platform, and drives the pool through the tunnel.
 *
 *   POOL_IT_DOCKER=1 npx tsx --test providers/docker-compose/test/integration.test.ts
 *
 * Needs: internet access from the Docker host (proxy check, httpbin.org for the browser checks), port on the docker bridge
 * gateway reachable from containers, a host kernel that lets Chromium's own sandbox use user namespaces (the
 * browser image is built too, ~1.5 GB), and no other deployment of this bundle (network/volume names are fixed: sandbox-pool-*).
 */
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { FakePlatform } from "../../../packages/pool-agent/test/fake-platform";
import { FakeEgressPlatform, PLACEHOLDER, SECRET } from "../../../packages/pool-agent/test/fake-egress-platform";

const here = path.dirname(fileURLToPath(import.meta.url));
const composeDir = path.resolve(here, "..");
const repoRoot = path.resolve(composeDir, "../..");

function dockerAvailable(): boolean {
  if (process.env.POOL_IT_DOCKER !== "1") return false;
  return spawnSync("docker", ["compose", "version"], { stdio: "ignore" }).status === 0 && spawnSync("docker", ["info"], { stdio: "ignore" }).status === 0;
}
const enabled = dockerAvailable();

describe("docker compose pool (real docker)", { skip: enabled ? false : "set POOL_IT_DOCKER=1 with a working docker + compose to run", timeout: 15 * 60_000 }, () => {
  const IMAGE = "sandbox-pool:it";
  const BROWSER_IMAGE = "sandbox-pool-browser:it";
  const KEY = "it-key-1";
  const BR_KEY = "it-br-1";
  let platform: FakePlatform;
  let env: NodeJS.ProcessEnv;
  // Teardown only removes what this test brought up: the compose file has a fixed project name, so an
  // unguarded `down -v` after a refused start would remove an existing deployment and its volumes.
  let started = false;

  const docker = (...args: string[]) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  const compose = (...args: string[]) =>
    execFileSync("docker", ["compose", "-f", path.join(composeDir, "compose.yaml"), ...args], { cwd: composeDir, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  const sandboxes = () => docker("ps", "-a", "--filter", `label=sandbox-pool.pool=${platform.poolId}`, "--format", "{{.Names}}").split("\n").filter(Boolean);
  const sh = async (script: string) => {
    const { result } = await run(["sh", "-c", script]);
    return result;
  };
  const run = async (argv: string[], context?: { sessionId: string; epoch: number }) => {
    const spawn = await platform.call("process.spawn", { key: KEY, argv, context });
    assert.equal(spawn.ok, true, JSON.stringify(spawn));
    const wait = await platform.call("process.wait", { key: KEY, processId: spawn.result.processId }, 120_000);
    assert.equal(wait.ok, true, JSON.stringify(wait));
    return { result: wait.result as { stdout: string; stderr: string; exitCode: number } };
  };
  const waitHello = async (after = 0) => platform.until(() => platform.frames.filter((f) => f.t === "hello").length > after && platform.conn && true, 120_000);

  before(async () => {
    assert.equal(docker("network", "ls", "--filter", "name=sandbox-pool-", "--format", "{{.Name}}"), "", "an existing sandbox-pool deployment would collide with this test");
    platform = new FakePlatform();
    // listen on all interfaces so containers can reach it through the docker bridge gateway
    await platform.start("0.0.0.0");
    const gateway = docker("network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}");
    const port = (platform.server.address() as { port: number }).port;
    env = { ...process.env, POOL_TOKEN: platform.validToken, PLATFORM_URL: `http://${gateway}:${port}`, POOL_IMAGE: IMAGE, POOL_BROWSER_IMAGE: BROWSER_IMAGE, POOL_MAX_SANDBOXES: "2" };
    docker("build", "-f", path.join(composeDir, "Dockerfile"), "-t", IMAGE, repoRoot);
    docker("build", "-f", path.join(composeDir, "Dockerfile"), "--target", "browser", "-t", BROWSER_IMAGE, repoRoot);
    started = true;
    compose("up", "-d", "--no-build");
  });

  after(async () => {
    if (!started) {
      await platform?.stop();
      return;
    }
    try {
      compose("down", "-v", "--remove-orphans");
    } catch {
      /* best effort */
    }
    for (const c of sandboxes()) docker("rm", "-f", c);
    try { docker("volume", "rm", "-f", `ws-${KEY}`, `br-${BR_KEY}`); } catch { /* gone */ }
    await platform?.stop();
  });

  it("enrolls, connects, creates a hardened sandbox, runs commands and round-trips files", async () => {
    await waitHello();
    assert.equal(platform.enrollRequests.length, 1);
    const ensure = await platform.call("sandbox.ensure", { resource: "workspace", key: KEY, persistence: "pool-volume", inactivityMs: 60_000 }, 120_000);
    assert.equal(ensure.ok, true, JSON.stringify(ensure));
    assert.equal(ensure.result.restored, "fresh");

    const inspect = JSON.parse(docker("inspect", `sbx-ws-${KEY}`))[0];
    assert.deepEqual(Object.keys(inspect.NetworkSettings.Networks), ["sandbox-pool-sandbox"]);
    assert.equal(inspect.HostConfig.ReadonlyRootfs, true);
    assert.deepEqual(inspect.HostConfig.CapDrop, ["ALL"]);

    const id = await run(["id", "-u"]);
    assert.equal(id.result.stdout.trim(), "1000");
    const w = await platform.call("files.write", { key: KEY, path: "/workspace/hello.txt", base64: Buffer.from("round trip").toString("base64") });
    assert.equal(w.ok, true, JSON.stringify(w));
    const r = await platform.call("files.read", { key: KEY, path: "/workspace/hello.txt" });
    assert.equal(Buffer.from(r.result.base64, "base64").toString(), "round trip");
  });

  it("isolates the sandbox: no direct egress, proxy works, control and docker socket unreachable, CA key unreadable", async () => {
    const direct = await sh("curl -sS --noproxy '*' -m 5 -o /dev/null https://1.1.1.1");
    assert.notEqual(direct.exitCode, 0, "direct egress must fail (no route)");

    const proxied = await sh("curl -sS -m 20 -o /dev/null -w '%{http_code}' https://example.com");
    assert.equal(proxied.exitCode, 0, `proxy + CA should work: ${proxied.stderr}`);
    assert.match(proxied.stdout, /^[23]\d\d$/);

    const control = await sh("curl -sS --noproxy '*' -m 5 http://egress-control:9101/v1/registry");
    assert.notEqual(control.exitCode, 0, "control API unreachable from the sandbox network");
    const viaProxy = await sh("curl -sS -m 5 -o /dev/null -w '%{http_code}' http://egress-control:9101/v1/registry");
    assert.ok(viaProxy.exitCode !== 0 || viaProxy.stdout === "403", "control API must not be reachable through the proxy either");

    assert.equal((await sh("test ! -e /var/run/docker.sock && test ! -e /run/docker.sock")).exitCode, 0, "docker socket absent");
    assert.equal((await sh("test -r /etc/pool-ca/ca.crt && test ! -e /etc/pool-ca/ca.key")).exitCode, 0);
    assert.equal((await sh("find / -xdev -name 'ca.key' 2>/dev/null | grep -q .")).exitCode, 1, "no CA private key anywhere");
    assert.equal((await sh("touch /usr/bin/x 2>/dev/null")).exitCode !== 0, true, "read-only rootfs");
  });

  // Placeholder swap at the egress. Needs public internet: httpbin's basic-auth endpoint answers 200
  // only when the password equals the REAL value, which the sandbox never has.
  it("swaps a placeholder at the egress; the sandbox cannot read the value; after run end the same request is a 502", async () => {
    const egressApi = new FakeEgressPlatform(() => ({
      poolId: platform.poolId,
      keyId: platform.egressKeyId,
      signing: { publicKey: platform.enrollRequests[0]!.egress.publicKey, privateKey: "" },
      sealing: { publicKey: platform.enrollRequests[0]!.egress.encryptionKey, privateKey: "" },
    }));
    egressApi.allowedHosts = ["httpbin.org"];
    platform.egressApi = (req, res) => egressApi.onHttp(req, res);
    const url = `https://httpbin.org/basic-auth/user/${SECRET}`;
    const status = `curl -sS -m 30 -o /dev/null -w '%{http_code}' -u user:${PLACEHOLDER} ${url}`;
    const ok = await sh(status);
    assert.equal(ok.stdout, "200", `the real value must reach the upstream: ${ok.stderr}`);
    assert.equal(egressApi.badSignatures, 0);

    // the sandbox cannot read the value: not in its environment, files, or what the proxy returns
    const leak = await sh(`env | grep -c '${SECRET}'; grep -rIl '${SECRET}' /workspace /tmp /etc /run 2>/dev/null | head -1`);
    assert.equal(leak.stdout.trim().split("\n").filter((l) => l && l !== "0").length, 0, "value not found in env or files");
    const echoed = await sh(`curl -sS -m 30 -u user:${PLACEHOLDER} ${url}`);
    assert.ok(!echoed.stdout.includes(SECRET), "responses are scrubbed");

    // run end: the platform denies the swap
    egressApi.swapMode = "denied";
    const after = await sh(status);
    assert.equal(after.stdout, "502");
  });

  it("stop and recreate shows the file; destroy and volume delete clean up", async () => {
    assert.equal((await platform.call("sandbox.stop", { resource: "workspace", key: KEY })).result.stopped, true);
    assert.equal(docker("inspect", "-f", "{{.State.Running}}", `sbx-ws-${KEY}`), "false");
    const again = await platform.call("sandbox.ensure", { resource: "workspace", key: KEY, persistence: "pool-volume", inactivityMs: 60_000 }, 120_000);
    assert.equal(again.result.restored, "volume");
    const r = await platform.call("files.read", { key: KEY, path: "/workspace/hello.txt" });
    assert.equal(Buffer.from(r.result.base64, "base64").toString(), "round trip");

    assert.equal((await platform.call("sandbox.destroy", { resource: "workspace", key: KEY })).ok, true);
    assert.deepEqual(sandboxes(), []);
    assert.equal(docker("volume", "ls", "-q", "--filter", `name=ws-${KEY}`), `ws-${KEY}`, "pool-volume survives destroy");
    assert.equal((await platform.call("volume.delete", { resource: "workspace", key: KEY })).result.deleted, true);
    assert.equal(docker("volume", "ls", "-q", "--filter", `name=ws-${KEY}`), "");
    assert.equal((await platform.call("volume.delete", { resource: "workspace", key: KEY })).result.deleted, false);
  });

  // ---------- browser sandboxes (real Chromium) ----------

  /** One protocol-v1 request through the tunnel's browser transport (port.fetch, resource: browser). */
  const svc = async (body: Record<string, unknown>, timeoutMs = 90_000) => {
    const id = platform.req("port.fetch", {
      resource: "browser", key: BR_KEY, port: 3000, method: "POST", path: "/v1",
      headers: [["content-type", "application/json"]], body: Buffer.from(JSON.stringify({ v: 1, ...body })).toString("base64"),
    }, timeoutMs);
    const res = await platform.res(id);
    assert.equal(res.ok, true, JSON.stringify(res));
    await platform.until(() => platform.hasEnd(id), timeoutMs);
    const text = Buffer.concat(platform.chunks.filter((c) => c.id === id).sort((a, b) => a.seq - b.seq).map((c) => c.payload)).toString("utf8");
    return { status: (res.result as { status: number }).status, json: JSON.parse(text) as any };
  };
  const useEgressApi = () => {
    const egressApi = new FakeEgressPlatform(() => ({
      poolId: platform.poolId,
      keyId: platform.egressKeyId,
      signing: { publicKey: platform.enrollRequests[0]!.egress.publicKey, privateKey: "" },
      sealing: { publicKey: platform.enrollRequests[0]!.egress.encryptionKey, privateKey: "" },
    }));
    egressApi.allowedHosts = ["httpbin.org"];
    platform.egressApi = (req, res) => egressApi.onHttp(req, res);
    return egressApi;
  };
  const browserEnsure = (persistence: "none" | "pool-volume" = "pool-volume") =>
    platform.call("sandbox.ensure", { resource: "browser", key: BR_KEY, persistence, inactivityMs: 60_000 }, 180_000);

  it("browser: hardened ROLE=browser container, no direct egress, only the sandbox network", async () => {
    useEgressApi();
    const ensure = await browserEnsure();
    assert.equal(ensure.ok, true, JSON.stringify(ensure));
    assert.equal(ensure.result.restored, "fresh");
    const inspect = JSON.parse(docker("inspect", `sbx-br-${BR_KEY}`))[0];
    assert.deepEqual(Object.keys(inspect.NetworkSettings.Networks), ["sandbox-pool-sandbox"]);
    assert.equal(inspect.HostConfig.ReadonlyRootfs, true);
    assert.deepEqual(inspect.HostConfig.CapDrop, ["ALL"]);
    assert.equal(inspect.HostConfig.Privileged, false);
    assert.ok(inspect.HostConfig.SecurityOpt.includes("no-new-privileges:true"));
    assert.equal(inspect.Config.User, "1000:1000");
    assert.ok(inspect.Mounts.some((m: { Name?: string; Destination: string }) => m.Name === `br-${BR_KEY}` && m.Destination === "/profile"));
    const direct = spawnSync("docker", ["exec", `sbx-br-${BR_KEY}`, "node", "-e",
      "const s=require('net').connect({host:'1.1.1.1',port:443});s.setTimeout(4000);s.on('connect',()=>process.exit(0));s.on('error',()=>process.exit(1));s.on('timeout',()=>process.exit(2))"], { stdio: "ignore" });
    assert.notEqual(direct.status, 0, "a browser container has no route out; everything goes through the egress");
    // The service credential is never visible to the platform side: the same request WITHOUT it is refused by the service itself.
    const ip = docker("inspect", "-f", "{{(index .NetworkSettings.Networks \"sandbox-pool-sandbox\").IPAddress}}", `sbx-br-${BR_KEY}`);
    const noToken = spawnSync("docker", ["exec", `sbx-br-${BR_KEY}`, "node", "-e",
      `fetch('http://${ip}:3000/v1',{method:'POST',body:'{"v":1,"op":"ping"}'}).then(r=>process.exit(r.status===401?0:1),()=>process.exit(2))`], { stdio: "ignore" });
    assert.equal(noToken.status, 0, "the action service requires the per-launch token");
    // The tunnel never exposes the profile archive endpoints.
    const archive = await platform.call("port.fetch", { resource: "browser", key: BR_KEY, port: 3000, method: "GET", path: "/v1/profile-archive", headers: [] });
    assert.equal(archive.error?.code, "invalid_args");
  });

  it("browser: a placeholder-shaped token in a URL is blocked at the egress and swap is never called", async () => {
    const egressApi = useEgressApi();
    const created = await svc({ op: "session_create", browser: "it-gen-1" });
    assert.equal(created.json.ok, true, JSON.stringify(created.json));
    await svc({ op: "goto", browser: "it-gen-1", url: `https://httpbin.org/anything?token=${PLACEHOLDER}` }).catch(() => undefined);
    const loader = await svc({ op: "main_loader", browser: "it-gen-1" });
    assert.notEqual(loader.json.loader?.status, 200, "the request was refused (403), the page did not load");
    assert.equal(egressApi.swapCalls.length, 0, "a browser never consumes a placeholder");
    const ok = await svc({ op: "goto", browser: "it-gen-1", url: "https://httpbin.org/get" });
    assert.equal(ok.json.ok, true, JSON.stringify(ok.json));
    assert.equal((await svc({ op: "main_loader", browser: "it-gen-1" })).json.loader.status, 200);
  });

  it("browser: the profile survives idle stop and restart (cookie and localStorage come back from the volume)", async () => {
    useEgressApi();
    const state = {
      cookies: [{ name: "it_cookie", value: "kept", domain: "httpbin.org", path: "/", expires: Math.floor(Date.now() / 1000) + 86_400, httpOnly: false, secure: true, sameSite: "Lax" }],
      origins: [{ origin: "https://httpbin.org", localStorage: [{ name: "it_ls", value: "kept-too" }] }],
    };
    const attached = await svc({ op: "session_attach", browser: "it-gen-1", storageState: JSON.stringify(state) });
    assert.equal(attached.json.ok, true, JSON.stringify(attached.json));
    await svc({ op: "goto", browser: "it-gen-1", url: "https://httpbin.org/get" });
    // Idle stop = save: the connector freezes the profile (closes Chromium cleanly) and stops the container.
    assert.equal((await platform.call("sandbox.stop", { resource: "browser", key: BR_KEY }, 120_000)).result.stopped, true);
    assert.equal(docker("inspect", "-f", "{{.State.Running}}", `sbx-br-${BR_KEY}`), "false");
    assert.equal(docker("volume", "ls", "-q", "--filter", `name=br-${BR_KEY}`), `br-${BR_KEY}`);

    const again = await browserEnsure();
    assert.equal(again.result.restored, "volume");
    const created = await svc({ op: "session_create", browser: "it-gen-2" });
    assert.equal(created.json.ok, true, JSON.stringify(created.json));
    const back = await svc({ op: "storage_state", browser: "it-gen-2" });
    const names = (back.json.state.cookies as Array<{ name: string; value: string }>).map((c) => `${c.name}=${c.value}`);
    assert.ok(names.includes("it_cookie=kept"), `cookie missing after restart: ${JSON.stringify(names)}`);
    const ls = (back.json.state.origins as Array<{ origin: string; localStorage: Array<{ name: string; value: string }> }>).find((o) => o.origin === "https://httpbin.org");
    assert.ok(ls?.localStorage.some((e) => e.name === "it_ls" && e.value === "kept-too"), "localStorage missing after restart");
  });

  it("browser: volume.delete erases the profile volume; persistence none leaves no volume", async () => {
    assert.equal((await platform.call("volume.delete", { resource: "browser", key: BR_KEY })).result.deleted, true);
    assert.equal(docker("volume", "ls", "-q", "--filter", `name=br-${BR_KEY}`), "");
    assert.equal((await browserEnsure("none")).result.restored, "fresh");
    assert.equal(docker("volume", "ls", "-q", "--filter", `name=br-${BR_KEY}`), `br-${BR_KEY}`, "the volume exists while running");
    assert.equal((await platform.call("sandbox.destroy", { resource: "browser", key: BR_KEY })).ok, true);
    assert.equal(docker("volume", "ls", "-q", "--filter", `name=br-${BR_KEY}`), "", "an ephemeral browser leaves nothing behind");
  });

  it("orchestrator restart reconciles live sandboxes without orphaning or duplicating", async () => {
    await platform.call("sandbox.ensure", { resource: "workspace", key: KEY, persistence: "pool-volume", inactivityMs: 600_000 }, 120_000);
    assert.equal((await platform.call("sandbox.attach", { resource: "workspace", key: KEY, sessionId: "s1", epoch: 5 })).ok, true);
    const before = sandboxes();
    const hellos = platform.frames.filter((f) => f.t === "hello").length;
    compose("restart", "orchestrator");
    await waitHello(hellos);
    assert.deepEqual(sandboxes(), before, "no orphans, no duplicates");
    const ensure = await platform.call("sandbox.ensure", { resource: "workspace", key: KEY, persistence: "pool-volume", inactivityMs: 600_000 });
    assert.equal(ensure.result.restored, "warm");
    const stale = await platform.call("process.spawn", { key: KEY, argv: ["true"], context: { sessionId: "s1", epoch: 4 } });
    assert.equal(stale.error?.code, "stale_epoch", "fence survived the restart");
    assert.equal((await run(["true"], { sessionId: "s1", epoch: 5 })).result.exitCode, 0);
    await platform.call("sandbox.destroy", { resource: "workspace", key: KEY });
    await platform.call("volume.delete", { resource: "workspace", key: KEY });
  });
});
