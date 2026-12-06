import assert from "node:assert/strict";
import http from "node:http";
import { afterEach, beforeEach, describe, it } from "node:test";
import type { PoolOp, PoolOpArgs } from "@botpods-dev/sandbox-pool-protocol";
import { DriverError, type OpOutput } from "@botpods-dev/sandbox-pool-agent";
import { DockerClient } from "../src/docker-api";
import { DockerDriver, type RegistrySyncEntry } from "../src/docker-driver";
import { DEFAULT_INSTANCE_TYPES, type DriverConfig } from "../src/config";
import { FakeDocker } from "./fake-docker";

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
  tmpfsMb: 256,
  stopTimeoutSeconds: 1,
  ...over,
});

const ensureArgs = (key: string, over: Partial<PoolOpArgs["sandbox.ensure"]> = {}): PoolOpArgs["sandbox.ensure"] => ({
  resource: "workspace", key, persistence: "pool-volume", inactivityMs: 60_000, ...over,
});

describe("docker driver", () => {
  let fake: FakeDocker;
  let driver: DockerDriver;
  let clock = 1_000_000;
  let registry: RegistrySyncEntry[] = [];
  let syncFails = false;
  const ctrl = new AbortController();

  const mk = (cfg: DriverConfig = baseConfig()) =>
    new DockerDriver({
      docker: new DockerClient(fake.url),
      config: cfg,
      registry: { sync: async (e) => { if (syncFails) throw new Error("egress down"); registry = e; } },
      now: () => clock,
      sweepMs: 0,
    });
  const call = async <O extends PoolOp>(op: O, args: PoolOpArgs[O], d = driver): Promise<OpOutput<O>> => d.invoke(op, args, { signal: ctrl.signal });
  const fail = async (p: Promise<unknown>, code: string) => {
    await assert.rejects(p, (e: unknown) => e instanceof DriverError && e.code === code, `expected ${code}`);
  };
  const run = async (key: string, argv: string[], extra: Partial<PoolOpArgs["process.spawn"]> = {}) => {
    const { processId } = (await call("process.spawn", { key, argv, ...extra })).result;
    return (await call("process.wait", { key, processId })).result;
  };

  beforeEach(async () => {
    fake = new FakeDocker();
    await fake.start();
    clock = 1_000_000;
    registry = [];
    syncFails = false;
    driver = mk();
    await driver.start();
  });
  afterEach(async () => {
    await driver.stop();
    await fake.stop();
  });

  it("creates the container with the hardened spec and registers its IP", async () => {
    const r = (await call("sandbox.ensure", ensureArgs("abc", { instance: "standard-2" }))).result;
    assert.equal(r.restored, "fresh");
    const c = fake.container("abc")!;
    const spec = c.spec;
    const hc = spec.HostConfig;
    assert.equal(spec.Image, "sandbox-pool:test");
    assert.equal(hc.NetworkMode, "sandbox-pool-sandbox", "sandbox network only");
    assert.deepEqual(hc.Binds, ["ws-abc:/workspace", "sandbox-pool-ca:/etc/pool-ca:ro"]);
    assert.deepEqual(hc.CapDrop, ["ALL"]);
    assert.deepEqual(hc.CapAdd, []);
    assert.deepEqual(hc.SecurityOpt, ["no-new-privileges:true"]);
    assert.equal(hc.ReadonlyRootfs, true);
    assert.equal(hc.Privileged, false);
    assert.ok(hc.Tmpfs["/tmp"] && hc.Tmpfs["/run"] && hc.Tmpfs["/var/tmp"]);
    assert.equal(hc.Memory, 6144 * 1024 * 1024);
    assert.equal(hc.MemorySwap, hc.Memory, "no swap");
    assert.equal(hc.NanoCpus, 1e9);
    assert.equal(hc.PidsLimit, 2048);
    assert.equal(hc.Runtime, undefined);
    assert.equal(spec.Labels["sandbox-pool.pool"], "sbp_0123456789abcdef");
    assert.equal(spec.Labels["sandbox-pool.resource"], "workspace");
    assert.equal(spec.Labels["sandbox-pool.key"], "abc");
    assert.equal(spec.Labels["sandbox-pool.persistence"], "pool-volume");
    assert.ok("sandbox-pool.session" in spec.Labels && "sandbox-pool.epoch" in spec.Labels);
    assert.ok(spec.Env.includes("ROLE=workspace"));
    assert.ok(spec.Env.includes("HTTPS_PROXY=http://egress-sandbox:3128"));
    for (const v of ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"]) assert.ok(spec.Env.some((e: string) => e.startsWith(v + "=")), v);
    assert.deepEqual(registry, [{ ip: c.ip, resource: "workspace", key: "abc" }]);
    assert.deepEqual(driver.capacity(), { max: 3, active: 1 });
  });

  it("uses the default instance when none is named, and rejects unknown instances", async () => {
    await call("sandbox.ensure", ensureArgs("d1"));
    assert.equal(fake.container("d1")!.spec.HostConfig.Memory, 1024 * 1024 * 1024, "basic is the default");
    assert.equal(fake.container("d1")!.spec.HostConfig.PidsLimit, 512);
    await fail(call("sandbox.ensure", ensureArgs("d2", { instance: "huge" })), "invalid_args");
    await assert.rejects(call("sandbox.ensure", ensureArgs("d2", { instance: "huge" })), /unknown instance type: huge/);
    assert.equal(fake.container("d2"), undefined);
    assert.deepEqual(driver.capacity(), { max: 3, active: 1 });
    const custom = mk(baseConfig({ instances: [{ name: "tiny", cpus: 0.1, memoryMb: 128, pids: 64 }], defaultInstance: "tiny" }));
    await call("sandbox.ensure", ensureArgs("d3"), custom);
    assert.equal(fake.container("d3")!.spec.HostConfig.Memory, 128 * 1024 * 1024);
    assert.deepEqual(custom.instances, [{ name: "tiny", cpus: 0.1, memoryMb: 128, pids: 64 }]);
  });

  it("uses the gVisor runtime when configured and defaults limits without an instance", async () => {
    const d = mk(baseConfig({ runtime: "runsc" }));
    await call("sandbox.ensure", ensureArgs("gv"), d);
    assert.equal(fake.container("gv")!.spec.HostConfig.Runtime, "runsc");
    assert.equal(fake.container("gv")!.spec.HostConfig.Memory, 1024 * 1024 * 1024);
  });

  it("validates arguments", async () => {
    await fail(call("sandbox.ensure", ensureArgs("Bad_Key")), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("ok", { resource: "browser" })), "invalid_args");
    await fail(call("sandbox.ensure", ensureArgs("ok", { inactivityMs: 5 })), "invalid_args");
    await call("sandbox.ensure", ensureArgs("ok"));
    await fail(call("process.spawn", { key: "ok", argv: [] }), "invalid_args");
    await fail(call("process.spawn", { key: "ok", argv: ["x"], user: "root" }), "invalid_args");
    await fail(call("files.read", { key: "ok", path: "" }), "invalid_args");
    await fail(call("process.spawn", { key: "nope", argv: ["x"] }), "sandbox_not_found");
  });

  it("reports warm / volume / fresh and keeps data across stop and recreate", async () => {
    assert.equal((await call("sandbox.ensure", ensureArgs("w1"))).result.restored, "fresh");
    await call("files.write", { key: "w1", path: "/workspace/a.txt", base64: Buffer.from("hello").toString("base64") });
    assert.equal((await call("sandbox.ensure", ensureArgs("w1"))).result.restored, "warm");
    assert.equal((await call("sandbox.stop", { resource: "workspace", key: "w1" })).result.stopped, true);
    assert.equal(driver.capacity().active, 0);
    assert.deepEqual(registry, [], "deregistered on stop");
    const firstId = fake.container("w1")!.id;
    assert.equal((await call("sandbox.ensure", ensureArgs("w1"))).result.restored, "volume");
    assert.notEqual(fake.container("w1")!.id, firstId, "recreated with the current spec");
    const read = (await call("files.read", { key: "w1", path: "/workspace/a.txt" })).result;
    assert.equal(Buffer.from(read.base64, "base64").toString(), "hello");
    // destroy keeps a pool-volume volume; volume.delete removes it and is idempotent
    await call("sandbox.destroy", { resource: "workspace", key: "w1" });
    assert.equal(fake.container("w1"), undefined);
    assert.ok(fake.volumes.has("ws-w1"));
    assert.equal((await call("sandbox.ensure", ensureArgs("w1"))).result.restored, "volume");
    assert.equal((await call("volume.delete", { resource: "workspace", key: "w1" })).result.deleted, true);
    assert.equal(fake.volumes.has("ws-w1"), false);
    assert.equal(fake.container("w1"), undefined);
    assert.equal((await call("volume.delete", { resource: "workspace", key: "w1" })).result.deleted, false);
    assert.equal((await call("sandbox.destroy", { resource: "workspace", key: "w1" })).result && true, true, "destroy idempotent");
  });

  it("persistence none: destroy deletes the volume and nothing is ever restored", async () => {
    await call("sandbox.ensure", ensureArgs("tmp1", { persistence: "none" }));
    assert.ok(fake.volumes.has("ws-tmp1"));
    await call("sandbox.destroy", { resource: "workspace", key: "tmp1" });
    assert.equal(fake.volumes.has("ws-tmp1"), false);
    assert.equal((await call("sandbox.ensure", ensureArgs("tmp1", { persistence: "none" }))).result.restored, "fresh");
  });

  it("enforces capacity with pool_capacity and frees slots on stop", async () => {
    for (const k of ["c1", "c2", "c3"]) await call("sandbox.ensure", ensureArgs(k));
    await fail(call("sandbox.ensure", ensureArgs("c4")), "pool_capacity");
    assert.equal((await call("sandbox.ensure", ensureArgs("c2"))).result.restored, "warm", "existing key unaffected");
    assert.equal(fake.container("c4"), undefined, "nothing created when refused");
    await call("sandbox.stop", { resource: "workspace", key: "c1" });
    await call("sandbox.ensure", ensureArgs("c4"));
    // concurrent claims never exceed the limit
    const results = await Promise.allSettled(["c1", "c2", "c3"].map((k) => call("sandbox.ensure", ensureArgs(k))));
    assert.ok(results.some((r) => r.status === "rejected"));
    assert.ok(driver.capacity().active <= 3);
  });

  it("exec: runs as the requested uid:gid with cwd/env/timeout and caps output at 64 KiB", async () => {
    await call("sandbox.ensure", ensureArgs("x1"));
    fake.behavior = (cmd) => (cmd[0] === "bigout" ? { stdout: Buffer.alloc(200_000, 97), stderr: "e".repeat(100_000) } : cmd[0] === "fail" ? { code: 3, stderr: "nope" } : undefined);
    const r = await run("x1", ["echo", "hi"], { cwd: "/workspace/sub", env: { FOO: "bar" } });
    assert.deepEqual(r, { stdout: "hi\n", stderr: "", exitCode: 0 });
    const ex = [...fake.execs.values()].find((e) => e.spec.Cmd[0] === "echo")!;
    assert.equal(ex.spec.User, "1000:1000");
    assert.equal(ex.spec.WorkingDir, "/workspace/sub");
    assert.ok(ex.spec.Env.includes("FOO=bar"));
    assert.ok(ex.spec.Env.some((e: string) => e.startsWith("POOL_JOB_ID=")));

    const big = await run("x1", ["bigout"]);
    assert.equal(big.stdout.length, 64 * 1024);
    assert.equal(big.stderr.length, 64 * 1024);
    assert.equal((await run("x1", ["fail"])).exitCode, 3);
    assert.equal((await run("x1", ["id"], { user: "0:0" })).exitCode, 0);
    assert.equal([...fake.execs.values()].at(-1)!.spec.User, "0:0");

    fake.behavior = (cmd) => (cmd[0] === "forever" ? { hang: true } : undefined);
    const t = await run("x1", ["forever"], { timeoutSeconds: 2 });
    assert.equal(t.exitCode, 124);
    const wrapped = [...fake.execs.values()].find((e) => e.spec.Cmd[0] === "timeout")!;
    assert.deepEqual(wrapped.spec.Cmd, ["timeout", "-k", "5", "2", "forever"]);
  });

  it("process.kill signals only that job; wait is cancellable", async () => {
    await call("sandbox.ensure", ensureArgs("k1"));
    fake.behavior = (cmd) => (cmd[0] === "forever" ? { hang: true } : undefined);
    const a = (await call("process.spawn", { key: "k1", argv: ["forever"] })).result.processId;
    const b = (await call("process.spawn", { key: "k1", argv: ["forever"] })).result.processId;
    await call("process.kill", { key: "k1", processId: a });
    assert.equal((await call("process.wait", { key: "k1", processId: a })).result.exitCode, 137);
    assert.equal(fake.procsOf("k1").filter((p) => !p.finished).length, 1);
    const ac = new AbortController();
    const waiting = driver.invoke("process.wait", { key: "k1", processId: b }, { signal: ac.signal });
    ac.abort();
    await fail(waiting, "cancelled");
    await call("process.kill", { key: "k1", processId: b });
    await call("process.kill", { key: "k1", processId: "p_unknown" }); // idempotent
  });

  it("epoch fence: stale spawn rejected, newer attach supersedes, detach kills only its own tagged jobs", async () => {
    await call("sandbox.ensure", ensureArgs("f1"));
    fake.behavior = (cmd) => (cmd[0] === "forever" ? { hang: true } : undefined);
    const att = (sessionId: string, epoch: number) => call("sandbox.attach", { resource: "workspace", key: "f1", sessionId, epoch });
    const det = async (sessionId: string, epoch: number) => (await call("sandbox.detach", { resource: "workspace", key: "f1", sessionId, epoch })).result;
    const spawnAs = (sessionId: string, epoch: number) => call("process.spawn", { key: "f1", argv: ["forever"], context: { sessionId, epoch } });

    await fail(spawnAs("sA", 1), "stale_epoch"); // not attached at all
    await att("sA", 1);
    await att("sB", 1);
    assert.deepEqual(registry[0], { ip: fake.container("f1")!.ip, resource: "workspace", key: "f1", sessionId: "sB", epoch: 1 });
    const a1 = (await spawnAs("sA", 1)).result.processId;
    await spawnAs("sB", 1);
    await call("process.spawn", { key: "f1", argv: ["forever"] }); // untagged job
    await fail(spawnAs("sA", 0), "stale_epoch");

    // newer epoch supersedes: sA@1's job is killed, sB untouched
    await att("sA", 2);
    assert.equal((await call("process.wait", { key: "f1", processId: a1 })).result.exitCode, 137);
    await fail(spawnAs("sA", 1), "stale_epoch");
    await spawnAs("sA", 2);
    assert.equal(fake.procsOf("f1").filter((p) => !p.finished).length, 3);

    // stale detach does nothing
    assert.deepEqual(await det("sA", 1), { detached: false, stale: true, killed: 0 });
    assert.equal(fake.procsOf("f1").filter((p) => !p.finished).length, 3);
    assert.deepEqual(await det("nobody", 1), { detached: false, stale: false, killed: 0 });

    // matching detach kills only sA@2
    assert.deepEqual(await det("sA", 2), { detached: true, stale: false, killed: 1 });
    const alive = fake.procsOf("f1").filter((p) => !p.finished);
    assert.equal(alive.length, 2);
    assert.ok(alive.some((p) => p.env.includes("POOL_JOB_TAG=sB:1")));
    assert.ok(alive.some((p) => !p.env.some((e) => e.startsWith("POOL_JOB_TAG="))));
    await fail(spawnAs("sA", 2), "stale_epoch");
    assert.equal(registry[0]!.sessionId, "sB");
    assert.deepEqual(await det("sB", 1), { detached: true, stale: false, killed: 1 });
    assert.equal(registry[0]!.sessionId, undefined);
  });

  it("idle stop after inactivityMs; running jobs extend idle; persistence none is destroyed", async () => {
    await call("sandbox.ensure", ensureArgs("i1", { inactivityMs: 10_000 }));
    await call("sandbox.ensure", ensureArgs("i2", { inactivityMs: 10_000, persistence: "none" }));
    fake.behavior = (cmd) => (cmd[0] === "forever" ? { hang: true } : undefined);
    const job = (await call("process.spawn", { key: "i1", argv: ["forever"] })).result.processId;

    clock += 30_000;
    await driver.sweep();
    assert.equal(fake.container("i1")!.running, true, "tracked job keeps it alive");
    assert.equal(fake.container("i2"), undefined, "none sandbox destroyed when idle");
    assert.equal(fake.volumes.has("ws-i2"), false);

    await call("process.kill", { key: "i1", processId: job });
    await call("process.wait", { key: "i1", processId: job });
    clock += 5_000;
    await driver.sweep();
    assert.equal(fake.container("i1")!.running, true, "job end counts as activity");
    clock += 11_000;
    await driver.sweep();
    assert.equal(fake.container("i1")!.running, false);
    assert.ok(fake.volumes.has("ws-i1"), "volume kept");
    assert.equal(driver.capacity().active, 0);
  });

  it("reconciles from container labels after an orchestrator restart without duplicates", async () => {
    await call("sandbox.ensure", ensureArgs("r1", { inactivityMs: 20_000 }));
    await call("sandbox.ensure", ensureArgs("r2", { persistence: "none" }));
    await call("sandbox.attach", { resource: "workspace", key: "r1", sessionId: "sess", epoch: 4 });
    // a stopped throw-away sandbox left behind by a crash
    await call("sandbox.ensure", ensureArgs("r3", { persistence: "none" }));
    fake.container("r3")!.running = false;
    const created = fake.calls("POST /containers/create").length;

    await driver.stop();
    registry = [];
    const d2 = mk();
    await d2.start();
    assert.deepEqual(d2.capacity(), { max: 3, active: 2 });
    assert.deepEqual(d2.sandboxes().map((s) => s.key).sort(), ["r1", "r2"]);
    assert.equal(fake.container("r3"), undefined, "orphaned stopped none sandbox reclaimed");
    assert.equal(registry.length, 2);
    assert.deepEqual(registry.find((e) => e.key === "r1")!.sessionId, "sess");
    assert.equal(registry.find((e) => e.key === "r1")!.epoch, 4);

    // fence state survived through the in-container mirror
    fake.behavior = () => undefined;
    await fail(call("process.spawn", { key: "r1", argv: ["echo"], context: { sessionId: "sess", epoch: 3 } }, d2), "stale_epoch");
    await call("process.spawn", { key: "r1", argv: ["echo"], context: { sessionId: "sess", epoch: 4 } }, d2);
    // ensure after restart is warm and creates nothing new
    assert.equal((await call("sandbox.ensure", ensureArgs("r1"), d2)).result.restored, "warm");
    assert.equal(fake.calls("POST /containers/create").length, created);
    await d2.stop();
  });

  it("files: write/read/list/info with the 64 KiB cap, plus streaming", async () => {
    await call("sandbox.ensure", ensureArgs("fs1"));
    const b64 = (s: string | Buffer) => Buffer.from(s).toString("base64");
    await call("files.write", { key: "fs1", path: "/workspace/dir/x.txt", base64: b64("abc") });
    await call("files.write", { key: "fs1", path: "/workspace/y.txt", base64: b64("12345") });
    assert.deepEqual((await call("files.list", { key: "fs1", path: "/workspace" })).result.entries, ["dir/", "y.txt"]);
    assert.deepEqual((await call("files.info", { key: "fs1", path: "/workspace/y.txt" })).result, { path: "/workspace/y.txt", size: 5 });
    await fail(call("files.read", { key: "fs1", path: "/workspace/missing" }), "invalid_args");
    await fail(call("files.write", { key: "fs1", path: "/workspace/big", base64: b64(Buffer.alloc(64 * 1024 + 1)) }), "invalid_args");
    await call("files.write", { key: "fs1", path: "/workspace/max", base64: b64(Buffer.alloc(64 * 1024, 1)) });
    assert.equal(Buffer.from((await call("files.read", { key: "fs1", path: "/workspace/max" })).result.base64, "base64").length, 64 * 1024);
    // a file that grew past the cap outside the API
    fake.volumes.get("ws-fs1")!.files.set("/workspace/huge", Buffer.alloc(300_000, 2));
    await fail(call("files.read", { key: "fs1", path: "/workspace/huge" }), "invalid_args");
    const s = await call("files.stream", { key: "fs1", path: "/workspace/huge" });
    let n = 0;
    for await (const c of s.body!) n += c.length;
    assert.equal(n, 300_000);
    await fail(call("files.stream", { key: "fs1", path: "/workspace/none" }), "invalid_args");
  });

  it("port.fetch relays an in-network HTTP request and streams the body", async () => {
    await call("sandbox.ensure", ensureArgs("p1"));
    fake.container("p1")!.ip = "127.0.0.1";
    // the driver reads the IP at ensure; refresh via warm ensure
    await driver.reconcile();
    const upstream = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        res.writeHead(201, { "x-seen-path": req.url!, "content-type": "text/plain" });
        res.write("echo:" + Buffer.concat(chunks).toString());
        res.end("|done");
      });
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
    const port = (upstream.address() as any).port;
    try {
      const out = await call("port.fetch", { key: "p1", port, method: "POST", path: "/a?b=1", headers: [["content-type", "text/plain"]], body: Buffer.from("payload").toString("base64") });
      assert.equal(out.result.status, 201);
      assert.ok(out.result.headers.some(([k, v]) => k.toLowerCase() === "x-seen-path" && v === "/a?b=1"));
      let body = "";
      for await (const c of out.body!) body += Buffer.from(c).toString();
      assert.equal(body, "echo:payload|done");
      await fail(call("port.fetch", { key: "p1", port: 0, method: "GET", path: "/", headers: [] }), "invalid_args");
    } finally {
      upstream.closeAllConnections();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });

  it("keeps working when the egress registry is down (resynced later)", async () => {
    syncFails = true;
    await call("sandbox.ensure", ensureArgs("e1"));
    assert.equal(fake.container("e1")!.running, true);
    syncFails = false;
    await driver.sweep();
    assert.equal(registry.length, 1);
  });

  it("surfaces start failures: restore_failed when a volume existed", async () => {
    await call("sandbox.ensure", ensureArgs("s1"));
    await call("sandbox.stop", { resource: "workspace", key: "s1" });
    fake.failStart = true;
    await fail(call("sandbox.ensure", ensureArgs("s1")), "restore_failed");
    assert.equal(driver.capacity().active, 0);
  });
});
