import assert from "node:assert/strict";
import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, afterEach, beforeEach, describe, it } from "node:test";
import { generateSigningKeyPair, type PoolOp, type PoolOpArgs } from "@botpods-dev/sandbox-pool-protocol";
import { DriverError, type OpContext, type OpOutput, type SandboxDriver } from "../src/driver";
import { EnrollmentError, ensureIdentity, loadEgressIdentity, loadIdentity } from "../src/identity";
import { TunnelClient } from "../src/connector";
import { FakePlatform } from "./fake-platform";

class MockDriver implements SandboxDriver {
  name = "mock";
  capabilities = ["workspace" as const];
  instances?: Array<{ name: string; cpus: number; memoryMb: number; pids?: number }>;
  onChange: (() => void) | null = null;
  active = 0;
  calls: Array<{ op: string; args: unknown }> = [];
  handler: (op: PoolOp, args: any, ctx: OpContext) => Promise<any> = async () => ({ result: {} });
  async start() {}
  async stop() {}
  capacity() {
    return { max: 4, active: this.active };
  }
  sandboxes() {
    return [];
  }
  async invoke<O extends PoolOp>(op: O, args: PoolOpArgs[O], ctx: OpContext): Promise<OpOutput<O>> {
    this.calls.push({ op, args });
    return this.handler(op, args, ctx) as Promise<OpOutput<O>>;
  }
}

describe("enrollment", () => {
  let platform: FakePlatform;
  let dir: string;
  beforeEach(async () => {
    platform = new FakePlatform();
    await platform.start();
    dir = await mkdtemp(path.join(tmpdir(), "pool-id-"));
  });
  afterEach(async () => platform.stop());

  it("enrolls once, persists identity, never needs the token again", async () => {
    const id = await ensureIdentity({ dir, platformUrl: platform.url, token: platform.validToken, connectorVersion: "0.1.0" });
    assert.equal(id.poolId, platform.poolId);
    const req = platform.enrollRequests[0]!;
    assert.equal(req.protocol, 1);
    assert.equal(req.orchestrator.publicKey, id.orchestrator.publicKey);
    assert.ok(req.egress.encryptionKey && req.egress.publicKey && req.egress.publicKey !== req.orchestrator.publicKey);

    for (const f of ["pool.json", "orchestrator.json", "egress/egress.json"]) {
      assert.equal((await stat(path.join(dir, f))).mode & 0o777, 0o600, f);
    }
    await assert.rejects(stat(path.join(dir, "pending.json")));
    const egress = await loadEgressIdentity(path.join(dir, "egress"));
    assert.equal(egress?.keyId, platform.egressKeyId);
    assert.equal(egress?.sealing.publicKey, req.egress.encryptionKey);

    // restart: no token, no network call
    const again = await ensureIdentity({ dir, platformUrl: "http://127.0.0.1:1", connectorVersion: "0.1.0" });
    assert.equal(again.poolId, id.poolId);
    assert.equal(platform.enrollRequests.length, 1);
    assert.deepEqual((await loadIdentity(dir))?.orchestrator, id.orchestrator);
  });

  it("fails clearly without a token on first boot and keeps keys on a rejected token", async () => {
    await assert.rejects(ensureIdentity({ dir, platformUrl: platform.url, connectorVersion: "0.1.0" }), /POOL_TOKEN is required/);
    await assert.rejects(
      ensureIdentity({ dir, platformUrl: platform.url, token: "sbpr_wrong", connectorVersion: "0.1.0" }),
      (e: unknown) => e instanceof EnrollmentError && e.status === 401,
    );
    const pending = JSON.parse(await readFile(path.join(dir, "pending.json"), "utf8"));
    await ensureIdentity({ dir, platformUrl: platform.url, token: platform.validToken, connectorVersion: "0.1.0" });
    // the retry reused the generated keys
    assert.equal(platform.enrollRequests.at(-1)!.orchestrator.publicKey, pending.orchestrator.publicKey);
  });
});

describe("tunnel client", () => {
  let platform: FakePlatform;
  let driver: MockDriver;
  let client: TunnelClient;
  let priv: string;
  const make = async (extra: Partial<ConstructorParameters<typeof TunnelClient>[0]> = {}) => {
    client = new TunnelClient({
      platformUrl: platform.url,
      poolId: platform.poolId,
      keyId: platform.orchestratorKeyId,
      privateKey: priv,
      version: "0.1.0",
      driver,
      backoff: { baseMs: 20, maxMs: 80 },
      ...extra,
    });
    client.start();
    await platform.until(() => platform.frames.find((f) => f.t === "hello"));
  };

  beforeEach(async () => {
    platform = new FakePlatform();
    await platform.start();
    const pair = await generateSigningKeyPair();
    platform.orchestratorPublicKey = pair.publicKey;
    priv = pair.privateKey;
    driver = new MockDriver();
  });
  afterEach(async () => {
    await client?.stop();
    await platform.stop();
  });
  after(() => undefined);

  it("connects with a challenge signature, sends hello, accepts welcome", async () => {
    await make();
    const hello = platform.frames.find((f) => f.t === "hello") as any;
    assert.equal(hello.protocol, 1);
    assert.equal(hello.driver, "mock");
    assert.deepEqual(hello.capabilities, ["workspace"]);
    assert.deepEqual(hello.capacity, { max: 4, active: 0 });
    await platform.until(() => client.connected);
  });

  it("omits hello.instances when the driver reports none", async () => {
    await make();
    assert.equal("instances" in (platform.frames.find((f) => f.t === "hello") as any), false);
  });

  it("reports the driver's instance types in hello", async () => {
    driver.instances = [{ name: "basic", cpus: 0.5, memoryMb: 1024, pids: 512 }];
    await make();
    const hello = platform.frames.find((f) => f.t === "hello") as any;
    assert.deepEqual(hello.instances, [{ name: "basic", cpus: 0.5, memoryMb: 1024, pids: 512 }]);
  });

  it("dispatches requests to the driver and returns results and typed errors", async () => {
    await make();
    driver.handler = async (op, args) => {
      if (op === "files.read") throw new DriverError("sandbox_not_found", "no such sandbox");
      return { result: { echoed: args } };
    };
    const ok = await platform.call("sandbox.attach", { resource: "workspace", key: "k1", sessionId: "s", epoch: 3 });
    assert.equal(ok.ok, true);
    assert.deepEqual(ok.result, { echoed: { resource: "workspace", key: "k1", sessionId: "s", epoch: 3 } });
    const bad = await platform.call("files.read", { key: "k1", path: "/x" });
    assert.equal(bad.ok, false);
    assert.equal(bad.error!.code, "sandbox_not_found");
    driver.handler = async () => {
      throw new Error("boom");
    };
    const internal = await platform.call("process.kill", { key: "k1", processId: "p" });
    assert.equal(internal.error!.code, "internal");
  });

  it("enforces request deadlines", async () => {
    await make();
    driver.handler = (_op, _a, ctx) => new Promise((_, rej) => ctx.signal.addEventListener("abort", () => rej(new Error("aborted"))));
    const r = await platform.call("process.wait", { key: "k", processId: "p" }, 80);
    assert.equal(r.error!.code, "command_timeout");
  });

  it("streams chunks within the credit window and resumes on credit", async () => {
    await make();
    const total = 3 * 1024 * 1024; // window is 1 MiB
    driver.handler = async () => ({
      result: {},
      body: (async function* () {
        for (let sent = 0; sent < total; sent += 300_000) yield new Uint8Array(Math.min(300_000, total - sent)).fill(7);
      })(),
    });
    const id = platform.req("files.stream", { key: "k", path: "/big" });
    assert.equal((await platform.res(id)).ok, true);
    await platform.until(() => platform.chunkBytes(id) >= 1024 * 1024 - 1);
    await new Promise((r) => setTimeout(r, 100));
    // blocked on credit: never exceeds the initial window
    assert.ok(platform.chunkBytes(id) <= 1024 * 1024, `sent ${platform.chunkBytes(id)}`);
    assert.ok(platform.chunks.every((c) => c.payload.length <= 256 * 1024));
    assert.equal(platform.hasEnd(id), false);
    platform.credit(id, 1024 * 1024);
    await platform.until(() => platform.chunkBytes(id) >= 2 * 1024 * 1024 - 1);
    platform.credit(id, 2 * 1024 * 1024);
    await platform.until(() => platform.hasEnd(id));
    assert.equal(platform.chunkBytes(id), total);
    const seqs = platform.chunks.filter((c) => c.id === id).map((c) => c.seq);
    assert.deepEqual(seqs, seqs.map((_, i) => i));
    assert.ok(platform.chunks.every((c) => c.stream === "data"));
  });

  it("cancel aborts the op and a blocked stream", async () => {
    await make();
    let aborted = false;
    driver.handler = (_op, _a, ctx) =>
      new Promise((_, rej) =>
        ctx.signal.addEventListener("abort", () => {
          aborted = true;
          rej(new Error("x"));
        }),
      );
    const id = platform.req("process.wait", { key: "k", processId: "p" });
    await platform.until(() => driver.calls.length === 1);
    platform.cancel(id);
    const r = await platform.res(id);
    assert.equal(r.error!.code, "cancelled");
    assert.ok(aborted);

    // stream blocked on credit
    driver.handler = async () => ({ result: {}, body: (async function* () { for (;;) yield new Uint8Array(200_000); })() });
    const sid = platform.req("files.stream", { key: "k", path: "/inf" });
    await platform.res(sid);
    await platform.until(() => platform.chunkBytes(sid) > 900_000);
    platform.cancel(sid);
    await new Promise((r) => setTimeout(r, 100));
    const after = platform.chunkBytes(sid);
    platform.credit(sid, 10_000_000);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(platform.chunkBytes(sid), after, "no chunks after cancel");
  });

  it("sends at most one status frame per interval, only on change", async () => {
    await make({ statusMinIntervalMs: 300 });
    await platform.until(() => platform.frames.find((f) => f.t === "status")); // initial
    const count = () => platform.frames.filter((f) => f.t === "status").length;
    const before = count();
    for (let i = 1; i <= 5; i++) {
      driver.active = i;
      driver.onChange?.();
    }
    await new Promise((r) => setTimeout(r, 100));
    assert.ok(count() - before <= 1);
    await platform.until(() => count() - before === 1);
    await new Promise((r) => setTimeout(r, 350));
    assert.equal(count() - before, 1, "burst coalesced into one trailing status");
    const last = platform.frames.filter((f) => f.t === "status").at(-1) as any;
    assert.equal(last.capacity.active, 5);
  });

  it("keepalive uses protocol pings only", async () => {
    await make({ pingIntervalMs: 40 });
    await platform.until(() => platform.pings >= 2);
    const kinds = new Set(platform.frames.map((f) => f.t));
    assert.deepEqual([...kinds].sort(), ["hello", "status"].sort());
  });

  it("reconnects with backoff after a drop and after a refused connect", async () => {
    await make();
    await platform.until(() => client.connected);
    platform.rejectConnect = 503;
    platform.conn!.terminate();
    await platform.until(() => platform.connectAttempts >= 3);
    platform.rejectConnect = null;
    await platform.until(() => platform.frames.find((f) => f.t === "hello"));
    await platform.until(() => client.connected);
    // still serving requests on the new connection
    const r = await platform.call("sandbox.stop", { resource: "workspace", key: "k" });
    assert.equal(r.ok, true);
  });

  it("stops reconnecting when the pool is revoked (close 4403)", async () => {
    await make();
    let fatal = false;
    client.on("fatal", () => (fatal = true));
    platform.conn!.close(4403, "revoked");
    await platform.until(() => fatal);
    const attempts = platform.connectAttempts;
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(platform.connectAttempts, attempts);
  });
});
