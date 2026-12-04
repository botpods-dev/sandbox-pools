/**
 * Orchestrator wiring without Docker: enrollment and the tunnel go through the egress platform-proxy (CONNECT),
 * the driver talks to a fake Docker, and sandbox IPs land in the real egress registry API.
 */
import assert from "node:assert/strict";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { TunnelClient } from "@botpods-dev/sandbox-pool-agent";
import { IpRegistry, createPlatformProxy, createRegistryApi, listen } from "@botpods-dev/sandbox-pool-agent";
import { ensureIdentity } from "@botpods-dev/sandbox-pool-agent";
import { FakePlatform } from "../../../packages/pool-agent/test/fake-platform";
import { loadOrchestratorConfig } from "../src/config";
import { DockerClient } from "../src/docker-api";
import { DockerDriver } from "../src/docker-driver";
import { HttpRegistrySink } from "../src/registry-client";
import { FakeDocker } from "./fake-docker";

describe("orchestrator wiring", () => {
  const platform = new FakePlatform();
  const docker = new FakeDocker();
  const registry = new IpRegistry();
  const apis: Array<{ close(cb: () => void): unknown; closeAllConnections(): void }> = [];
  let client: TunnelClient | undefined;

  before(async () => {
    await platform.start();
    await docker.start();
  });
  after(async () => {
    await client?.stop();
    for (const s of apis) {
      s.closeAllConnections();
      await new Promise<void>((r) => s.close(r));
    }
    await docker.stop();
    await platform.stop();
  });

  it("enrolls and connects through the platform proxy, and ensure registers the sandbox IP with the egress", async () => {
    const platformHostPort = new URL(platform.url).host;
    const proxy = createPlatformProxy({ allow: [platformHostPort] });
    const api = createRegistryApi(registry);
    apis.push(proxy, api);
    const proxyPort = (await listen(proxy, { host: "127.0.0.1", port: 0 })).port;
    const apiPort = (await listen(api, { host: "127.0.0.1", port: 0 })).port;
    const transport = { proxy: `http://127.0.0.1:${proxyPort}` };

    const dir = await mkdtemp(path.join(tmpdir(), "wiring-"));
    const identity = await ensureIdentity({ dir, platformUrl: platform.url, token: platform.validToken, connectorVersion: "0.1.0", transport });
    assert.equal(identity.poolId, platform.poolId);

    const cfg = loadOrchestratorConfig({ POOL_IMAGE: "img:1", POOL_MAX_SANDBOXES: "2" } as NodeJS.ProcessEnv);
    assert.equal(cfg.platformUrl, "https://platform.botpods.app");
    assert.equal(cfg.platformProxy, "http://egress-control:3129");
    assert.equal(cfg.driver.maxSandboxes, 2);
    assert.throws(() => loadOrchestratorConfig({} as NodeJS.ProcessEnv), /POOL_IMAGE/);

    const driver = new DockerDriver({
      docker: new DockerClient(docker.url),
      config: { ...cfg.driver, poolId: identity.poolId },
      registry: new HttpRegistrySink(`http://127.0.0.1:${apiPort}`),
      sweepMs: 0,
    });
    await driver.start();
    client = new TunnelClient({
      platformUrl: platform.url, poolId: identity.poolId, keyId: identity.orchestratorKeyId, privateKey: identity.orchestrator.privateKey,
      version: "0.1.0", driver, transport, statusMinIntervalMs: 100,
    });
    client.start();
    await platform.until(() => platform.frames.find((f) => f.t === "hello"));

    const res = await platform.call("sandbox.ensure", { resource: "workspace", key: "w1", persistence: "pool-volume", inactivityMs: 60_000 });
    assert.equal(res.ok, true, JSON.stringify(res));
    const ip = docker.container("w1")!.ip;
    assert.deepEqual(registry.get(ip), { resource: "workspace", key: "w1" });
    // capacity shows up in a status frame
    await platform.until(() => (platform.frames.filter((f) => f.t === "status") as any[]).some((f) => f.capacity.active === 1 && f.sandboxes.length === 1));

    await platform.call("sandbox.stop", { resource: "workspace", key: "w1" });
    assert.equal(registry.get(ip), undefined, "deregistered");
    await driver.stop();
  });
});
