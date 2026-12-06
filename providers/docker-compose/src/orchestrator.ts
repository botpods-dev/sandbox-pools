import { readFile } from "node:fs/promises";
import { TunnelClient } from "@botpods-dev/sandbox-pool-agent";
import { ensureIdentity, EnrollmentError } from "@botpods-dev/sandbox-pool-agent";
import { createLogger } from "@botpods-dev/sandbox-pool-agent";
import { sleep } from "@botpods-dev/sandbox-pool-agent";
import { CONNECTOR_VERSION, loadOrchestratorConfig } from "./config";
import { DockerClient } from "./docker-api";
import { DockerDriver } from "./docker-driver";
import { HttpRegistrySink } from "./registry-client";

/** `unconfined`, or the compact JSON of a seccomp profile file. A missing or malformed profile is fatal: never start browsers on a guess. */
export async function loadBrowserSeccomp(source: string): Promise<string> {
  if (source === "unconfined") return "unconfined";
  return JSON.stringify(JSON.parse(await readFile(source, "utf8")));
}

export async function runOrchestrator(): Promise<void> {
  const log = createLogger({ component: "orchestrator" });
  const cfg = loadOrchestratorConfig();
  if (cfg.warmPool > 0) log.warn("WARM_POOL is not implemented in this version and is ignored", { warmPool: cfg.warmPool });

  // Platform traffic goes through the egress control-interface CONNECT proxy (allowlisted to the platform host only).
  const transport = cfg.platformProxy ? { proxy: cfg.platformProxy } : undefined;
  let identity;
  try {
    identity = await ensureIdentity({ dir: cfg.identityDir, platformUrl: cfg.platformUrl, token: cfg.token, connectorVersion: CONNECTOR_VERSION, transport, log });
  } catch (e) {
    log.error("enrollment failed", { error: (e as Error).message });
    // do not hot-loop on a bad/spent token: compose restarts the container after we exit
    await sleep(e instanceof EnrollmentError && e.status === 401 ? 60_000 : 5_000);
    process.exit(1);
  }

  const browserSeccomp = cfg.driver.browserImage ? await loadBrowserSeccomp(cfg.browserSeccomp) : undefined;
  const driver = new DockerDriver({
    docker: new DockerClient(cfg.dockerHost),
    config: { ...cfg.driver, poolId: identity.poolId, ...(browserSeccomp ? { browserSeccomp } : {}) },
    registry: new HttpRegistrySink(cfg.registryUrl),
    log: log.child({ part: "driver" }),
  });
  await driver.start();

  const client = new TunnelClient({
    platformUrl: cfg.platformUrl,
    poolId: identity.poolId,
    keyId: identity.orchestratorKeyId,
    privateKey: identity.orchestrator.privateKey,
    version: CONNECTOR_VERSION,
    driver,
    transport,
    log: log.child({ part: "tunnel" }),
  });
  client.on("fatal", () => log.error("pool was revoked or the protocol is incompatible; the connector will not reconnect. Re-enroll with a new POOL_TOKEN or upgrade."));
  client.start();
  log.info("orchestrator started", { poolId: identity.poolId, image: cfg.driver.image, browserImage: cfg.driver.browserImage ?? null, maxSandboxes: cfg.driver.maxSandboxes, runtime: cfg.driver.runtime ?? "default" });

  const shutdown = async () => {
    await client.stop();
    await driver.stop();
    process.exit(0);
  };
  process.on("SIGTERM", () => void shutdown());
  process.on("SIGINT", () => void shutdown());
}
