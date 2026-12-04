import dns from "node:dns";
import net from "node:net";
import { ensureCa, publishCaCert } from "@botpods-dev/sandbox-pool-agent";
import { createEgressInterceptor } from "@botpods-dev/sandbox-pool-agent";
import { createLeafIssuer } from "@botpods-dev/sandbox-pool-agent";
import { createPlatformClient } from "@botpods-dev/sandbox-pool-agent";
import { IpRegistry, createPlatformProxy, createRegistryApi, createSandboxProxy, listen } from "@botpods-dev/sandbox-pool-agent";
import { loadEgressIdentity } from "@botpods-dev/sandbox-pool-agent";
import { createLogger } from "@botpods-dev/sandbox-pool-agent";
import { sleep } from "@botpods-dev/sandbox-pool-agent";
import { loadEgressConfig } from "./config";

/**
 * Resolves the address to bind to. Compose gives the egress service one network alias per network
 * (egress-sandbox on `sandbox`, egress-control on `control`); resolving the alias from inside the container
 * yields the egress' own address on exactly that network, so each listener binds to ONE interface only.
 */
async function resolveBind(explicit: string | null, alias: string): Promise<string> {
  if (explicit) return explicit;
  for (let i = 0; i < 60; i++) {
    try {
      const r = await dns.promises.lookup(alias, { family: 4 });
      if (net.isIPv4(r.address)) return r.address;
    } catch {
      /* DNS not ready yet */
    }
    await sleep(1000);
  }
  throw new Error(`could not resolve ${alias}; set EGRESS_*_BIND explicitly`);
}

export async function runEgress(): Promise<void> {
  const log = createLogger({ component: "egress" });
  const cfg = loadEgressConfig();

  const ca = await ensureCa(cfg.caDir, log);
  await publishCaCert(cfg.caDir, cfg.publishDir); // only ca.crt leaves the egress-ca volume
  log.info("egress CA ready", { created: ca.created });

  // The egress keys appear in the (read-only) identity volume only once the orchestrator has enrolled, which happens
  // AFTER this service is healthy. Load them lazily; until then every swap/snapshot fails closed (502).
  const platformClient = createPlatformClient({
    platformUrl: cfg.platformUrl,
    identity: async () => {
      const id = await loadEgressIdentity(cfg.identityDir).catch(() => null);
      if (id) log.info("egress identity loaded", { poolId: id.poolId });
      return id;
    },
    log,
  });
  const interceptor = createEgressInterceptor({ leaf: await createLeafIssuer(ca), platform: platformClient, log });

  const sandboxBind = await resolveBind(cfg.sandboxBind, cfg.sandboxAlias);
  const controlBind = await resolveBind(cfg.controlBind, cfg.controlAlias);
  if (sandboxBind === controlBind) throw new Error("sandbox and control bind addresses must differ");

  const registry = new IpRegistry();
  const platform = new URL(cfg.platformUrl);
  const platformPort = Number(platform.port || (platform.protocol === "https:" ? 443 : 80));

  const servers = [
    { name: "sandbox-proxy", server: createSandboxProxy({ registry, listen: { host: sandboxBind, port: cfg.proxyPort }, intercept: interceptor.intercept, http: interceptor.http, log }), host: sandboxBind, port: cfg.proxyPort },
    { name: "registry-api", server: createRegistryApi(registry, log), host: controlBind, port: cfg.registryPort },
    { name: "platform-proxy", server: createPlatformProxy({ allow: [`${platform.hostname}:${platformPort}`], log }), host: controlBind, port: cfg.platformProxyPort },
  ];
  for (const s of servers) {
    await listen(s.server, { host: s.host, port: s.port });
    log.info("listening", { name: s.name, host: s.host, port: s.port });
  }
  const stop = () => {
    for (const s of servers) s.server.close();
    interceptor.close();
    process.exit(0);
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}

/** `healthcheck` subcommand used by compose. */
export async function healthcheck(): Promise<void> {
  const cfg = loadEgressConfig();
  const host = await resolveBind(cfg.controlBind, cfg.controlAlias);
  const res = await fetch(`http://${host}:${cfg.registryPort}/healthz`, { signal: AbortSignal.timeout(3000) });
  process.exit(res.ok ? 0 : 1);
}
