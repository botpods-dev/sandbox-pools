export const CONNECTOR_VERSION = "0.1.0";
export const DEFAULT_PLATFORM_URL = "https://platform.botpods.app";

export interface Limits {
  cpus: number;
  memoryMb: number;
  pids: number;
}

/** Resource presets for the `instance` names the platform can send in `sandbox.ensure`. */
export const INSTANCE_PRESETS: Record<string, Limits> = {
  lite: { cpus: 0.25, memoryMb: 256, pids: 256 },
  basic: { cpus: 0.5, memoryMb: 1024, pids: 512 },
  "standard-1": { cpus: 0.5, memoryMb: 4096, pids: 1024 },
  "standard-2": { cpus: 1, memoryMb: 6144, pids: 2048 },
  "standard-3": { cpus: 2, memoryMb: 8192, pids: 2048 },
  "standard-4": { cpus: 4, memoryMb: 12288, pids: 4096 },
};

export interface DriverConfig {
  poolId: string;
  /** Image used for sandbox containers (the pool image itself). */
  image: string;
  sandboxNetwork: string;
  /** Volume holding only ca.crt; mounted read-only into sandboxes. */
  caVolume: string;
  maxSandboxes: number;
  /** e.g. "runsc" for gVisor. */
  runtime?: string;
  /** Proxy URL as seen from inside a sandbox. */
  proxyUrl: string;
  defaults: Limits;
  tmpfsMb: number;
  /** Seconds to wait for a graceful stop. */
  stopTimeoutSeconds: number;
  /** Image browser sandboxes start from (the `browser` target of the pool Dockerfile). Unset = this pool has no browser capability. */
  browserImage?: string;
  /**
   * Value after `seccomp=` in the browser container's SecurityOpt: `unconfined` or the profile JSON itself. Chromium's own
   * sandbox needs user namespaces, which Docker's default profile denies (README "Browser sandboxes").
   */
  browserSeccomp?: string;
  /** Port of the action service inside a browser sandbox (the protocol constant; overridable only by tests). */
  browserServicePort?: number;
}

function int(env: NodeJS.ProcessEnv, name: string, def: number, min: number, max: number): number {
  const raw = env[name];
  if (raw === undefined || raw === "") return def;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) throw new Error(`${name} must be a number between ${min} and ${max}`);
  return n;
}

export interface OrchestratorConfig {
  platformUrl: string;
  token?: string;
  identityDir: string;
  dockerHost: string;
  /** HTTP CONNECT proxy for platform traffic (the egress control interface). */
  platformProxy?: string;
  registryUrl: string;
  driver: Omit<DriverConfig, "poolId">;
  warmPool: number;
  /** `POOL_BROWSER_SECCOMP`: `unconfined`, or a path to a seccomp profile JSON (default: the one shipped in the image). */
  browserSeccomp: string;
}

export function loadOrchestratorConfig(env: NodeJS.ProcessEnv = process.env): OrchestratorConfig {
  const image = env.POOL_IMAGE;
  if (!image) throw new Error("POOL_IMAGE is required (the compose bundle sets it)");
  return {
    platformUrl: env.PLATFORM_URL || DEFAULT_PLATFORM_URL,
    token: env.POOL_TOKEN || undefined,
    identityDir: env.IDENTITY_DIR || "/identity",
    dockerHost: env.DOCKER_HOST || "tcp://socket-proxy:2375",
    platformProxy: env.PLATFORM_PROXY === "" ? undefined : env.PLATFORM_PROXY ?? "http://egress-control:3129",
    registryUrl: env.EGRESS_REGISTRY_URL || "http://egress-control:9101",
    warmPool: int(env, "WARM_POOL", 0, 0, 100),
    browserSeccomp: env.POOL_BROWSER_SECCOMP || "/opt/pool/seccomp-browser.json",
    driver: {
      image,
      browserImage: env.POOL_BROWSER_IMAGE || undefined,
      sandboxNetwork: env.SANDBOX_NETWORK || "sandbox-pool-sandbox",
      caVolume: env.CA_VOLUME || "sandbox-pool-ca",
      maxSandboxes: int(env, "POOL_MAX_SANDBOXES", 10, 1, 1000),
      runtime: env.POOL_RUNTIME ? env.POOL_RUNTIME : undefined,
      proxyUrl: env.SANDBOX_PROXY_URL || "http://egress-sandbox:3128",
      defaults: {
        cpus: int(env, "POOL_DEFAULT_CPUS", 1, 0.1, 64),
        memoryMb: int(env, "POOL_DEFAULT_MEMORY_MB", 2048, 128, 262144),
        pids: int(env, "POOL_DEFAULT_PIDS", 1024, 32, 65536),
      },
      tmpfsMb: int(env, "POOL_TMPFS_MB", 256, 16, 8192),
      stopTimeoutSeconds: 10,
    },
  };
}

export interface EgressConfig {
  platformUrl: string;
  caDir: string;
  publishDir: string;
  identityDir: string;
  sandboxBind: string | null;
  controlBind: string | null;
  sandboxAlias: string;
  controlAlias: string;
  proxyPort: number;
  registryPort: number;
  platformProxyPort: number;
}

export function loadEgressConfig(env: NodeJS.ProcessEnv = process.env): EgressConfig {
  return {
    platformUrl: env.PLATFORM_URL || DEFAULT_PLATFORM_URL,
    caDir: env.EGRESS_CA_DIR || "/egress-ca",
    publishDir: env.POOL_CA_DIR || "/pool-ca",
    identityDir: env.EGRESS_IDENTITY_DIR || "/identity-egress",
    sandboxBind: env.EGRESS_SANDBOX_BIND || null,
    controlBind: env.EGRESS_CONTROL_BIND || null,
    sandboxAlias: env.EGRESS_SANDBOX_ALIAS || "egress-sandbox",
    controlAlias: env.EGRESS_CONTROL_ALIAS || "egress-control",
    proxyPort: int(env, "EGRESS_PROXY_PORT", 3128, 1, 65535),
    registryPort: int(env, "EGRESS_REGISTRY_PORT", 9101, 1, 65535),
    platformProxyPort: int(env, "EGRESS_PLATFORM_PROXY_PORT", 3129, 1, 65535),
  };
}
