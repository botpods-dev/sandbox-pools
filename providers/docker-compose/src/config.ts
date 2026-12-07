import { INSTANCE_NAME_RE, MAX_INSTANCE_TYPES, type PoolInstanceType } from "@botpods-dev/sandbox-pool-protocol";
import { DriverError } from "@botpods-dev/sandbox-pool-agent";

export const CONNECTOR_VERSION = "0.1.0";
export const DEFAULT_PLATFORM_URL = "https://platform.botpods.app";

/** A configured instance size with every limit resolved. */
export type InstanceLimits = Required<PoolInstanceType>;

export const DEFAULT_PIDS = 1024;

/** Built-in size list used when POOL_INSTANCE_TYPES is unset. */
export const DEFAULT_INSTANCE_TYPES: InstanceLimits[] = [
  { name: "lite", cpus: 0.0625, memoryMb: 256, pids: 256 },
  { name: "basic", cpus: 0.25, memoryMb: 1024, pids: 512 },
  { name: "standard-1", cpus: 0.5, memoryMb: 4096, pids: 1024 },
  { name: "standard-2", cpus: 1, memoryMb: 6144, pids: 2048 },
  { name: "standard-3", cpus: 2, memoryMb: 8192, pids: 2048 },
  { name: "standard-4", cpus: 4, memoryMb: 12288, pids: 4096 },
];

export const DEFAULT_INSTANCE_NAME = "basic";
export const DEFAULT_BROWSER_INSTANCE_NAME = "standard-1";

/** Parse and validate POOL_INSTANCE_TYPES (JSON array). Throws a descriptive Error. */
export function parseInstanceTypes(raw: string | undefined): InstanceLimits[] {
  if (raw === undefined || raw.trim() === "") return DEFAULT_INSTANCE_TYPES.map((i) => ({ ...i }));
  const fail = (m: string): never => {
    throw new Error(`POOL_INSTANCE_TYPES invalid: ${m}`);
  };
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return fail("not valid JSON (expected an array like [{\"name\":\"basic\",\"cpus\":0.5,\"memoryMb\":1024}])");
  }
  if (!Array.isArray(v)) return fail("must be a JSON array");
  if (v.length < 1 || v.length > MAX_INSTANCE_TYPES) return fail(`must have 1 to ${MAX_INSTANCE_TYPES} entries`);
  const seen = new Set<string>();
  return v.map((e, i) => {
    if (typeof e !== "object" || e === null || Array.isArray(e)) return fail(`entry ${i} must be an object`);
    const o = e as Record<string, unknown>;
    const name = o.name;
    if (typeof name !== "string" || !INSTANCE_NAME_RE.test(name)) return fail(`entry ${i}: name must match ${INSTANCE_NAME_RE}`);
    if (seen.has(name)) return fail(`duplicate name "${name}"`);
    seen.add(name);
    const cpus = o.cpus;
    if (typeof cpus !== "number" || !Number.isFinite(cpus) || cpus < 0.01 || cpus > 256) return fail(`"${name}": cpus must be a number between 0.01 and 256`);
    const mem = o.memoryMb;
    if (typeof mem !== "number" || !Number.isInteger(mem) || mem < 64 || mem > 1048576) return fail(`"${name}": memoryMb must be an integer between 64 and 1048576`);
    const pids = o.pids === undefined ? DEFAULT_PIDS : o.pids;
    if (typeof pids !== "number" || !Number.isInteger(pids) || pids < 16 || pids > 1048576) return fail(`"${name}": pids must be an integer between 16 and 1048576`);
    return { name, cpus, memoryMb: mem, pids };
  });
}

/** Limits for an `instance` arg: a known name, or the given default name when omitted; unknown fails `invalid_args`. */
export function resolveInstance(cfg: Pick<DriverConfig, "instances">, instance: string | undefined, defaultName: string): InstanceLimits {
  const name = instance ?? defaultName;
  const found = cfg.instances.find((i) => i.name === name);
  if (!found) throw new DriverError("invalid_args", `unknown instance type: ${name}`);
  return found;
}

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
  /** Sizes this pool offers (POOL_INSTANCE_TYPES); reported to the platform in `hello`. */
  instances: InstanceLimits[];
  /** Instance used for workspaces when `sandbox.ensure.instance` is omitted. */
  defaultInstance: string;
  /** Instance used for browsers when `sandbox.ensure.instance` is omitted. */
  defaultBrowserInstance: string;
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
  /** Whether this pool offers `mcp` sandboxes (POOL_MCP; the environment loader defaults to on, an absent value here is off). */
  mcpEnabled?: boolean;
  /** Instance used for mcp sandboxes (POOL_DEFAULT_MCP_INSTANCE, default: `defaultInstance`). */
  defaultMcpInstance?: string;
  /** Port of the launcher inside an mcp sandbox (the protocol constant; overridable only by tests). */
  mcpServicePort?: number;
  /** How long to wait for the launcher of a new mcp sandbox to answer (default 30 s; tests shorten it). */
  mcpReadyTimeoutMs?: number;
  /** How long to wait for the MCP server to initialize after the launcher accepted its launch spec (default 75 s). */
  mcpStartTimeoutMs?: number;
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
  const instances = parseInstanceTypes(env.POOL_INSTANCE_TYPES);
  const defaultInstance = env.POOL_DEFAULT_INSTANCE || DEFAULT_INSTANCE_NAME;
  const defaultBrowserInstance = env.POOL_DEFAULT_BROWSER_INSTANCE || DEFAULT_BROWSER_INSTANCE_NAME;
  const defaultMcpInstance = env.POOL_DEFAULT_MCP_INSTANCE || defaultInstance;
  const mcpEnabled = !["off", "0", "false"].includes((env.POOL_MCP ?? "").trim().toLowerCase());
  for (const [v, name] of [["POOL_DEFAULT_INSTANCE", defaultInstance], ["POOL_DEFAULT_BROWSER_INSTANCE", defaultBrowserInstance], ["POOL_DEFAULT_MCP_INSTANCE", defaultMcpInstance]] as const) {
    if (!instances.some((i) => i.name === name)) {
      throw new Error(`${v} is "${name}", which is not in the instance list (${instances.map((i) => i.name).join(", ")})`);
    }
  }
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
      instances,
      defaultInstance,
      defaultBrowserInstance,
      mcpEnabled,
      defaultMcpInstance,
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
