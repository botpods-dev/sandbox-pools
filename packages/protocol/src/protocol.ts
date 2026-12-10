/**
 * Remote sandbox pool wire protocol between a pool and the platform.
 * Pure TypeScript: no Node-only APIs.
 */

export const POOL_PROTOCOL_VERSION = 1;

export const MAX_TEXT_FRAME_BYTES = 1024 * 1024;
export const MAX_CHUNK_BYTES = 256 * 1024;
export const MAX_IN_FLIGHT = 64;
export const STREAM_WINDOW_BYTES = 1024 * 1024;
export const DEFAULT_DEADLINE_MS = 60_000;
export const MAX_DEADLINE_MS = 15 * 60_000;
/** Cap on the output captured from one command or file read. */
export const POOL_OUTPUT_CAP_BYTES = 64 * 1024;
export const STATUS_MIN_INTERVAL_MS = 10_000;
/** Private action-service port inside a browser sandbox. */
export const POOL_BROWSER_SERVICE_PORT = 3000;
/** Largest request body the browser transport sends. */
export const POOL_BROWSER_MAX_REQUEST_BYTES = 256 * 1024;
/** Largest reply a pool browser may send (a full-page PNG screenshot travels as base64 JSON). */
export const POOL_BROWSER_MAX_REPLY_BYTES = 16 * 1024 * 1024;

export const POOL_ID_RE = /^sbp_[0-9a-f]{16}$/;
export const POOL_KEY_ID_RE = /^sbk_[0-9a-f]{16}$/;
export const REGISTRATION_TOKEN_RE = /^sbpr_[A-Za-z0-9_-]{43}$/;
export const RUN_GRANT_RE = /^sbg_[A-Za-z0-9_-]{43}$/;
export const RESOURCE_KEY_RE = /^[a-z0-9-]{1,64}$/;

/** WebSocket close codes used by the tunnel. */
export const CLOSE_PROTOCOL_MISMATCH = 4400;
export const CLOSE_REVOKED = 4403;
export const CLOSE_REPLACED = 4409;

export const CONNECT_SIGNATURE_CONTEXT = "sbp-connect-v1";
export const REQUEST_SIGNATURE_CONTEXT = "sbp-req-v1";
export const SEAL_INFO = "sbp-seal-v1";

/** Port and path of the HTTP adapter inside an `mcp` sandbox (a stdio MCP server behind a streamable-HTTP endpoint). */
export const POOL_MCP_SERVICE_PORT = 8080;
export const POOL_MCP_SERVICE_PATH = "/mcp";
/** Env values in an `mcp` launch spec are opaque placeholders; the pool never receives the secret values. */
export const MCP_ENV_PLACEHOLDER_RE = /^ph_[a-f0-9]{32}$/;
export const MCP_LAUNCH_MAX_ENV = 20;
export const MCP_LAUNCH_MAX_ARGS = 100;

export type PoolResource = "workspace" | "browser" | "mcp";
export type PoolCapability = PoolResource;
export type PoolPersistence = "none" | "pool-volume";
export type PoolKeyRole = "orchestrator" | "egress";

export type PoolErrorCode =
  | "pool_offline"
  | "pool_revoked"
  | "pool_capacity"
  | "protocol_mismatch"
  | "command_timeout"
  | "cancelled"
  | "sandbox_not_found"
  | "stale_epoch"
  | "volume_missing"
  | "restore_failed"
  | "invalid_args"
  | "frame_too_large"
  | "internal";

export interface PoolError {
  code: PoolErrorCode;
  message: string;
}

export interface PoolCapacity {
  max: number;
  active: number;
}

export interface PoolLimits {
  maxTextFrameBytes: number;
  maxChunkBytes: number;
  maxInFlight: number;
  streamWindowBytes: number;
}

// ---------- Frames ----------

/** One sandbox size a pool offers; the pool reports its list in `hello.instances`. */
export interface PoolInstanceType {
  /** Matches INSTANCE_NAME_RE. */
  name: string;
  /** Finite, 0.01..256. */
  cpus: number;
  /** Integer, 64..1048576. */
  memoryMb: number;
  /** Integer, 16..1048576. */
  pids?: number;
}

export const INSTANCE_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const MAX_INSTANCE_TYPES = 32;

export interface HelloFrame {
  t: "hello";
  protocol: number;
  version: string;
  driver: string;
  capabilities: PoolCapability[];
  capacity: PoolCapacity;
  /** Sizes this pool offers (optional; absent = not reported). Unique names, at most MAX_INSTANCE_TYPES. */
  instances?: PoolInstanceType[];
}

export interface WelcomeFrame {
  t: "welcome";
  protocol: number;
  poolId: string;
  limits: PoolLimits;
}

export interface RequestFrame<O extends PoolOp = PoolOp> {
  t: "req";
  id: string;
  op: O;
  args: PoolOpArgs[O];
  deadlineMs?: number;
}

export type ResponseFrame<O extends PoolOp = PoolOp> =
  | { t: "res"; id: string; ok: true; result: PoolOpResult[O] }
  | { t: "res"; id: string; ok: false; error: PoolError };

export type StreamName = "stdout" | "stderr" | "data";

/** Header of a binary chunk frame: [u32 BE header length][JSON header][payload]. */
export interface ChunkHeader {
  t: "chunk";
  id: string;
  seq: number;
  stream: StreamName;
}

export interface EndFrame {
  t: "end";
  id: string;
}

export interface CreditFrame {
  t: "credit";
  id: string;
  bytes: number;
}

export interface CancelFrame {
  t: "cancel";
  id: string;
}

export interface StatusFrame {
  t: "status";
  capacity: PoolCapacity;
  sandboxes: Array<{ resource: PoolResource; key: string; running: boolean }>;
}

export type ConnectorTextFrame = HelloFrame | ResponseFrame | EndFrame | CreditFrame | StatusFrame;
export type PlatformTextFrame = WelcomeFrame | RequestFrame | EndFrame | CreditFrame | CancelFrame;

// ---------- Operations ----------

/** Launch description for an `mcp` sandbox. */
export interface McpLaunchSpec {
  command: string;
  args: string[];
  env: Record<string, string>;
}

export interface PoolOpArgs {
  "sandbox.ensure": {
    resource: PoolResource;
    key: string;
    persistence: PoolPersistence;
    inactivityMs: number;
    instance?: string;
    /**
     * How to start the stdio MCP server. Required when `resource` is "mcp", rejected for other resources. Env values
     * must be opaque placeholders matching `MCP_ENV_PLACEHOLDER_RE` (the pool never receives secret values for this
     * resource).
     */
    launch?: McpLaunchSpec;
  };
  "sandbox.attach": { resource: PoolResource; key: string; sessionId: string; epoch: number };
  "sandbox.detach": { resource: PoolResource; key: string; sessionId: string; epoch: number };
  "sandbox.stop": { resource: PoolResource; key: string };
  "sandbox.destroy": { resource: PoolResource; key: string };
  "volume.delete": { resource: PoolResource; key: string };
  "process.spawn": {
    key: string;
    argv: string[];
    cwd?: string;
    env?: Record<string, string>;
    user?: string;
    timeoutSeconds?: number;
    context?: { sessionId: string; epoch: number };
  };
  "process.wait": { key: string; processId: string };
  "process.kill": { key: string; processId: string; signal?: number };
  "files.read": { key: string; path: string };
  "files.write": { key: string; path: string; base64: string };
  "files.list": { key: string; path: string };
  "files.info": { key: string; path: string };
  "files.stream": { key: string; path: string };
  "port.fetch": {
    /**
     * Which sandbox namespace `key` belongs to (default `"workspace"`). A `"browser"` fetch is the browser
     * transport: the connector adds the service credential itself and only relays `POST /v1` to
     * `BROWSER_SERVICE_PORT`.
     */
    resource?: PoolResource;
    key: string;
    port: number;
    method: string;
    path: string;
    headers: Array<[string, string]>;
    body?: string;
  };
}

export interface PoolOpResult {
  "sandbox.ensure": { restored: "fresh" | "warm" | "volume"; startMs: number; readyMs: number };
  "sandbox.attach": Record<string, never>;
  "sandbox.detach": { detached: boolean; stale: boolean; killed: number };
  "sandbox.stop": { stopped: boolean };
  "sandbox.destroy": Record<string, never>;
  "volume.delete": { deleted: boolean };
  "process.spawn": { processId: string };
  "process.wait": { stdout: string; stderr: string; exitCode: number };
  "process.kill": Record<string, never>;
  "files.read": { base64: string };
  "files.write": Record<string, never>;
  "files.list": { entries: string[] };
  "files.info": { path: string; size: number };
  /** Followed by `data` chunks and an end frame. */
  "files.stream": Record<string, never>;
  /** Followed by `data` chunks (the response body) and an end frame. */
  "port.fetch": { status: number; headers: Array<[string, string]> };
}

export type PoolOp = keyof PoolOpArgs;

export const POOL_OPS: readonly PoolOp[] = [
  "sandbox.ensure",
  "sandbox.attach",
  "sandbox.detach",
  "sandbox.stop",
  "sandbox.destroy",
  "volume.delete",
  "process.spawn",
  "process.wait",
  "process.kill",
  "files.read",
  "files.write",
  "files.list",
  "files.info",
  "files.stream",
  "port.fetch",
];

/** Ops whose result is followed by chunk frames. */
export const STREAMING_OPS: readonly PoolOp[] = ["files.stream", "port.fetch"];

/** Ops the pool must apply even if they arrive after reconnecting. */
export const DURABLE_OPS: readonly PoolOp[] = ["volume.delete"];

// ---------- Connector HTTP API ----------

export interface EnrollRequest {
  token: string;
  protocol: number;
  connectorVersion: string;
  orchestrator: { publicKey: string };
  egress: { publicKey: string; encryptionKey: string };
}

export interface EnrollResponse {
  poolId: string;
  tenantId: string;
  orchestratorKeyId: string;
  egressKeyId: string;
  protocol: number;
}

export interface ChallengeRequest {
  poolId: string;
  keyId: string;
}

export interface ChallengeResponse {
  nonce: string;
  expiresAt: number;
}

export const CONNECTOR_PATHS = {
  enroll: "/v1/sandbox-pools/connector/enroll",
  challenge: "/v1/sandbox-pools/connector/challenge",
  connect: "/v1/sandbox-pools/connector/connect",
  egressSnapshot: "/v1/sandbox-pools/connector/egress/snapshot",
  egressSwap: "/v1/sandbox-pools/connector/egress/swap",
} as const;

export const SIGNED_REQUEST_HEADERS = {
  keyId: "sbp-key-id",
  timestamp: "sbp-timestamp",
  nonce: "sbp-nonce",
  signature: "sbp-signature",
} as const;

export const SIGNED_REQUEST_WINDOW_MS = 60_000;

export interface SealedBox {
  epk: string;
  iv: string;
  ct: string;
}

export interface EgressSwapItem {
  sessionId: string;
  grant: string;
  secret: string;
  runId: string;
  host: string;
  revision: number | null;
  /**
   * Absent: the value is being delivered into an outgoing request (release only for the secret's allowed hosts).
   * "scrub": the value is only used to scrub a response and is never placed in a request.
   */
  purpose?: "scrub";
}

/** Validates an egress swap item; `purpose` must be absent or exactly "scrub". Returns null when malformed. */
export function parseEgressSwapItem(value: unknown): EgressSwapItem | null {
  if (typeof value !== "object" || value === null) return null;
  const v = value as Record<string, unknown>;
  for (const k of ["sessionId", "grant", "secret", "runId", "host"]) if (typeof v[k] !== "string") return null;
  if (v.revision !== null && !(typeof v.revision === "number" && Number.isSafeInteger(v.revision))) return null;
  if (v.purpose !== undefined && v.purpose !== "scrub") return null;
  const item: EgressSwapItem = {
    sessionId: v.sessionId as string, grant: v.grant as string, secret: v.secret as string,
    runId: v.runId as string, host: v.host as string, revision: v.revision as number | null,
  };
  if (v.purpose === "scrub") item.purpose = "scrub";
  return item;
}
