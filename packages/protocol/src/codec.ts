/** Frame codec and validation. */
import { utf8ByteLength, utf8Decode, utf8Encode } from "./encoding";
import {
  INSTANCE_NAME_RE,
  MAX_CHUNK_BYTES,
  MAX_INSTANCE_TYPES,
  MAX_TEXT_FRAME_BYTES,
  MCP_ENV_PLACEHOLDER_RE,
  MCP_LAUNCH_MAX_ARGS,
  MCP_LAUNCH_MAX_ENV,
  POOL_OPS,
  POOL_PROTOCOL_VERSION,
  type ChunkHeader,
  type ConnectorTextFrame,
  type McpLaunchSpec,
  type PlatformTextFrame,
  type PoolErrorCode,
} from "./protocol";

export const MAX_CHUNK_HEADER_BYTES = 4096;

export const POOL_ERROR_CODES: readonly PoolErrorCode[] = [
  "pool_offline", "pool_revoked", "pool_capacity", "protocol_mismatch", "command_timeout", "cancelled",
  "sandbox_not_found", "stale_epoch", "volume_missing", "restore_failed", "invalid_args", "frame_too_large", "internal",
];

const STREAMS = ["stdout", "stderr", "data"];

export class PoolProtocolError extends Error {
  readonly code: PoolErrorCode;
  constructor(code: PoolErrorCode, message: string) {
    super(message);
    this.name = "PoolProtocolError";
    this.code = code;
  }
}

export function isCompatibleProtocol(n: number): boolean {
  return n === POOL_PROTOCOL_VERSION;
}

function bad(message: string): never {
  throw new PoolProtocolError("invalid_args", message);
}

function isObject(v: unknown): v is Record<string, any> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function encodeChunk(header: ChunkHeader, payload: Uint8Array): Uint8Array {
  if (payload.length > MAX_CHUNK_BYTES) throw new PoolProtocolError("frame_too_large", "chunk payload too large");
  const h = utf8Encode(JSON.stringify({ t: "chunk", id: header.id, seq: header.seq, stream: header.stream }));
  if (h.length > MAX_CHUNK_HEADER_BYTES) throw new PoolProtocolError("frame_too_large", "chunk header too large");
  const out = new Uint8Array(4 + h.length + payload.length);
  new DataView(out.buffer).setUint32(0, h.length, false);
  out.set(h, 4);
  out.set(payload, 4 + h.length);
  return out;
}

export function decodeChunk(frame: ArrayBuffer | Uint8Array): { header: ChunkHeader; payload: Uint8Array } {
  const bytes = frame instanceof Uint8Array ? frame : new Uint8Array(frame);
  if (bytes.length < 4) return bad("chunk frame too short");
  const hlen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, false);
  if (hlen > MAX_CHUNK_HEADER_BYTES) throw new PoolProtocolError("frame_too_large", "chunk header too large");
  if (4 + hlen > bytes.length) return bad("chunk header truncated");
  const payload = bytes.subarray(4 + hlen);
  if (payload.length > MAX_CHUNK_BYTES) throw new PoolProtocolError("frame_too_large", "chunk payload too large");
  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decode(bytes.subarray(4, 4 + hlen)));
  } catch {
    return bad("chunk header is not valid JSON");
  }
  if (!isObject(parsed)) return bad("chunk header must be an object");
  if (parsed.t !== "chunk") return bad("chunk header t must be chunk");
  if (typeof parsed.id !== "string") return bad("chunk id must be a string");
  if (typeof parsed.seq !== "number" || !Number.isInteger(parsed.seq) || parsed.seq < 0) return bad("chunk seq must be a non-negative integer");
  if (typeof parsed.stream !== "string" || !STREAMS.includes(parsed.stream)) return bad("unknown chunk stream");
  return { header: { t: "chunk", id: parsed.id, seq: parsed.seq, stream: parsed.stream as ChunkHeader["stream"] }, payload };
}

function parseJsonFrame(text: string): Record<string, any> {
  if (typeof text !== "string") return bad("frame must be text");
  // UTF-8 length >= UTF-16 length / 1 for BMP; cheap pre-check before encoding.
  if (text.length > MAX_TEXT_FRAME_BYTES || utf8ByteLength(text) > MAX_TEXT_FRAME_BYTES) {
    throw new PoolProtocolError("frame_too_large", "text frame too large");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return bad("frame is not valid JSON");
  }
  if (!isObject(parsed)) return bad("frame must be an object");
  if (typeof parsed.t !== "string") return bad("frame t must be a string");
  return parsed;
}

const isStr = (v: unknown): v is string => typeof v === "string";
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v);
/** A resource this version of the protocol knows. Receivers ignore (rather than reject) other strings in hello/status. */
const isResource = (v: unknown): boolean => v === "workspace" || v === "browser" || v === "mcp";

const ENV_NAME_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;

/** Validate the `launch` arg of `sandbox.ensure` for an `mcp` resource. Throws `PoolProtocolError("invalid_args")`. */
export function validateMcpLaunch(x: unknown): McpLaunchSpec {
  if (!isObject(x)) return bad("launch must be an object");
  if (!isStr(x.command) || x.command.length === 0 || x.command.length > 512) bad("launch.command must be a non-empty string of at most 512 characters");
  if (!Array.isArray(x.args) || x.args.length > MCP_LAUNCH_MAX_ARGS) bad(`launch.args must be an array of at most ${MCP_LAUNCH_MAX_ARGS} strings`);
  for (const a of x.args) if (!isStr(a) || a.length > 4096) bad("launch.args entries must be strings of at most 4096 characters");
  if (!isObject(x.env)) return bad("launch.env must be an object");
  const keys = Object.keys(x.env);
  if (keys.length > MCP_LAUNCH_MAX_ENV) bad(`launch.env has more than ${MCP_LAUNCH_MAX_ENV} entries`);
  for (const k of keys) {
    if (!ENV_NAME_RE.test(k)) bad("launch.env name invalid");
    const v = x.env[k];
    if (!isStr(v) || !MCP_ENV_PLACEHOLDER_RE.test(v)) bad("launch.env values must be opaque placeholders");
  }
  return { command: x.command, args: [...x.args], env: { ...x.env } };
}

function checkInstances(v: unknown): void {
  if (!Array.isArray(v)) bad("hello.instances must be an array");
  if (v.length > MAX_INSTANCE_TYPES) bad(`hello.instances has more than ${MAX_INSTANCE_TYPES} entries`);
  const seen = new Set<string>();
  for (const e of v) {
    if (!isObject(e)) bad("hello.instances entry must be an object");
    if (!isStr(e.name) || !INSTANCE_NAME_RE.test(e.name)) bad("hello.instances name invalid");
    if (seen.has(e.name)) bad("hello.instances names must be unique");
    seen.add(e.name);
    if (!isNum(e.cpus) || e.cpus < 0.01 || e.cpus > 256) bad("hello.instances cpus invalid");
    if (!isInt(e.memoryMb) || e.memoryMb < 64 || e.memoryMb > 1048576) bad("hello.instances memoryMb invalid");
    if (e.pids !== undefined && (!isInt(e.pids) || e.pids < 16 || e.pids > 1048576)) bad("hello.instances pids invalid");
  }
}

function checkCapacity(v: unknown, what: string): void {
  if (!isObject(v) || !isInt(v.max) || !isInt(v.active)) bad(`${what}.capacity invalid`);
}

function checkStreamFrame(f: Record<string, any>): void {
  if (!isStr(f.id)) bad(`${f.t}.id must be a string`);
  if (f.t === "credit" && (!isInt(f.bytes) || f.bytes < 0)) bad("credit.bytes must be a non-negative integer");
}

export function parseConnectorTextFrame(text: string): ConnectorTextFrame {
  const f = parseJsonFrame(text);
  switch (f.t) {
    case "hello":
      if (!isInt(f.protocol)) bad("hello.protocol must be an integer");
      if (!isStr(f.version)) bad("hello.version must be a string");
      if (!isStr(f.driver)) bad("hello.driver must be a string");
      if (!Array.isArray(f.capabilities) || !f.capabilities.every(isStr)) bad("hello.capabilities invalid");
      // forward compatibility: capabilities this version does not know are dropped
      f.capabilities = f.capabilities.filter(isResource);
      checkCapacity(f.capacity, "hello");
      if (f.instances !== undefined) checkInstances(f.instances);
      break;
    case "res":
      if (!isStr(f.id)) bad("res.id must be a string");
      if (typeof f.ok !== "boolean") bad("res.ok must be a boolean");
      if (f.ok) {
        if (!("result" in f)) bad("res.result required");
      } else {
        if (!isObject(f.error) || !isStr(f.error.message)) bad("res.error invalid");
        if (!POOL_ERROR_CODES.includes(f.error.code)) bad("res.error.code unknown");
      }
      break;
    case "end":
    case "credit":
      checkStreamFrame(f);
      break;
    case "status":
      checkCapacity(f.capacity, "status");
      if (!Array.isArray(f.sandboxes) || !f.sandboxes.every((s: any) => isObject(s) && isStr(s.resource) && isStr(s.key) && typeof s.running === "boolean")) {
        bad("status.sandboxes invalid");
      }
      // forward compatibility: entries for resources this version does not know are skipped
      f.sandboxes = f.sandboxes.filter((s: any) => isResource(s.resource));
      break;
    default:
      bad(`unknown connector frame type: ${f.t.slice(0, 32)}`);
  }
  return f as unknown as ConnectorTextFrame;
}

export function parsePlatformTextFrame(text: string): PlatformTextFrame {
  const f = parseJsonFrame(text);
  switch (f.t) {
    case "welcome": {
      if (!isInt(f.protocol)) bad("welcome.protocol must be an integer");
      if (!isStr(f.poolId)) bad("welcome.poolId must be a string");
      const l = f.limits;
      if (!isObject(l) || !isNum(l.maxTextFrameBytes) || !isNum(l.maxChunkBytes) || !isNum(l.maxInFlight) || !isNum(l.streamWindowBytes)) bad("welcome.limits invalid");
      break;
    }
    case "req":
      if (!isStr(f.id)) bad("req.id must be a string");
      if (!isStr(f.op) || !(POOL_OPS as readonly string[]).includes(f.op)) bad("req.op unknown");
      if (!isObject(f.args)) bad("req.args must be an object");
      if (f.deadlineMs !== undefined && (!isNum(f.deadlineMs) || f.deadlineMs <= 0)) bad("req.deadlineMs invalid");
      break;
    case "end":
    case "credit":
    case "cancel":
      checkStreamFrame(f);
      break;
    default:
      bad(`unknown platform frame type: ${f.t.slice(0, 32)}`);
  }
  return f as unknown as PlatformTextFrame;
}
