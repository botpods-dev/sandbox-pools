
import { redactionForms } from "./redaction-forms";

export const BLOCK_BODY = "blocked by secret policy";
/** New regex each call so `g` lastIndex cannot leak across requests. */
export const PLACEHOLDER_SOURCE = "ph_[a-z0-9]{32}";

/** Bodies above this size are not scanned or rewritten. */
export const MAX_SCAN_BYTES = 10 * 1024 * 1024;

/** A scrub value shorter than this is ignored so a tiny token cannot eat the body. */
export const MIN_SCRUB_VALUE_BYTES = 8;

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

export function findPlaceholderTokens(value: string): string[] {
  return [...value.matchAll(new RegExp(PLACEHOLDER_SOURCE, "g"))].map((match) => match[0]);
}

export function findPlaceholdersInBytes(bytes: Uint8Array): string[] {
  const found: string[] = [];
  for (let i = 0; i + 35 <= bytes.length; i++) {
    if (bytes[i] !== 0x70 || bytes[i + 1] !== 0x68 || bytes[i + 2] !== 0x5f) continue;
    let ok = true;
    for (let j = 0; j < 32; j++) {
      if (!isLowerAlnum(bytes[i + 3 + j]!)) {
        ok = false;
        break;
      }
    }
    if (!ok) continue;
    found.push(latin1Slice(bytes, i, i + 35));
    i += 34;
  }
  return found;
}

export function normalizeHost(hostname: string): string | null {
  let host = hostname.trim().toLowerCase();
  while (host.endsWith(".")) host = host.slice(0, -1);
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.length === 0 || host.length > 253) return null;
  if (!/^[a-z0-9.:-]+$/.test(host)) return null;
  return host;
}

export function isWebsocketUpgrade(url: URL, headers: Headers): boolean {
  if (url.protocol === "ws:" || url.protocol === "wss:") return true;
  return (headers.get("upgrade") ?? "").toLowerCase() === "websocket";
}

export interface Replacement {
  from: string;
  to: string;
}

/** Longest `from` first so a shorter secret cannot split a longer one. */
export function orderedReplacements(pairs: Replacement[]): Replacement[] {
  return pairs
    .filter((pair) => pair.from.length > 0 && pair.from !== pair.to)
    .sort((a, b) => b.from.length - a.from.length);
}

export function replaceAll(input: string, pairs: Replacement[]): string {
  let out = input;
  for (const pair of orderedReplacements(pairs)) {
    if (!out.includes(pair.from)) continue;
    out = out.split(pair.from).join(pair.to);
  }
  return out;
}

/**
 * Byte version of `replaceAll`: at each position the longest matching `from` wins.
 * Unmatched stretches are kept as single views, so memory grows with the number of
 * replacements and not with the body size. Returns `input` itself when nothing matches.
 */
export function replaceAllBytes(input: Uint8Array, pairs: Replacement[]): Uint8Array {
  // Candidates by first byte, still longest first within each list.
  const byFirstByte: ({ from: Uint8Array; to: Uint8Array }[] | undefined)[] = new Array(256).fill(undefined);
  for (const pair of orderedReplacements(pairs)) {
    const from = utf8(pair.from);
    (byFirstByte[from[0]!] ??= []).push({ from, to: utf8(pair.to) });
  }
  const parts: Uint8Array[] = [];
  let copied = 0;
  let cursor = 0;
  while (cursor < input.length) {
    const match = byFirstByte[input[cursor]!]?.find((pair) => startsWithBytes(input, cursor, pair.from));
    if (match === undefined) {
      cursor += 1;
      continue;
    }
    if (cursor > copied) parts.push(input.subarray(copied, cursor));
    parts.push(match.to);
    cursor += match.from.length;
    copied = cursor;
  }
  if (copied === 0) return input;
  if (copied < input.length) parts.push(input.subarray(copied));
  return concatBytes(parts);
}

/**
 * Response scrub pairs. Covers the raw value and the
 * common encoded forms (see redaction-forms.ts) (base64 +/- padding,
 * base64url +/- padding, hex lower/upper, encodeURIComponent,
 * form-urlencoded): an upstream that reflects the value in a standard
 * encoding still gets scrubbed back to the placeholder. This is a bounded
 * backstop, not an arbitrary-transformation guarantee - anything outside
 * these forms (compression, encryption, chunking) is refused by the
 * Content-Encoding gate and the scan cap instead of being transformed.
 */
export function scrubPairs(
  entries: { value: string; placeholder: string }[],
): Replacement[] {
  return orderedReplacements(
    entries
      .filter((entry) => utf8(entry.value).byteLength >= MIN_SCRUB_VALUE_BYTES)
      .flatMap((entry) =>
        redactionForms(entry.value)
          .filter((form) => utf8(form).byteLength >= MIN_SCRUB_VALUE_BYTES)
          .map((form) => ({ from: form, to: entry.placeholder })),
      ),
  );
}

export function blockedResponse(): Response {
  return new Response(BLOCK_BODY, {
    status: 403,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
}

export function frameHasPlaceholder(data: unknown): boolean {
  if (typeof data === "string") return findPlaceholderTokens(data).length > 0;
  if (data instanceof ArrayBuffer) return findPlaceholdersInBytes(new Uint8Array(data)).length > 0;
  if (ArrayBuffer.isView(data)) {
    return findPlaceholdersInBytes(
      new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
    ).length > 0;
  }
  return false;
}

export type BodyLoad =
  | { kind: "empty" }
  | { kind: "buffered"; bytes: Uint8Array }
  | { kind: "skipped"; body: ReadableStream<Uint8Array> | null };

/**
 * Honor Content-Length when it is already over the cap (do not buffer).
 * Otherwise read until `max` and, if the body continues, hand back a stream
 * that still contains the unread tail. The skipped body is not scanned.
 */
export async function loadBody(request: Request, max: number): Promise<BodyLoad> {
  const declared = request.headers.get("content-length");
  if (declared !== null) {
    const size = Number(declared);
    if (Number.isFinite(size) && size > max) {
      return { kind: "skipped", body: request.body };
    }
  }
  if (request.body === null) return { kind: "empty" };
  const read = await readCapped(request.body, max);
  if (read.kind === "empty") return { kind: "empty" };
  if (read.kind === "buffered") return { kind: "buffered", bytes: read.bytes };
  return { kind: "skipped", body: prefixThen(read.prefix, read.rest) };
}

export async function readCapped(
  stream: ReadableStream<Uint8Array>,
  max: number,
): Promise<
  | { kind: "empty" }
  | { kind: "buffered"; bytes: Uint8Array }
  | { kind: "overflow"; prefix: Uint8Array; rest: ReadableStream<Uint8Array> }
> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value.byteLength === 0) continue;
    if (total + value.byteLength > max) {
      // Anything over the cap is not scanned, including bytes already read.
      return {
        kind: "overflow",
        prefix: concatBytes(chunks),
        rest: prependChunk(value, reader),
      };
    }
    chunks.push(value);
    total += value.byteLength;
  }
  reader.releaseLock();
  if (total === 0) return { kind: "empty" };
  return { kind: "buffered", bytes: concatBytes(chunks) };
}

export function stripHopByHop(headers: Headers): Headers {
  const next = new Headers();
  for (const [name, value] of headers) {
    if (HOP_BY_HOP.has(name.toLowerCase())) continue;
    next.append(name, value);
  }
  return next;
}

export function concatBytes(parts: Uint8Array[]): Uint8Array {
  let size = 0;
  for (const part of parts) size += part.byteLength;
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function isLowerAlnum(byte: number): boolean {
  return (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x7a);
}

function latin1Slice(bytes: Uint8Array, start: number, end: number): string {
  let out = "";
  for (let i = start; i < end; i++) out += String.fromCharCode(bytes[i]!);
  return out;
}

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function startsWithBytes(input: Uint8Array, offset: number, needle: Uint8Array): boolean {
  if (offset + needle.length > input.length) return false;
  for (let i = 0; i < needle.length; i++) {
    if (input[offset + i] !== needle[i]) return false;
  }
  return true;
}

export function prefixAndRest(
  prefix: Uint8Array,
  rest: ReadableStream<Uint8Array>,
): ReadableStream<Uint8Array> {
  return prefixThen(prefix, rest);
}

function prefixThen(
  prefix: Uint8Array,
  rest: ReadableStream<Uint8Array>,
): ReadableStream<Uint8Array> {
  return prependChunk(prefix, rest.getReader());
}

function prependChunk(
  chunk: Uint8Array,
  reader: ReadableStreamDefaultReader<Uint8Array>,
): ReadableStream<Uint8Array> {
  let pending: Uint8Array | null = chunk.byteLength > 0 ? chunk : null;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (pending) {
        controller.enqueue(pending);
        pending = null;
        return;
      }
      const { done, value } = await reader.read();
      if (done) {
        controller.close();
        return;
      }
      if (value.byteLength > 0) controller.enqueue(value);
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
}
