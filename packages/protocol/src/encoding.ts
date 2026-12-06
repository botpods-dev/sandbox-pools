/** Encoding helpers. WebCrypto + TextEncoder only; runs on Node >= 22 and other WebCrypto runtimes. */

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL = B64.slice(0, 62) + "-_";
const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64.length; i++) B64_LOOKUP[B64.charCodeAt(i)] = i;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

export function utf8Encode(text: string): Uint8Array {
  return encoder.encode(text);
}

export function utf8Decode(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

export function utf8ByteLength(text: string): number {
  return encoder.encode(text).length;
}

function encodeB64(bytes: Uint8Array, alphabet: string, pad: boolean): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]! + alphabet[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]! + (pad ? "==" : "");
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]! + (pad ? "=" : "");
  }
  return out;
}

function decodeB64(text: string, urlSafe: boolean): Uint8Array {
  if (typeof text !== "string") throw new Error("invalid base64: not a string");
  let s = text;
  if (urlSafe) {
    if (s.includes("=")) throw new Error("invalid base64url: padding not allowed");
  } else {
    if (s.length % 4 !== 0) throw new Error("invalid base64: length");
    s = s.replace(/={1,2}$/, "");
  }
  if (s.length % 4 === 1) throw new Error("invalid base64: length");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    // '+' (43) and '/' (47) are standard-only; '-' (45) and '_' (95) are url-only.
    const standardOnly = c === 43 || c === 47;
    const urlOnly = c === 45 || c === 95;
    let v: number;
    if (urlOnly) v = c === 45 ? 62 : 63;
    else v = c < 128 ? B64_LOOKUP[c]! : -1;
    if (v < 0 || (urlSafe && standardOnly) || (!urlSafe && urlOnly)) throw new Error("invalid base64: character");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
      acc &= (1 << bits) - 1;
    }
  }
  return out.subarray(0, o);
}

export function base64urlEncode(bytes: Uint8Array): string {
  return encodeB64(bytes, B64URL, false);
}

export function base64urlDecode(text: string): Uint8Array {
  return decodeB64(text, true);
}

export function base64Encode(bytes: Uint8Array): string {
  return encodeB64(bytes, B64, true);
}

export function base64Decode(text: string): Uint8Array {
  return decodeB64(text, false);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export async function sha256Hex(input: Uint8Array | string): Promise<string> {
  const bytes = typeof input === "string" ? utf8Encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  // getRandomValues is limited to 65536 bytes per call.
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}
