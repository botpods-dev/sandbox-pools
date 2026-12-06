/** Pool signatures, request signing, sealing and id generation. */
import { base64urlDecode, base64urlEncode, bytesToHex, randomBytes, sha256Hex, utf8Encode } from "./encoding";
import {
  CONNECT_SIGNATURE_CONTEXT,
  REQUEST_SIGNATURE_CONTEXT,
  SEAL_INFO,
  SIGNED_REQUEST_HEADERS,
  SIGNED_REQUEST_WINDOW_MS,
  type SealedBox,
} from "./protocol";

export interface B64KeyPair {
  /** Raw public key, base64url. */
  publicKey: string;
  /** PKCS#8 private key, base64url. */
  privateKey: string;
}

const buf = (b: Uint8Array): BufferSource => b as BufferSource;

async function exportPair(pair: CryptoKeyPair): Promise<B64KeyPair> {
  const pub = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  const priv = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
  return { publicKey: base64urlEncode(pub), privateKey: base64urlEncode(priv) };
}

// ---------- Ed25519 ----------

export async function generateSigningKeyPair(): Promise<B64KeyPair> {
  const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  return exportPair(pair);
}

export function importSigningPrivateKey(privateKeyPkcs8B64url: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", buf(base64urlDecode(privateKeyPkcs8B64url)), "Ed25519", false, ["sign"]);
}

export function importSigningPublicKey(publicKeyRawB64url: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", buf(base64urlDecode(publicKeyRawB64url)), "Ed25519", false, ["verify"]);
}

export async function sign(privateKeyPkcs8B64url: string, message: string | Uint8Array): Promise<string> {
  const key = await importSigningPrivateKey(privateKeyPkcs8B64url);
  const data = typeof message === "string" ? utf8Encode(message) : message;
  return base64urlEncode(new Uint8Array(await crypto.subtle.sign("Ed25519", key, buf(data))));
}

/** Never throws: any malformed input yields false. */
export async function verify(publicKeyRawB64url: string, message: string | Uint8Array, signatureB64url: string): Promise<boolean> {
  try {
    const key = await importSigningPublicKey(publicKeyRawB64url);
    const data = typeof message === "string" ? utf8Encode(message) : message;
    return await crypto.subtle.verify("Ed25519", key, buf(base64urlDecode(signatureB64url)), buf(data));
  } catch {
    return false;
  }
}

// ---------- X25519 / sealing ----------

export async function generateSealingKeyPair(): Promise<B64KeyPair> {
  const pair = (await crypto.subtle.generateKey("X25519", true, ["deriveBits"])) as CryptoKeyPair;
  return exportPair(pair);
}

async function deriveSealKey(privateKey: CryptoKey, peerPublic: CryptoKey, epkRaw: Uint8Array, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  const shared = await crypto.subtle.deriveBits({ name: "X25519", public: peerPublic } as unknown as Parameters<typeof crypto.subtle.deriveBits>[0], privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: buf(epkRaw), info: buf(utf8Encode(SEAL_INFO)) },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    [usage],
  );
}

export async function seal(recipientX25519PublicB64url: string, plaintext: Uint8Array, aad: string): Promise<SealedBox> {
  const recipient = await crypto.subtle.importKey("raw", buf(base64urlDecode(recipientX25519PublicB64url)), "X25519", false, []);
  const eph = (await crypto.subtle.generateKey("X25519", true, ["deriveBits"])) as CryptoKeyPair;
  const epkRaw = new Uint8Array((await crypto.subtle.exportKey("raw", eph.publicKey)) as ArrayBuffer);
  const key = await deriveSealKey(eph.privateKey, recipient, epkRaw, "encrypt");
  const iv = randomBytes(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: buf(iv), additionalData: buf(utf8Encode(aad)) }, key, buf(plaintext)));
  return { epk: base64urlEncode(epkRaw), iv: base64urlEncode(iv), ct: base64urlEncode(ct) };
}

export async function open(recipientX25519PrivatePkcs8B64url: string, box: SealedBox, aad: string): Promise<Uint8Array> {
  const priv = await crypto.subtle.importKey("pkcs8", buf(base64urlDecode(recipientX25519PrivatePkcs8B64url)), "X25519", false, ["deriveBits"]);
  const epkRaw = base64urlDecode(box.epk);
  const epk = await crypto.subtle.importKey("raw", buf(epkRaw), "X25519", false, []);
  const key = await deriveSealKey(priv, epk, epkRaw, "decrypt");
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: buf(base64urlDecode(box.iv)), additionalData: buf(utf8Encode(aad)) },
    key,
    buf(base64urlDecode(box.ct)),
  );
  return new Uint8Array(pt);
}

// ---------- Signature payloads ----------

export function connectSignaturePayload(poolId: string, keyId: string, nonce: string): string {
  return `${CONNECT_SIGNATURE_CONTEXT}\n${poolId}\n${keyId}\n${nonce}`;
}

export function requestSignaturePayload(method: string, path: string, timestamp: number | string, nonce: string, bodySha256Hex: string): string {
  return `${REQUEST_SIGNATURE_CONTEXT}\n${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodySha256Hex}`;
}

export async function signRequest(opts: {
  privateKey: string;
  keyId: string;
  method: string;
  path: string;
  body: Uint8Array | string;
}): Promise<Record<string, string>> {
  const timestamp = String(Date.now());
  const nonce = newNonce(16);
  const payload = requestSignaturePayload(opts.method, opts.path, timestamp, nonce, await sha256Hex(opts.body));
  return {
    [SIGNED_REQUEST_HEADERS.keyId]: opts.keyId,
    [SIGNED_REQUEST_HEADERS.timestamp]: timestamp,
    [SIGNED_REQUEST_HEADERS.nonce]: nonce,
    [SIGNED_REQUEST_HEADERS.signature]: await sign(opts.privateKey, payload),
  };
}

export type VerifySignedRequestResult = { ok: true; nonce: string; keyId: string } | { ok: false; reason: string };

/** Checks timestamp window and signature. Replay detection (nonce reuse) is the caller's job. */
export async function verifySignedRequest(opts: {
  publicKey: string;
  method: string;
  path: string;
  body: Uint8Array | string;
  headers: Headers | Record<string, string>;
  now: number;
  windowMs?: number;
}): Promise<VerifySignedRequestResult> {
  const get = (name: string): string | undefined => {
    const h = opts.headers;
    if (typeof (h as Headers).get === "function") return (h as Headers).get(name) ?? undefined;
    const rec = h as Record<string, string>;
    for (const k of Object.keys(rec)) if (k.toLowerCase() === name) return rec[k];
    return undefined;
  };
  const keyId = get(SIGNED_REQUEST_HEADERS.keyId);
  const ts = get(SIGNED_REQUEST_HEADERS.timestamp);
  const nonce = get(SIGNED_REQUEST_HEADERS.nonce);
  const signature = get(SIGNED_REQUEST_HEADERS.signature);
  if (!keyId || !ts || !nonce || !signature) return { ok: false, reason: "missing_headers" };
  if (!/^\d{1,16}$/.test(ts)) return { ok: false, reason: "bad_timestamp" };
  const windowMs = opts.windowMs ?? SIGNED_REQUEST_WINDOW_MS;
  if (Math.abs(opts.now - Number(ts)) > windowMs) return { ok: false, reason: "timestamp_out_of_window" };
  const payload = requestSignaturePayload(opts.method, opts.path, ts, nonce, await sha256Hex(opts.body));
  if (!(await verify(opts.publicKey, payload, signature))) return { ok: false, reason: "bad_signature" };
  return { ok: true, nonce, keyId };
}

// ---------- Fingerprints and ids ----------

export async function fingerprint(publicKeyRawB64url: string): Promise<string> {
  return sha256Hex(base64urlDecode(publicKeyRawB64url));
}

export function newNonce(bytes = 32): string {
  return base64urlEncode(randomBytes(bytes));
}

export function newPoolId(): string {
  return `sbp_${bytesToHex(randomBytes(8))}`;
}

export function newKeyId(): string {
  return `sbk_${bytesToHex(randomBytes(8))}`;
}

export function newRegistrationToken(): string {
  return `sbpr_${base64urlEncode(randomBytes(32))}`;
}

export function newRunGrant(): string {
  return `sbg_${base64urlEncode(randomBytes(32))}`;
}
