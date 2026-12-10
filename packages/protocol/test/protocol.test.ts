import assert from "node:assert/strict";
import test from "node:test";
import {
  INSTANCE_NAME_RE, MAX_CHUNK_BYTES, MAX_INSTANCE_TYPES, MAX_TEXT_FRAME_BYTES, MCP_ENV_PLACEHOLDER_RE, MCP_LAUNCH_MAX_ARGS,
  MCP_LAUNCH_MAX_ENV, validateMcpLaunch, POOL_ID_RE, POOL_KEY_ID_RE, REGISTRATION_TOKEN_RE, RUN_GRANT_RE,
  PoolProtocolError, base64Decode, base64Encode, base64urlDecode, base64urlEncode, connectSignaturePayload,
  decodeChunk, encodeChunk, fingerprint, generateSealingKeyPair, generateSigningKeyPair, isCompatibleProtocol,
  newKeyId, newNonce, newPoolId, newRegistrationToken, newRunGrant, open, parseConnectorTextFrame,
  parsePlatformTextFrame, requestSignaturePayload, seal, sha256Hex, sign, signRequest, utf8Encode, verify,
  verifySignedRequest, parseEgressSwapItem, type ChunkHeader,
} from "@botpods-dev/sandbox-pool-protocol";

const throwsCode = (fn: () => unknown, code: string) =>
  assert.throws(fn, (e: unknown) => e instanceof PoolProtocolError && e.code === code);

test("egress swap item: purpose is absent or exactly \"scrub\"", () => {
  const base = { sessionId: "s", grant: "g", secret: "K", runId: "r", host: "h.test", revision: 3 };
  assert.deepEqual(parseEgressSwapItem(base), base);
  assert.deepEqual(parseEgressSwapItem({ ...base, purpose: "scrub" }), { ...base, purpose: "scrub" });
  assert.equal(parseEgressSwapItem({ ...base, purpose: "deliver" }), null);
  assert.equal(parseEgressSwapItem({ ...base, purpose: "" }), null);
  assert.equal(parseEgressSwapItem({ ...base, purpose: null }), null);
  assert.equal(parseEgressSwapItem({ ...base, host: 1 }), null);
  assert.equal(parseEgressSwapItem(null), null);
});

test("encoding: base64 and base64url round trip", () => {
  for (let n = 0; n < 40; n++) {
    const b = new Uint8Array(n).map((_, i) => (i * 37 + n) & 0xff);
    assert.deepEqual(base64urlDecode(base64urlEncode(b)), b);
    assert.deepEqual(base64Decode(base64Encode(b)), b);
    assert.equal(base64Encode(b), Buffer.from(b).toString("base64"));
    assert.equal(base64urlEncode(b), Buffer.from(b).toString("base64url"));
  }
  assert.throws(() => base64urlDecode("ab=="));
  assert.throws(() => base64urlDecode("a+b/"));
  assert.throws(() => base64Decode("ab"));
});

test("encoding: sha256Hex", async () => {
  assert.equal(await sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(await sha256Hex(utf8Encode("abc")), await sha256Hex("abc"));
});

test("chunk round trip", () => {
  const header: ChunkHeader = { t: "chunk", id: "r1", seq: 3, stream: "stdout" };
  const payload = new Uint8Array([1, 2, 3, 250]);
  const frame = encodeChunk(header, payload);
  const a = decodeChunk(frame);
  assert.deepEqual(a.header, header);
  assert.deepEqual(a.payload, payload);
  const b = decodeChunk(frame.buffer.slice(frame.byteOffset, frame.byteOffset + frame.byteLength) as ArrayBuffer);
  assert.deepEqual(b.payload, payload);
  const max = encodeChunk(header, new Uint8Array(MAX_CHUNK_BYTES));
  assert.equal(decodeChunk(max).payload.length, MAX_CHUNK_BYTES);
});

function rawChunk(header: unknown, payload = new Uint8Array(0), lenOverride?: number): Uint8Array {
  const h = typeof header === "string" ? utf8Encode(header) : utf8Encode(JSON.stringify(header));
  const out = new Uint8Array(4 + h.length + payload.length);
  new DataView(out.buffer).setUint32(0, lenOverride ?? h.length, false);
  out.set(h, 4);
  out.set(payload, 4 + h.length);
  return out;
}

test("chunk rejections", () => {
  const ok = { t: "chunk", id: "x", seq: 0, stream: "data" };
  throwsCode(() => encodeChunk(ok as ChunkHeader, new Uint8Array(MAX_CHUNK_BYTES + 1)), "frame_too_large");
  throwsCode(() => decodeChunk(rawChunk(ok, new Uint8Array(MAX_CHUNK_BYTES + 1))), "frame_too_large");
  throwsCode(() => decodeChunk(rawChunk(ok, undefined, 4097)), "frame_too_large");
  throwsCode(() => decodeChunk(new Uint8Array(2)), "invalid_args");
  throwsCode(() => decodeChunk(rawChunk(ok, undefined, 500)), "invalid_args");
  throwsCode(() => decodeChunk(rawChunk("{nope")), "invalid_args");
  throwsCode(() => decodeChunk(rawChunk([1])), "invalid_args");
  throwsCode(() => decodeChunk(rawChunk({ ...ok, t: "end" })), "invalid_args");
  throwsCode(() => decodeChunk(rawChunk({ ...ok, id: 5 })), "invalid_args");
  throwsCode(() => decodeChunk(rawChunk({ ...ok, seq: 1.5 })), "invalid_args");
  throwsCode(() => decodeChunk(rawChunk({ ...ok, seq: "1" })), "invalid_args");
  throwsCode(() => decodeChunk(rawChunk({ ...ok, stream: "stdin" })), "invalid_args");
});

test("hello.instances validation", () => {
  const hello = { t: "hello", protocol: 1, version: "1.0", driver: "docker", capabilities: ["workspace"], capacity: { max: 4, active: 0 } };
  const parse = (instances: unknown) => parseConnectorTextFrame(JSON.stringify({ ...hello, instances }));
  assert.equal(parseConnectorTextFrame(JSON.stringify(hello)).t, "hello", "absent is valid");
  assert.equal(parse([]).t, "hello");
  assert.equal(parse([{ name: "basic", cpus: 0.5, memoryMb: 1024, pids: 512 }, { name: "a.b_c-1", cpus: 0.01, memoryMb: 64 }]).t, "hello");
  assert.ok(INSTANCE_NAME_RE.test("standard-1") && !INSTANCE_NAME_RE.test("Basic") && !INSTANCE_NAME_RE.test("-x"));
  const ok = { name: "basic", cpus: 1, memoryMb: 1024 };
  const many = Array.from({ length: MAX_INSTANCE_TYPES }, (_, i) => ({ ...ok, name: `i${i}` }));
  assert.equal(parse(many).t, "hello");
  for (const bad of [
    "x", {}, null,
    [...many, { ...ok, name: "extra" }],
    [ok, ok],
    ["basic"],
    [{ ...ok, name: "Bad" }], [{ ...ok, name: 5 }], [{ ...ok, name: "" }],
    [{ ...ok, cpus: 0 }], [{ ...ok, cpus: 257 }], [{ ...ok, cpus: "1" }], [{ ...ok, cpus: null }],
    [{ ...ok, memoryMb: 63 }], [{ ...ok, memoryMb: 1.5 }], [{ ...ok, memoryMb: 1048577 }],
    [{ ...ok, pids: 15 }], [{ ...ok, pids: 1.5 }], [{ ...ok, pids: 1048577 }],
  ]) {
    assert.throws(() => parse(bad), PoolProtocolError, JSON.stringify(bad)?.slice(0, 60));
  }
});

test("connector text frames", () => {
  const hello = { t: "hello", protocol: 1, version: "1.0", driver: "docker", capabilities: ["workspace"], capacity: { max: 4, active: 0 }, extra: 1 };
  assert.equal(parseConnectorTextFrame(JSON.stringify(hello)).t, "hello");
  assert.equal(parseConnectorTextFrame('{"t":"res","id":"a","ok":true,"result":{}}').t, "res");
  assert.equal(parseConnectorTextFrame('{"t":"res","id":"a","ok":false,"error":{"code":"internal","message":"m"}}').t, "res");
  assert.equal(parseConnectorTextFrame('{"t":"end","id":"a"}').t, "end");
  assert.equal(parseConnectorTextFrame('{"t":"credit","id":"a","bytes":10}').t, "credit");
  assert.equal(parseConnectorTextFrame('{"t":"status","capacity":{"max":1,"active":1},"sandboxes":[{"resource":"browser","key":"k","running":true}]}').t, "status");
  for (const t of [
    "not json", "[]", "null", '{"t":5}', '{"t":"bogus"}', '{"t":"welcome"}',
    JSON.stringify({ ...hello, protocol: "1" }),
    JSON.stringify({ ...hello, capabilities: [5] }),
    JSON.stringify({ ...hello, capabilities: "workspace" }),
    JSON.stringify({ ...hello, capacity: { max: 1 } }),
    '{"t":"res","id":1,"ok":true,"result":{}}',
    '{"t":"res","id":"a","ok":true}',
    '{"t":"res","id":"a","ok":false,"error":{"code":"nope","message":"m"}}',
    '{"t":"res","id":"a","ok":false,"error":{"code":"internal"}}',
    '{"t":"credit","id":"a","bytes":-1}',
    '{"t":"credit","id":"a","bytes":"1"}',
    '{"t":"end"}',
    '{"t":"status","capacity":{"max":1,"active":1},"sandboxes":[{"resource":5,"key":"k","running":true}]}',
    '{"t":"status","capacity":{"max":1,"active":1},"sandboxes":[{"resource":"x","key":"k"}]}',
    '{"t":"status","capacity":{"max":1,"active":1},"sandboxes":"x"}',
  ]) throwsCode(() => parseConnectorTextFrame(t), "invalid_args");
});

test("forward compatibility: unknown capabilities and sandbox resources are ignored", () => {
  const hello = { t: "hello", protocol: 1, version: "1.0", driver: "docker", capacity: { max: 4, active: 0 } };
  const h = parseConnectorTextFrame(JSON.stringify({ ...hello, capabilities: ["workspace", "future-thing"] }));
  assert.deepEqual(h.t === "hello" && h.capabilities, ["workspace"]);
  const h2 = parseConnectorTextFrame(JSON.stringify({ ...hello, capabilities: ["workspace", "browser", "mcp"] }));
  assert.deepEqual(h2.t === "hello" && h2.capabilities, ["workspace", "browser", "mcp"]);
  const s = parseConnectorTextFrame(JSON.stringify({
    t: "status", capacity: { max: 2, active: 2 },
    sandboxes: [
      { resource: "workspace", key: "a", running: true },
      { resource: "future-thing", key: "b", running: true },
      { resource: "browser", key: "c", running: false },
    ],
  }));
  assert.deepEqual(s.t === "status" && s.sandboxes.map((x) => x.key), ["a", "c"]);
});

test("validateMcpLaunch", () => {
  const ph = "ph_" + "a".repeat(32);
  const ok = { command: "npx", args: ["-y", "server"], env: { API_KEY: ph, _X1: ph } };
  assert.deepEqual(validateMcpLaunch(ok), ok);
  assert.deepEqual(validateMcpLaunch({ command: "x", args: [], env: {} }), { command: "x", args: [], env: {} });
  assert.equal(MCP_ENV_PLACEHOLDER_RE.test(ph), true);
  const many = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`K${i}`, ph]));
  assert.equal(Object.keys(validateMcpLaunch({ ...ok, env: many(MCP_LAUNCH_MAX_ENV) }).env).length, MCP_LAUNCH_MAX_ENV);
  validateMcpLaunch({ ...ok, args: Array(MCP_LAUNCH_MAX_ARGS).fill("a".repeat(4096)) });
  for (const bad of [
    undefined, null, "x", [], {},
    { ...ok, command: "" }, { ...ok, command: 5 }, { ...ok, command: "a".repeat(513) },
    { ...ok, args: "x" }, { ...ok, args: [1] }, { ...ok, args: Array(MCP_LAUNCH_MAX_ARGS + 1).fill("a") }, { ...ok, args: ["a".repeat(4097)] },
    { ...ok, env: undefined }, { ...ok, env: [] }, { ...ok, env: many(MCP_LAUNCH_MAX_ENV + 1) },
    { ...ok, env: { lower: ph } }, { ...ok, env: { "1A": ph } }, { ...ok, env: { ["A".repeat(65)]: ph } },
    { ...ok, env: { API_KEY: "real-secret" } }, { ...ok, env: { API_KEY: "ph_" + "A".repeat(32) } }, { ...ok, env: { API_KEY: 1 } },
  ]) throwsCode(() => validateMcpLaunch(bad), "invalid_args");
});

test("platform text frames", () => {
  const w = { t: "welcome", protocol: 1, poolId: "sbp_0000000000000000", limits: { maxTextFrameBytes: 1, maxChunkBytes: 1, maxInFlight: 1, streamWindowBytes: 1 } };
  assert.equal(parsePlatformTextFrame(JSON.stringify(w)).t, "welcome");
  assert.equal(parsePlatformTextFrame('{"t":"req","id":"1","op":"sandbox.stop","args":{"a":1},"deadlineMs":5}').t, "req");
  assert.equal(parsePlatformTextFrame('{"t":"cancel","id":"1"}').t, "cancel");
  assert.equal(parsePlatformTextFrame('{"t":"end","id":"1"}').t, "end");
  assert.equal(parsePlatformTextFrame('{"t":"credit","id":"1","bytes":0}').t, "credit");
  for (const t of [
    '{"t":"req","id":"1","op":"rm.rf","args":{}}',
    '{"t":"req","id":"1","op":"sandbox.stop","args":[]}',
    '{"t":"req","id":"1","op":"sandbox.stop"}',
    '{"t":"req","id":1,"op":"sandbox.stop","args":{}}',
    '{"t":"req","id":"1","op":"sandbox.stop","args":{},"deadlineMs":"x"}',
    '{"t":"welcome","protocol":1,"poolId":"p"}',
    '{"t":"hello"}',
    '{"t":"cancel"}',
  ]) throwsCode(() => parsePlatformTextFrame(t), "invalid_args");
});

test("text frame size limit is measured in UTF-8 bytes", () => {
  const pad = (n: number, ch: string) => JSON.stringify({ t: "end", id: ch.repeat(n) });
  const base = utf8Encode(pad(0, "a")).length;
  const okFrame = pad(MAX_TEXT_FRAME_BYTES - base, "a");
  assert.equal(utf8Encode(okFrame).length, MAX_TEXT_FRAME_BYTES);
  assert.equal(parseConnectorTextFrame(okFrame).t, "end");
  throwsCode(() => parseConnectorTextFrame(pad(MAX_TEXT_FRAME_BYTES - base + 1, "a")), "frame_too_large");
  // 2-byte chars: fewer than the limit in UTF-16 units, over it in bytes.
  throwsCode(() => parsePlatformTextFrame(pad(MAX_TEXT_FRAME_BYTES / 2, "é")), "frame_too_large");
});

test("protocol compatibility", () => {
  assert.equal(isCompatibleProtocol(1), true);
  assert.equal(isCompatibleProtocol(2), false);
});

test("ed25519 sign/verify", async () => {
  const a = await generateSigningKeyPair();
  const b = await generateSigningKeyPair();
  assert.equal(base64urlDecode(a.publicKey).length, 32);
  const sig = await sign(a.privateKey, "hello");
  assert.equal(await verify(a.publicKey, "hello", sig), true);
  assert.equal(await verify(a.publicKey, utf8Encode("hello"), sig), true);
  assert.equal(await verify(a.publicKey, "hellO", sig), false);
  assert.equal(await verify(b.publicKey, "hello", sig), false);
  assert.equal(await verify("!!!", "hello", sig), false);
  assert.equal(await verify(a.publicKey, "hello", "!!!"), false);
  assert.equal(await verify(a.publicKey, "hello", ""), false);
  assert.equal(await verify("", "hello", sig), false);
  assert.equal(await verify(a.publicKey, "hello", base64urlEncode(new Uint8Array(64))), false);
  assert.equal(await verify(undefined as unknown as string, "hello", sig), false);
});

test("signature payload formats", async () => {
  assert.equal(connectSignaturePayload("sbp_x", "sbk_y", "n"), "sbp-connect-v1\nsbp_x\nsbk_y\nn");
  assert.equal(requestSignaturePayload("post", "/p", 5, "n", "ab"), "sbp-req-v1\nPOST\n/p\n5\nn\nab");
  assert.equal((await fingerprint(base64urlEncode(utf8Encode("abc")))), await sha256Hex("abc"));
});

test("signed requests", async () => {
  const k = await generateSigningKeyPair();
  const body = '{"a":1}';
  const headers = await signRequest({ privateKey: k.privateKey, keyId: "sbk_0123456789abcdef", method: "post", path: "/x", body });
  assert.deepEqual(Object.keys(headers).sort(), ["sbp-key-id", "sbp-nonce", "sbp-signature", "sbp-timestamp"]);
  const now = Number(headers["sbp-timestamp"]);
  const base = { publicKey: k.publicKey, method: "POST", path: "/x", body, headers, now };
  const good = await verifySignedRequest(base);
  assert.deepEqual(good, { ok: true, nonce: headers["sbp-nonce"]!, keyId: "sbk_0123456789abcdef" });
  assert.equal((await verifySignedRequest({ ...base, headers: new Headers(headers) })).ok, true);
  assert.equal((await verifySignedRequest({ ...base, body: utf8Encode(body) })).ok, true);
  assert.equal((await verifySignedRequest({ ...base, now: now + 59_000 })).ok, true);
  assert.equal((await verifySignedRequest({ ...base, now: now - 59_000 })).ok, true);
  assert.equal((await verifySignedRequest({ ...base, now: now + 61_000 })).ok, false);
  assert.equal((await verifySignedRequest({ ...base, now: now - 61_000 })).ok, false);
  assert.equal((await verifySignedRequest({ ...base, now: now + 5_000, windowMs: 1000 })).ok, false);
  assert.equal((await verifySignedRequest({ ...base, method: "GET" })).ok, false);
  assert.equal((await verifySignedRequest({ ...base, path: "/y" })).ok, false);
  assert.equal((await verifySignedRequest({ ...base, body: '{"a":2}' })).ok, false);
  assert.equal((await verifySignedRequest({ ...base, headers: { ...headers, "sbp-nonce": "zzz" } })).ok, false);
  assert.equal((await verifySignedRequest({ ...base, headers: { ...headers, "sbp-timestamp": String(now + 1) } })).ok, false);
  const other = await generateSigningKeyPair();
  assert.equal((await verifySignedRequest({ ...base, publicKey: other.publicKey })).ok, false);
  const { "sbp-signature": _s, ...missing } = headers;
  assert.deepEqual(await verifySignedRequest({ ...base, headers: missing }), { ok: false, reason: "missing_headers" });
});

test("seal/open", async () => {
  const kp = await generateSealingKeyPair();
  const other = await generateSealingKeyPair();
  const pt = utf8Encode("super secret");
  const aad = "sbp_0123456789abcdef\nworkspace-1";
  const box = await seal(kp.publicKey, pt, aad);
  assert.deepEqual(await open(kp.privateKey, box, aad), pt);
  assert.equal(base64urlDecode(box.iv).length, 12);
  assert.equal(base64urlDecode(box.epk).length, 32);
  const box2 = await seal(kp.publicKey, pt, aad);
  assert.notEqual(box.epk, box2.epk);
  await assert.rejects(open(kp.privateKey, box, aad + "x"));
  await assert.rejects(open(other.privateKey, box, aad));
  const ct = base64urlDecode(box.ct);
  ct[0] = ct[0]! ^ 1;
  await assert.rejects(open(kp.privateKey, { ...box, ct: base64urlEncode(ct) }, aad));
  const iv = base64urlDecode(box.iv);
  iv[0] = iv[0]! ^ 1;
  await assert.rejects(open(kp.privateKey, { ...box, iv: base64urlEncode(iv) }, aad));
  await assert.rejects(open(kp.privateKey, { ...box, epk: box2.epk }, aad));
});

test("id formats", () => {
  assert.match(newPoolId(), POOL_ID_RE);
  assert.match(newKeyId(), POOL_KEY_ID_RE);
  assert.match(newRegistrationToken(), REGISTRATION_TOKEN_RE);
  assert.match(newRunGrant(), RUN_GRANT_RE);
  assert.equal(base64urlDecode(newNonce()).length, 32);
  assert.equal(base64urlDecode(newNonce(16)).length, 16);
  assert.notEqual(newPoolId(), newPoolId());
});
