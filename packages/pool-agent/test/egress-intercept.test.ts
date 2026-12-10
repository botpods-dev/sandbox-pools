import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, afterEach, before, beforeEach, describe, it } from "node:test";
import {
  generateSealingKeyPair,
  generateSigningKeyPair,
  newKeyId,
  newPoolId,
} from "@botpods-dev/sandbox-pool-protocol";
import { ensureCa } from "../src/ca";
import { IpRegistry, createSandboxProxy, listen } from "../src/egress-proxy";
import { createEgressInterceptor, type EgressInterceptor } from "../src/egress-intercept";
import type { EgressIdentity } from "../src/identity";
import { createLogger } from "../src/log";
import { createLeafIssuer } from "../src/mitm";
import { createPlatformClient } from "../src/platform-client";
import { FakeEgressPlatform, HOST, PLACEHOLDER, SECRET } from "./fake-egress-platform";

interface Got { status: number; headers: http.IncomingHttpHeaders; body: string }

describe("egress interception", () => {
  let dir: string;
  let identity: EgressIdentity;
  let platform: FakeEgressPlatform;
  let egressCaPem = "";
  let upstream: https.Server;
  let plainUpstream: http.Server;
  let upstreamPort = 0;
  let plainPort = 0;
  let upstreamHits: Array<{ url: string; headers: http.IncomingHttpHeaders; body: string }> = [];
  let wsHits = 0;
  let registry: IpRegistry;
  let proxy: http.Server;
  let proxyPort = 0;
  let interceptor: EgressInterceptor;
  let logs: string[] = [];
  let issuer: Awaited<ReturnType<typeof createLeafIssuer>>;
  const echoMode = { leak: false, extra: "" };

  before(async () => {
    dir = await mkdtemp(path.join(tmpdir(), "egress-intercept-"));
    identity = { poolId: newPoolId(), keyId: newKeyId(), signing: await generateSigningKeyPair(), sealing: await generateSealingKeyPair() };
    platform = new FakeEgressPlatform(() => identity);
    await platform.start();

    // The upstream "internet": real TLS with its OWN CA that only the egress (via the test hook) trusts.
    const upCa = await ensureCa(path.join(dir, "up-ca"));
    const upIssuer = await createLeafIssuer(upCa);
    const onReq = (req: http.IncomingMessage, res: http.ServerResponse) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        upstreamHits.push({ url: req.url ?? "", headers: req.headers, body });
        const out = echoMode.leak ? `you sent ${SECRET} ${echoMode.extra} in the body` : "ok";
        res.writeHead(200, { "content-type": "text/plain", "x-echo": echoMode.leak ? SECRET : "none" }).end(out);
      });
    };
    upstream = https.createServer({ SNICallback: (sn, cb) => void upIssuer.contextFor(sn).then((c) => cb(null, c)) }, onReq);
    upstream.on("upgrade", (_req, socket) => {
      wsHits++;
      socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
      socket.on("data", (d) => socket.write(Buffer.concat([Buffer.from("echo:"), d])));
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
    upstreamPort = (upstream.address() as net.AddressInfo).port;
    plainUpstream = http.createServer(onReq);
    await new Promise<void>((r) => plainUpstream.listen(0, "127.0.0.1", r));
    plainPort = (plainUpstream.address() as net.AddressInfo).port;

    const egressCa = await ensureCa(path.join(dir, "egress-ca"));
    egressCaPem = egressCa.certPem;
    issuer = await createLeafIssuer(egressCa);
    (globalThis as any).__upCa = upCa.certPem;
  });

  async function boot(resource: "workspace" | "browser" | "mcp" = "workspace"): Promise<void> {
    logs = [];
    const log = createLogger({ component: "egress", level: "debug", sink: (l) => logs.push(l) });
    registry = new IpRegistry();
    registry.set("127.0.0.1", { resource, key: "ws-1" });
    interceptor = createEgressInterceptor({
      leaf: issuer,
      platform: createPlatformClient({ platformUrl: platform.url, identity, log }),
      log,
      resolve: async () => ["127.0.0.1"],
      allowDestination: () => true,
      upstreamCa: (globalThis as any).__upCa,
    });
    proxy = createSandboxProxy({ registry, listen: { host: "127.0.0.1", port: 0 }, allowDestination: () => true, resolve: async () => ["127.0.0.1"], intercept: interceptor.intercept, http: interceptor.http, log });
    proxyPort = (await listen(proxy, { host: "127.0.0.1", port: 0 })).port;
  }

  beforeEach(async () => {
    platform.reset();
    upstreamHits = [];
    wsHits = 0;
    echoMode.leak = false;
    echoMode.extra = "";
    await boot();
  });
  afterEach(async () => {
    interceptor.close();
    proxy.closeAllConnections();
    await new Promise<void>((r) => proxy.close(() => r()));
  });
  after(async () => {
    await platform.stop();
    upstream.closeAllConnections();
    upstream.close();
    plainUpstream.closeAllConnections();
    plainUpstream.close();
  });

  /** CONNECT through the proxy, then TLS to the "origin" trusting only the egress CA. */
  function tunnel(opts: { host?: string; port?: number; localAddress?: string } = {}): Promise<tls.TLSSocket> {
    const host = opts.host ?? HOST;
    return new Promise((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: `${host}:${opts.port ?? upstreamPort}`, localAddress: opts.localAddress });
      req.on("connect", (res, socket) => {
        if (res.statusCode !== 200) {
          socket.destroy();
          return reject(new Error(`CONNECT ${res.statusCode}`));
        }
        const t = tls.connect({ socket, servername: host, ca: egressCaPem, ALPNProtocols: ["http/1.1"] });
        t.once("secureConnect", () => resolve(t));
        t.once("error", reject);
      });
      req.on("error", reject);
      req.end();
    });
  }

  async function get(opts: { path?: string; method?: string; headers?: Record<string, string>; body?: string; host?: string } = {}): Promise<Got> {
    const t = await tunnel({ host: opts.host });
    return new Promise((resolve, reject) => {
      // the socket is already TLS-encrypted: speak plain HTTP over it
      const req = http.request({ agent: new (class extends http.Agent { createConnection() { return t; } })(), path: opts.path ?? "/", method: opts.method ?? "GET", headers: { host: `${opts.host ?? HOST}:${upstreamPort}`, ...opts.headers } }, (res) => {
        let body = "";
        res.on("data", (d) => (body += d));
        res.on("end", () => {
          t.destroy();
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body });
        });
      });
      req.on("error", reject);
      req.end(opts.body);
    });
  }

  const noLeak = () => {
    const all = logs.join("\n");
    assert.ok(!all.includes(SECRET), "swapped value must never be logged");
    assert.ok(!all.includes(platform.grant), "grant must never be logged");
  };

  it("swaps a placeholder in header, URL and body; the real value reaches the upstream over real TLS", async () => {
    const r = await get({ method: "POST", path: `/v1/${PLACEHOLDER}?k=${PLACEHOLDER}`, headers: { authorization: `Bearer ${PLACEHOLDER}`, "content-type": "text/plain" }, body: `{"key":"${PLACEHOLDER}"}` });
    assert.equal(r.status, 200);
    assert.equal(upstreamHits.length, 1);
    const hit = upstreamHits[0]!;
    assert.equal(hit.headers.authorization, `Bearer ${SECRET}`);
    assert.ok(hit.url.includes(SECRET) && !hit.url.includes(PLACEHOLDER));
    assert.equal(hit.body, `{"key":"${SECRET}"}`);
    assert.equal(hit.headers.host, `${HOST}:${upstreamPort}`);
    assert.equal(hit.headers["content-length"], String(Buffer.byteLength(hit.body)));
    // the platform saw exactly one signed snapshot and one swap with the right shape
    assert.equal(platform.badSignatures, 0);
    assert.deepEqual(platform.snapshotCalls[0], { resource: "workspace", key: "ws-1" });
    const item = platform.swapCalls[0]!.items[0];
    assert.deepEqual({ ...item, grant: undefined }, { sessionId: "sess-1", grant: undefined, secret: "API_KEY", runId: "run-1", host: HOST, revision: 3 });
    noLeak();
  });

  it("the sandbox only ever sees the placeholder: the response is scrubbed while the value lives", async () => {
    echoMode.leak = true;
    const r = await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
    assert.equal(r.status, 200);
    assert.ok(!r.body.includes(SECRET) && r.body.includes(PLACEHOLDER));
    assert.equal(r.headers["x-echo"], PLACEHOLDER);
    noLeak();
  });

  it("makes a swap platform call for every request (no value cache) and a snapshot per request", async () => {
    await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
    await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
    assert.equal(platform.swapCalls.length, 2);
    assert.equal(platform.snapshotCalls.length, 2);
  });

  it("serves keep-alive HTTP/1.1 on one intercepted connection", async () => {
    const t = await tunnel();
    const out = await new Promise<string>((resolve) => {
      let s = "";
      t.on("data", (d) => (s += d.toString()));
      t.on("close", () => resolve(s));
      t.write(`GET /a HTTP/1.1\r\nHost: ${HOST}\r\nConnection: keep-alive\r\n\r\n`);
      setTimeout(() => t.write(`GET /b HTTP/1.1\r\nHost: ${HOST}\r\nConnection: close\r\n\r\n`), 300);
    });
    assert.equal((out.match(/HTTP\/1\.1 200/g) ?? []).length, 2);
    assert.deepEqual(upstreamHits.map((h) => h.url), ["/a", "/b"]);
    assert.equal(t.alpnProtocol, "http/1.1");
  });

  it("leaf certificate chains to the CA and its SAN matches the CONNECT host", async () => {
    const t = await tunnel();
    assert.equal(t.authorized, true);
    const peer = t.getPeerCertificate();
    assert.match(String(peer.subjectaltname), /DNS:upstream\.test/);
    const leaf = new X509Certificate(peer.raw);
    assert.ok(leaf.verify(new X509Certificate(egressCaPem).publicKey));
    assert.equal(leaf.ca, false);
    t.destroy();
    // a different host gets a different cert, still chained
    const t2 = await tunnel({ host: "other.test" });
    assert.match(String(t2.getPeerCertificate().subjectaltname), /DNS:other\.test/);
    t2.destroy();
    // a client that offers only h2 gets no application protocol (HTTP/2 is not offered)
    await assert.rejects(new Promise((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: `${HOST}:${upstreamPort}` });
      req.on("connect", (_r, socket) => {
        const x = tls.connect({ socket, servername: HOST, ca: egressCaPem, ALPNProtocols: ["h2"] });
        x.once("secureConnect", () => resolve(x));
        x.once("error", reject);
      });
      req.end();
    }));
  });

  it("leaf cache is a bounded LRU", async () => {
    const small = await createLeafIssuer(await ensureCa(path.join(dir, "lru-ca")), { maxEntries: 2 });
    for (const h of ["a.test", "b.test", "c.test", "a.test"]) await small.contextFor(h);
    assert.equal(small.size, 2);
  });

  it("refuses an unregistered source IP", async () => {
    await assert.rejects(tunnel({ localAddress: "127.0.0.2" }), /CONNECT 403/);
    assert.equal(platform.snapshotCalls.length, 0);
  });

  it("placeholder sent to a host outside the row's allowed hosts is a 403 and nothing is swapped", async () => {
    platform.allowedHosts = ["somewhere-else.test"];
    const r = await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
    assert.equal(r.status, 403);
    assert.equal(upstreamHits.length, 0);
    assert.equal(platform.swapCalls.length, 0);
    assert.ok(logs.some((l) => l.includes("proxy_block")), "block recorded locally");
    noLeak();
  });

  describe("host-scoped secrets", () => {
    const PLACEHOLDER_B = "ph_" + "b1c2d3e4".repeat(4);
    const SECRET_B = "other-s3cr3t-value-9876543";
    const HOST_B = "b.test";
    const HOST_C = "c.test";
    beforeEach(() => {
      platform.allowedHosts = [HOST]; // secret A: HOST only
      platform.extraSecrets = [{ secretName: "OTHER_KEY", placeholder: PLACEHOLDER_B, value: SECRET_B, allowedHosts: [HOST_B] }];
      echoMode.leak = true;
      echoMode.extra = SECRET_B;
    });

    it("a request to a third host with no placeholder passes and the response is scrubbed of both values", async () => {
      const r = await get({ host: HOST_C });
      assert.equal(r.status, 200);
      assert.ok(!r.body.includes(SECRET) && !r.body.includes(SECRET_B));
      assert.ok(r.body.includes(PLACEHOLDER) && r.body.includes(PLACEHOLDER_B));
      assert.equal(platform.swapCalls.length, 2);
      for (const c of platform.swapCalls) assert.equal(c.items[0].purpose, "scrub");
    });

    it("delivery for A's host swaps A's value; the other secret is resolved for scrubbing only", async () => {
      const r = await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
      assert.equal(r.status, 200);
      assert.equal(upstreamHits[0]!.headers.authorization, `Bearer ${SECRET}`);
      assert.ok(!r.body.includes(SECRET) && !r.body.includes(SECRET_B));
      const items = platform.swapCalls.map((c) => c.items[0]);
      const a = items.find((i) => i.secret === "API_KEY");
      const b = items.find((i) => i.secret === "OTHER_KEY");
      assert.ok(!("purpose" in a), "delivery item carries no purpose field");
      assert.equal(b.purpose, "scrub");
    });

    it("A's placeholder sent to B's host is still blocked", async () => {
      const r = await get({ host: HOST_B, headers: { authorization: `Bearer ${PLACEHOLDER}` } });
      assert.equal(r.status, 403);
      assert.equal(upstreamHits.length, 0);
      assert.equal(platform.swapCalls.length, 0);
    });

    it("a platform that does not know purpose: scrub reads fall back to plain reads", async () => {
      platform.rejectPurpose = true;
      platform.extraSecrets = [];
      echoMode.extra = "";
      // Placeholder-free request to the host the only live secret allows: works as before the field existed.
      const r = await get({});
      assert.equal(r.status, 200);
      assert.ok(!r.body.includes(SECRET));
      const items = platform.swapCalls.map((c) => c.items[0]);
      assert.equal(items.length, 2);
      assert.equal(items[0].purpose, "scrub");
      assert.ok(!("purpose" in items[1]), "the retry is a plain read");
    });
  });

  it("swap denied -> 502 and nothing reaches the upstream", async () => {
    platform.swapMode = "denied";
    const r = await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
    assert.equal(r.status, 502);
    assert.equal(upstreamHits.length, 0);
  });

  it("platform auth/rate-limit failures (HTTP 429) fail closed with 502", async () => {
    platform.swapMode = 429;
    assert.equal((await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } })).status, 502);
    assert.equal(upstreamHits.length, 0);
  });

  it("stale -> reloads the snapshot and retries once", async () => {
    platform.swapMode = "stale-once";
    const r = await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
    assert.equal(r.status, 200);
    assert.equal(platform.snapshotCalls.length, 2);
    assert.equal(platform.swapCalls.length, 2);
    assert.equal(upstreamHits[0]!.headers.authorization, `Bearer ${SECRET}`);
  });

  it("after the run ends (platform denies) the same request is a 502", async () => {
    assert.equal((await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } })).status, 200);
    platform.swapMode = "denied";
    assert.equal((await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } })).status, 502);
    assert.equal(upstreamHits.length, 1);
  });

  it("platform unreachable / snapshot failure -> 502", async () => {
    const dead = createEgressInterceptor({
      leaf: issuer, platform: createPlatformClient({ platformUrl: "http://127.0.0.1:1", identity }), resolve: async () => ["127.0.0.1"], allowDestination: () => true, upstreamCa: (globalThis as any).__upCa,
    });
    const p2 = createSandboxProxy({ registry, listen: { host: "127.0.0.1", port: 0 }, allowDestination: () => true, resolve: async () => ["127.0.0.1"], intercept: dead.intercept, http: dead.http });
    const port = (await listen(p2, { host: "127.0.0.1", port: 0 })).port;
    const saved = proxyPort;
    proxyPort = port;
    try {
      assert.equal((await get()).status, 502);
    } finally {
      proxyPort = saved;
      dead.close();
      p2.closeAllConnections();
      p2.close();
    }
  });

  it("strips client-sent x-cap-* headers: the client cannot choose its identity or profile", async () => {
    const r = await get({ headers: { "x-cap-consumer": "browser", "x-cap-sandbox-name": "victim", "x-cap-workspace": "nope", "x-cap-extra": "1", authorization: `Bearer ${PLACEHOLDER}` } });
    assert.equal(r.status, 200); // still the registry's workspace identity, not browser, not refused
    assert.deepEqual(platform.snapshotCalls, [{ resource: "workspace", key: "ws-1" }]);
    assert.ok(!Object.keys(upstreamHits[0]!.headers).some((h) => h.startsWith("x-cap-")));
  });

  it("browser identity: any placeholder token is a 403 with no swap call; plain requests still pass", async () => {
    interceptor.close();
    proxy.closeAllConnections();
    await new Promise<void>((r) => proxy.close(() => r()));
    await boot("browser");
    const bad = await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
    assert.equal(bad.status, 403);
    assert.equal(platform.swapCalls.length, 0);
    assert.equal(upstreamHits.length, 0);
    const ok = await get({ path: "/plain" });
    assert.equal(ok.status, 200);
    assert.equal(platform.swapCalls.length, 0);
    assert.deepEqual(platform.snapshotCalls.every((c) => c.resource === "browser"), true);
  });

  it("browser identity: a placeholder in the URL, a header NAME, the body or a websocket handshake is blocked and swap is never called", async () => {
    interceptor.close();
    proxy.closeAllConnections();
    await new Promise<void>((r) => proxy.close(() => r()));
    await boot("browser");
    const inUrl = await get({ path: `/pay?token=${PLACEHOLDER}` });
    assert.equal(inUrl.status, 403);
    const inBody = await get({ method: "POST", body: `grant=${PLACEHOLDER}`, headers: { "content-type": "application/x-www-form-urlencoded" } });
    assert.equal(inBody.status, 403);
    const inName = await get({ headers: { [`x-${PLACEHOLDER.toLowerCase()}`]: "1" } });
    assert.equal(inName.status, 403);
    const ws = await upgrade(await tunnel(), `/ws?token=${PLACEHOLDER}`);
    assert.match(ws.head, /^HTTP\/1\.1 403/);
    assert.equal(wsHits, 0);
    assert.equal(upstreamHits.length, 0, "nothing blocked reached the upstream");
    assert.equal(platform.swapCalls.length, 0, "a browser never consumes a placeholder");
    // The snapshot is still pulled per request for the owner and the allowed hosts, under the browser identity.
    assert.ok(platform.snapshotCalls.length > 0 && platform.snapshotCalls.every((c) => c.resource === "browser"));
    const ok = await get({ path: "/page" });
    assert.equal(ok.status, 200);
    assert.ok(!Object.keys(upstreamHits[0]!.headers).some((h) => h.startsWith("x-cap-")), "identity headers never reach the internet");
  });

  it("mcp identity: placeholders are swapped like a workspace, platform calls carry resource mcp, and the identity headers never reach the upstream", async () => {
    interceptor.close();
    proxy.closeAllConnections();
    await new Promise<void>((r) => proxy.close(() => r()));
    await boot("mcp");
    // a client cannot pick its own consumer profile: the registry's mcp identity wins
    const r = await get({ method: "POST", path: `/v1/${PLACEHOLDER}`, headers: { authorization: `Bearer ${PLACEHOLDER}`, "x-cap-consumer": "browser", "x-cap-workspace": "shared", "content-type": "text/plain" }, body: `{"key":"${PLACEHOLDER}"}` });
    assert.equal(r.status, 200);
    assert.equal(upstreamHits.length, 1);
    const hit = upstreamHits[0]!;
    assert.equal(hit.headers.authorization, `Bearer ${SECRET}`);
    assert.ok(hit.url.includes(SECRET) && !hit.url.includes(PLACEHOLDER));
    assert.equal(hit.body, `{"key":"${SECRET}"}`);
    assert.ok(!Object.keys(hit.headers).some((h) => h.startsWith("x-cap-")), "identity headers never reach the internet");
    assert.deepEqual(platform.snapshotCalls[0], { resource: "mcp", key: "ws-1" });
    assert.equal(platform.swapCalls.length, 1);
    assert.deepEqual({ resource: platform.swapCalls[0]!.resource, key: platform.swapCalls[0]!.key }, { resource: "mcp", key: "ws-1" });
    assert.equal(platform.badSignatures, 0);
    noLeak();
    // the response scrub covers the live value
    echoMode.leak = true;
    const leaked = await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } });
    assert.ok(!leaked.body.includes(SECRET) && leaked.body.includes(PLACEHOLDER));
    noLeak();
    // a placeholder sent to a host outside the row's allowed hosts is still refused
    platform.allowedHosts = ["somewhere-else.test"];
    assert.equal((await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } })).status, 403);
  });

  it("the swap path is for workspace and mcp only: the same request is refused for a browser identity", async () => {
    for (const resource of ["workspace", "mcp"] as const) {
      interceptor.close();
      proxy.closeAllConnections();
      await new Promise<void>((r) => proxy.close(() => r()));
      await boot(resource);
      platform.reset();
      upstreamHits = [];
      assert.equal((await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } })).status, 200, resource);
      assert.equal(platform.swapCalls.length, 1, resource);
    }
    interceptor.close();
    proxy.closeAllConnections();
    await new Promise<void>((r) => proxy.close(() => r()));
    await boot("browser");
    platform.reset();
    upstreamHits = [];
    assert.equal((await get({ headers: { authorization: `Bearer ${PLACEHOLDER}` } })).status, 403);
    assert.equal(platform.swapCalls.length, 0);
  });

  it("plain-HTTP proxy requests go through the same core", async () => {
    const r: Got = await new Promise((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "GET", path: `http://${HOST}:${plainPort}/p`, headers: { host: `${HOST}:${plainPort}`, authorization: `Bearer ${PLACEHOLDER}` } }, (res) => {
        let body = "";
        res.on("data", (d) => (body += d));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(r.status, 200);
    assert.equal(upstreamHits[0]!.headers.authorization, `Bearer ${SECRET}`);
    noLeak();
  });

  function upgrade(t: tls.TLSSocket, pathAndQuery: string, extra = ""): Promise<{ head: string; t: tls.TLSSocket }> {
    return new Promise((resolve) => {
      let s = "";
      const onData = (d: Buffer) => {
        s += d.toString();
        if (s.includes("\r\n\r\n")) {
          t.off("data", onData);
          resolve({ head: s, t });
        }
      };
      t.on("data", onData);
      t.on("close", () => resolve({ head: s, t }));
      t.write(`GET ${pathAndQuery} HTTP/1.1\r\nHost: ${HOST}:${upstreamPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n${extra}\r\n`);
    });
  }

  it("websocket upgrade carrying a placeholder (URL or header) is a 403 and never reaches the upstream", async () => {
    const a = await upgrade(await tunnel(), `/ws?token=${PLACEHOLDER}`);
    assert.match(a.head, /^HTTP\/1\.1 403/);
    const b = await upgrade(await tunnel(), "/ws", `Authorization: Bearer ${PLACEHOLDER}\r\n`);
    assert.match(b.head, /^HTTP\/1\.1 403/);
    assert.equal(wsHits, 0);
    assert.equal(platform.swapCalls.length, 0);
  });

  it("websocket upgrade without a placeholder is spliced to the upstream (frames pass raw)", async () => {
    const { head, t } = await upgrade(await tunnel(), "/ws", "X-Cap-Consumer: browser\r\n");
    assert.match(head, /^HTTP\/1\.1 101/);
    assert.equal(wsHits, 1);
    const echoed = await new Promise<string>((resolve) => {
      t.once("data", (d) => resolve(d.toString()));
      t.write("hello");
    });
    assert.equal(echoed, "echo:hello");
    t.destroy();
  });

  it("an upstream with an untrusted certificate is refused (502)", async () => {
    const strict = createEgressInterceptor({ leaf: issuer, platform: createPlatformClient({ platformUrl: platform.url, identity }), resolve: async () => ["127.0.0.1"], allowDestination: () => true });
    const p2 = createSandboxProxy({ registry, listen: { host: "127.0.0.1", port: 0 }, allowDestination: () => true, resolve: async () => ["127.0.0.1"], intercept: strict.intercept, http: strict.http });
    const port = (await listen(p2, { host: "127.0.0.1", port: 0 })).port;
    const saved = proxyPort;
    proxyPort = port;
    try {
      assert.equal((await get()).status, 502);
      assert.equal(upstreamHits.length, 0);
    } finally {
      proxyPort = saved;
      strict.close();
      p2.closeAllConnections();
      p2.close();
    }
  });

  it("destinations outside the allow policy are refused by the upstream pin (no DNS rebinding)", async () => {
    const guarded = createEgressInterceptor({ leaf: issuer, platform: createPlatformClient({ platformUrl: platform.url, identity }), resolve: async () => ["127.0.0.1"], upstreamCa: (globalThis as any).__upCa });
    // default allowDestination = public IPs only: loopback upstream must be refused even though the proxy was told otherwise
    const p2 = createSandboxProxy({ registry, listen: { host: "127.0.0.1", port: 0 }, allowDestination: () => true, resolve: async () => ["127.0.0.1"], intercept: guarded.intercept, http: guarded.http });
    const port = (await listen(p2, { host: "127.0.0.1", port: 0 })).port;
    const saved = proxyPort;
    proxyPort = port;
    try {
      assert.equal((await get()).status, 502);
      assert.equal(upstreamHits.length, 0);
    } finally {
      proxyPort = saved;
      guarded.close();
      p2.closeAllConnections();
      p2.close();
    }
  });

  it("plain HTTP inside a CONNECT tunnel (non-TLS port) goes through the same core", async () => {
    const out = await new Promise<string>((resolve) => {
      const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: `${HOST}:${plainPort}` });
      req.on("connect", (_r, socket) => {
        let s = "";
        socket.on("data", (d) => (s += d.toString()));
        socket.on("close", () => resolve(s));
        socket.write(`GET /t HTTP/1.1\r\nHost: ${HOST}\r\nAuthorization: Bearer ${PLACEHOLDER}\r\nConnection: close\r\n\r\n`);
      });
      req.end();
    });
    assert.match(out, /HTTP\/1\.1 200/);
    assert.equal(upstreamHits[0]!.headers.authorization, `Bearer ${SECRET}`);
  });

  it("a non-HTTP tunnel is dropped", async () => {
    const closed = await new Promise<boolean>((resolve) => {
      const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: `${HOST}:${upstreamPort}` });
      req.on("connect", (_r, socket) => {
        socket.on("close", () => resolve(true));
        socket.on("error", () => undefined);
        socket.write("SSH-2.0-evil\r\n\r\n");
      });
      req.end();
      setTimeout(() => resolve(false), 3000).unref();
    });
    assert.equal(closed, true);
  });
});
