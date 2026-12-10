/**
 * TLS interception + placeholder swap for the pool egress.
 *
 * Every request from a registered sandbox IP is handed to the egress policy core,
 * `handleEgressRequest` (package `@botpods-dev/sandbox-pool-egress`, bundled by esbuild), with Node
 * implementations of its `EgressDeps`:
 *   load/loadShared      -> platform snapshot pull (per request, never cached)
 *   resolveSecret        -> platform swap, one item per call (never cached; values live only in this process)
 *   record/recordShared  -> LOCAL structured log only (security events are logged locally only)
 *   fetchImpl            -> node:http(s) to the real upstream, pinned to a resolved public IP, redirects not followed
 * Identity headers are set here from the registry (source IP) after stripping every client-sent `x-cap-*` header,
 * so the sandbox can never choose its own identity.
 *
 * HTTPS: CONNECT -> 200 -> sniff -> TLS terminated with a leaf cert for the CONNECT host (mitm.ts), HTTP/1.1 only
 * (ALPN `http/1.1`). The connection is then served by an in-memory node:http server (keep-alive supported).
 * A first byte that is not a TLS ClientHello is treated as plain HTTP/1.1 inside the tunnel; anything that does not
 * parse as HTTP is dropped. WebSocket upgrades bypass the core (see `serveUpgrade`).
 */
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import type { Duplex } from "node:stream";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { handleEgressRequest, type EgressDeps } from "@botpods-dev/sandbox-pool-egress";
import { BROWSER_CONSUMER, CONSUMER_HEADER, CONTAINER_HEADER, MCP_CONSUMER, SANDBOX_HEADER, SHARED_WORKSPACE, WORKSPACE_HEADER } from "@botpods-dev/sandbox-pool-egress";
import { BLOCK_BODY, findPlaceholderTokens, normalizeHost } from "@botpods-dev/sandbox-pool-egress";
import type { EgressLogEvent } from "@botpods-dev/sandbox-pool-egress";
import type { SandboxProxyOptions, RegistryEntry, Resolver } from "./egress-proxy";
import { defaultResolve, isPublicIp } from "./egress-proxy";
import type { Logger } from "./log";
import { silentLogger } from "./log";
import type { LeafIssuer } from "./mitm";
import type { PlatformClient, SnapshotBundle } from "./platform-client";

export interface EgressInterceptorOptions {
  leaf: LeafIssuer;
  platform: PlatformClient;
  log?: Logger;
  resolve?: Resolver;
  allowDestination?: (ip: string) => boolean;
  /** Extra trust roots for the UPSTREAM TLS connection (tests); system roots stay trusted. */
  upstreamCa?: string | Buffer | Array<string | Buffer>;
  now?: () => number;
  upstreamTimeoutMs?: number;
}

export interface EgressInterceptor {
  intercept: NonNullable<SandboxProxyOptions["intercept"]>;
  http: NonNullable<SandboxProxyOptions["http"]>;
  close(): void;
}

interface ConnInfo {
  source: RegistryEntry;
  host: string;
  port: number;
  scheme: "https" | "http";
}

const BODY_BUFFER_CAP = 1024 * 1024;
const DROP_REQUEST_HEADERS = new Set(["proxy-connection", "proxy-authorization", "expect"]);
const HOP_RESPONSE = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);

const urlHost = (h: string) => (h.includes(":") ? `[${h}]` : h);

export function createEgressInterceptor(opts: EgressInterceptorOptions): EgressInterceptor {
  const log = opts.log ?? silentLogger;
  const resolve = opts.resolve ?? defaultResolve;
  const allow = opts.allowDestination ?? isPublicIp;
  const now = opts.now ?? Date.now;
  const conns = new WeakMap<Duplex, ConnInfo>();
  const ca = opts.upstreamCa === undefined ? undefined : [...tls.rootCertificates, ...(Array.isArray(opts.upstreamCa) ? opts.upstreamCa : [opts.upstreamCa])];

  async function pick(host: string): Promise<string> {
    for (const ip of await resolve(host)) if (allow(ip)) return ip;
    throw new Error("no allowed address");
  }

  // ---------- upstream fetch (node:http(s), pinned IP, no redirects, no decompression) ----------
  async function upstreamFetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const secure = url.protocol === "https:";
    if (!secure && url.protocol !== "http:") throw new Error("unsupported scheme");
    const hostname = url.hostname.replace(/^\[|\]$/g, "");
    const ip = await pick(hostname);
    const headers: Record<string, string | string[]> = {};
    for (const [k, v] of request.headers) {
      if (k === "host" || k === "content-length" || HOP_RESPONSE.has(k)) continue;
      headers[k] = v;
    }
    headers.host = url.host;
    const method = request.method;
    const reader = request.body ? request.body.getReader() : null;
    const first: Uint8Array[] = [];
    let size = 0;
    let done = reader === null;
    while (reader && !done && size <= BODY_BUFFER_CAP) {
      const r = await reader.read();
      if (r.done) done = true;
      else {
        first.push(r.value);
        size += r.value.byteLength;
      }
    }
    if (done) {
      if (size > 0 || !["GET", "HEAD", "DELETE", "OPTIONS"].includes(method)) headers["content-length"] = String(size);
    } // else: chunked (no content-length)

    return new Promise<Response>((resolveResp, reject) => {
      const base = { host: ip, port: Number(url.port || (secure ? 443 : 80)), method, path: `${url.pathname}${url.search}`, headers, agent: false } as const;
      const req = secure
        ? https.request({ ...base, servername: net.isIP(hostname) ? undefined : hostname, ca })
        : http.request(base);
      const timer = setTimeout(() => req.destroy(new Error("timeout")), opts.upstreamTimeoutMs ?? 60_000);
      const onAbort = () => req.destroy(new Error("aborted"));
      request.signal.addEventListener("abort", onAbort, { once: true });
      req.once("error", (e) => {
        clearTimeout(timer);
        reject(e);
      });
      req.once("response", (ires) => {
        clearTimeout(timer);
        const h = new Headers();
        for (let i = 0; i + 1 < ires.rawHeaders.length; i += 2) h.append(ires.rawHeaders[i]!, ires.rawHeaders[i + 1]!);
        const status = ires.statusCode ?? 502;
        const noBody = method === "HEAD" || status === 204 || status === 205 || status === 304;
        if (noBody) ires.resume();
        ires.once("close", () => request.signal.removeEventListener("abort", onAbort));
        resolveResp(new Response(noBody ? null : (Readable.toWeb(ires) as unknown as ReadableStream), { status, headers: h }));
      });
      for (const c of first) req.write(c);
      if (done) req.end();
      else {
        void (async () => {
          try {
            for (;;) {
              const r = await reader!.read();
              if (r.done) break;
              if (!req.write(r.value)) await new Promise((res) => req.once("drain", res));
            }
            req.end();
          } catch (e) {
            req.destroy(e as Error);
          }
        })();
      }
    });
  }

  // ---------- one request through the platform core ----------
  function buildDeps(entry: RegistryEntry): EgressDeps {
    let current: SnapshotBundle | null = null;
    const load = async () => {
      current = await opts.platform.snapshot(entry.resource, entry.key);
      return current.snapshot;
    };
    const record = async (_name: string, kind: string, host: string) => {
      // Security events are logged locally only. `host` is already marker-safe.
      log.warn("security event", { kind, host, resource: entry.resource, key: entry.key });
    };
    return {
      load,
      loadShared: load,
      record,
      recordShared: record,
      resolveSecret: async (secretName, runId, host, revision, purpose) => {
        const snap = current;
        if (!snap) return null;
        const row = snap.snapshot.placeholders.find((p) => p.secretName === secretName && p.runId === runId);
        const sessionId = row?.sessionId ?? (snap.snapshot.owner.sessionId.length > 0 ? snap.snapshot.owner.sessionId : null);
        if (sessionId === null) return null;
        const grant = snap.grants.get(sessionId);
        if (!grant || grant.expiresAt <= now()) return null;
        const item = { sessionId, grant: grant.grant, secret: secretName, runId, host, revision: revision ?? null };
        if (purpose !== "scrub") return opts.platform.swap(entry.resource, entry.key, item);
        const scrub = await opts.platform.swap(entry.resource, entry.key, { ...item, purpose: "scrub" });
        // A platform that does not know `purpose` refuses the item; retry it as a plain host-scoped read so a
        // request to a host every live secret allows keeps working. The value is still used only for the scrub.
        if (scrub === null) return opts.platform.swap(entry.resource, entry.key, item);
        return scrub;
      },
      fetchImpl: upstreamFetch,
      now,
      log: (ev: EgressLogEvent) => log.info("egress", { ...ev, resource: entry.resource, key: entry.key }),
    };
  }

  function identityHeaders(entry: RegistryEntry, h: Headers): void {
    h.set(SANDBOX_HEADER, entry.key);
    h.set(CONTAINER_HEADER, entry.key);
    if (entry.resource === "workspace") h.set(WORKSPACE_HEADER, SHARED_WORKSPACE);
    else if (entry.resource === "mcp") h.set(CONSUMER_HEADER, MCP_CONSUMER);
    else h.set(CONSUMER_HEADER, BROWSER_CONSUMER);
  }

  function toRequest(source: RegistryEntry, req: http.IncomingMessage, res: http.ServerResponse, url: string): Request {
    const headers = new Headers();
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      const name = req.rawHeaders[i]!;
      const lower = name.toLowerCase();
      if (lower.startsWith("x-cap-") || DROP_REQUEST_HEADERS.has(lower)) continue; // never trust client identity headers
      headers.append(name, req.rawHeaders[i + 1]!);
    }
    identityHeaders(source, headers);
    const ac = new AbortController();
    res.once("close", () => {
      if (!res.writableFinished) ac.abort();
    });
    const method = req.method ?? "GET";
    const init: RequestInit & { duplex?: "half" } = { method, headers, redirect: "manual", signal: ac.signal };
    if (method !== "GET" && method !== "HEAD") {
      init.body = Readable.toWeb(req) as unknown as ReadableStream;
      init.duplex = "half";
    }
    return new Request(url, init);
  }

  async function serve(source: RegistryEntry, url: string, req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    try {
      const outcome = await handleEgressRequest(toRequest(source, req, res, url), buildDeps(source));
      if (outcome.type !== "response") throw new Error("unexpected websocket outcome");
      const r = outcome.response;
      for (const [k, v] of r.headers) if (!HOP_RESPONSE.has(k) && k !== "set-cookie") res.setHeader(k, v);
      const cookies = r.headers.getSetCookie();
      if (cookies.length) res.setHeader("set-cookie", cookies);
      res.statusCode = r.status;
      if (r.body && req.method !== "HEAD") await pipeline(Readable.fromWeb(r.body as never), res);
      else res.end();
    } catch (e) {
      // Never log e.message: upstream/transport errors can embed request data. The class name is a fixed classifier.
      log.error("egress failed", { error: e instanceof Error ? e.name : "error", resource: source.resource, key: source.key });
      if (!res.headersSent) {
        res.statusCode = 502;
        res.setHeader("content-type", "text/plain");
        res.end("egress error");
      } else res.destroy();
    }
  }

  // ---------- WebSocket upgrades (served over raw sockets) ----------
  function deny(socket: Duplex): void {
    socket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(BLOCK_BODY)}\r\nConnection: close\r\n\r\n${BLOCK_BODY}`);
  }

  /**
   * Rule: an upgrade request carrying ANY placeholder-shaped token (URL, header name/value, host) is refused
   * (403): no swap is defined for handshakes, exactly the core's rule. Browser identities never get placeholders, so
   * the same rule applies. The snapshot's allowedHosts (from a fresh snapshot) is enforced as in the core. After
   * that the socket is spliced raw to the real upstream; frames are neither scanned nor swapped, and the
   * upstream handshake response is relayed verbatim.
   */
  async function serveUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
    socket.on("error", () => socket.destroy());
    const info = conns.get(socket);
    if (!info || req.method !== "GET" || (req.headers.upgrade ?? "").toLowerCase() !== "websocket" || !(req.url ?? "").startsWith("/")) return deny(socket);
    const host = normalizeHost(info.host);
    const probe = [req.url ?? "", info.host, ...req.rawHeaders].join("\n");
    if (!host || findPlaceholderTokens(probe).length > 0) {
      log.warn("security event", { kind: "proxy_block", websocket: true, resource: info.source.resource, key: info.source.key });
      return deny(socket);
    }
    try {
      const { snapshot } = await opts.platform.snapshot(info.source.resource, info.source.key);
      const allowed = snapshot.allowedHosts.map((h) => normalizeHost(h)).filter((h): h is string => h !== null);
      if (allowed.length > 0 && !allowed.includes(host)) {
        log.warn("security event", { kind: "proxy_block", websocket: true, resource: info.source.resource, key: info.source.key });
        return deny(socket);
      }
      const ip = await pick(info.host.replace(/^\[|\]$/g, ""));
      const secure = info.scheme === "https";
      const upstream: net.Socket = secure
        ? tls.connect({ host: ip, port: info.port, servername: net.isIP(info.host) ? undefined : info.host, ca, ALPNProtocols: ["http/1.1"] })
        : net.connect({ host: ip, port: info.port });
      await new Promise<void>((ok, bad) => {
        upstream.once(secure ? "secureConnect" : "connect", () => ok());
        upstream.once("error", bad);
      });
      let lines = `GET ${req.url} HTTP/1.1\r\nhost: ${urlHost(info.host)}${info.port === (secure ? 443 : 80) ? "" : `:${info.port}`}\r\n`;
      for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
        const lower = req.rawHeaders[i]!.toLowerCase();
        if (lower === "host" || lower.startsWith("x-cap-") || DROP_REQUEST_HEADERS.has(lower)) continue;
        lines += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
      }
      upstream.write(`${lines}\r\n`);
      if (head.length) upstream.write(head);
      const end = () => {
        socket.destroy();
        upstream.destroy();
      };
      socket.on("close", end);
      upstream.on("close", end);
      upstream.on("error", end);
      upstream.setTimeout(30 * 60_000, end);
      socket.pipe(upstream);
      upstream.pipe(socket);
      log.info("egress", { message: "egress", websocket: true, status: 101, host: "spliced", resource: info.source.resource, key: info.source.key });
    } catch (e) {
      log.error("egress failed", { error: e instanceof Error ? e.name : "error", websocket: true });
      socket.end("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
  }

  // ---------- intercepted-connection HTTP/1.1 server (never listens; sockets are emitted into it) ----------
  const inner = http.createServer((req, res) => {
    const info = conns.get(req.socket);
    if (!info || !(req.url ?? "").startsWith("/")) {
      res.writeHead(400, { "content-length": "0", connection: "close" }).end();
      return;
    }
    const authority = `${urlHost(info.host)}${info.port === (info.scheme === "https" ? 443 : 80) ? "" : `:${info.port}`}`;
    void serve(info.source, `${info.scheme}://${authority}${req.url}`, req, res);
  });
  inner.on("upgrade", (req, socket, head) => void serveUpgrade(req, socket, head));
  inner.on("clientError", (_e, socket) => socket.destroy());

  async function connectTunnel(source: RegistryEntry, host: string, port: number, client: net.Socket, head?: Buffer): Promise<void> {
    client.on("error", () => client.destroy());
    client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    const first: Buffer | null = head && head.length > 0 ? head : await new Promise<Buffer | null>((ok) => {
      const t = setTimeout(() => ok(null), 15_000);
      client.once("data", (d: Buffer) => {
        clearTimeout(t);
        client.pause();
        ok(d);
      });
      client.once("close", () => ok(null));
    });
    if (!first) return void client.destroy();
    client.unshift(first);
    if (first[0] === 0x16) {
      let ctx: tls.SecureContext;
      try {
        ctx = await opts.leaf.contextFor(host);
      } catch {
        log.error("leaf issuance failed", { resource: source.resource, key: source.key });
        return void client.destroy();
      }
      const ts = new tls.TLSSocket(client, { isServer: true, secureContext: ctx, ALPNProtocols: ["http/1.1"] });
      ts.on("error", () => ts.destroy());
      conns.set(ts, { source, host, port, scheme: "https" });
      inner.emit("connection", ts);
    } else {
      conns.set(client, { source, host, port, scheme: "http" });
      client.resume();
      inner.emit("connection", client);
    }
  }

  return {
    intercept: async (ctx) => {
      if (ctx.kind !== "connect") return false;
      await connectTunnel(ctx.source, ctx.host, ctx.port, ctx.client as net.Socket, ctx.head);
      return true;
    },
    http: async ({ source, req, res, url }) => {
      if (url.username || url.password) {
        res.writeHead(400, { "content-length": "0" }).end();
        return;
      }
      await serve(source, url.toString(), req, res);
    },
    close: () => inner.closeAllConnections(),
  };
}
