/**
 * Egress proxy core (provider independent).
 *
 * Three listeners:
 *  - sandbox proxy    on the sandbox-network interface: HTTP forward proxy + CONNECT passthrough. The caller is
 *                     identified by its SOURCE IP through the registry; unregistered IPs are refused (403).
 *  - registry API     on the control-network interface ONLY. The orchestrator registers/deregisters sandbox IPs.
 *  - platform proxy   on the control-network interface: CONNECT limited to the platform host:port allowlist
 *                     (this is how the orchestrator reaches the platform; no MITM, the orchestrator is trusted).
 *
 * Destinations resolving to private/loopback/link-local addresses are refused for sandbox traffic so that a
 * sandbox cannot use the proxy to reach the control network, the docker bridge or the operator's LAN.
 *
 * `SandboxProxyOptions.intercept` is where the MITM (per-host leaf certs signed by the CA from ca.ts) and the
 * placeholder swap via `handleEgressRequest` (from the egress core package) plug in. The default is passthrough.
 */
import dns from "node:dns";
import http from "node:http";
import net from "node:net";
import type { Duplex } from "node:stream";
import type { Logger } from "./log";
import { silentLogger } from "./log";

export interface RegistryEntry {
  resource: "workspace" | "browser" | "mcp";
  key: string;
  sessionId?: string;
  epoch?: number;
}

export function normalizeIp(ip: string | undefined): string {
  if (!ip) return "";
  return ip.startsWith("::ffff:") && net.isIPv4(ip.slice(7)) ? ip.slice(7) : ip;
}

export class IpRegistry {
  private map = new Map<string, RegistryEntry>();
  set(ip: string, entry: RegistryEntry): void {
    this.map.set(normalizeIp(ip), entry);
  }
  delete(ip: string): boolean {
    return this.map.delete(normalizeIp(ip));
  }
  get(ip: string | undefined): RegistryEntry | undefined {
    return this.map.get(normalizeIp(ip));
  }
  replaceAll(entries: Array<{ ip: string } & RegistryEntry>): void {
    this.map.clear();
    for (const { ip, ...e } of entries) this.set(ip, e);
  }
  list(): Array<{ ip: string } & RegistryEntry> {
    return [...this.map.entries()].map(([ip, e]) => ({ ip, ...e }));
  }
  get size(): number {
    return this.map.size;
  }
}

const PRIVATE = new net.BlockList();
for (const [net4, p] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) PRIVATE.addSubnet(net4, p, "ipv4");
for (const [net6, p] of [
  ["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
  // Transition prefixes that embed an IPv4 address (NAT64, 6to4) and could be translated to a private one.
  ["64:ff9b::", 96], ["2002::", 16],
] as const) PRIVATE.addSubnet(net6, p, "ipv6");

/** Default destination policy for sandbox traffic: public unicast addresses only. */
export function isPublicIp(ip: string): boolean {
  const n = normalizeIp(ip);
  const fam = net.isIPv4(n) ? "ipv4" : net.isIPv6(n) ? "ipv6" : null;
  return fam !== null && !PRIVATE.check(n, fam);
}

export type Resolver = (host: string) => Promise<string[]>;
export const defaultResolve: Resolver = async (host) => {
  if (net.isIP(host)) return [host];
  const r = await dns.promises.lookup(host, { all: true });
  return r.map((a) => a.address);
};

export interface ListenAddr {
  host: string;
  port: number;
}

export interface SandboxProxyOptions {
  registry: IpRegistry;
  listen: ListenAddr;
  allowDestination?: (ip: string) => boolean;
  resolve?: Resolver;
  /** Interception hook: return true when the request/tunnel was taken over (MITM / swap). Default: passthrough. */
  intercept?: (ctx: { source: RegistryEntry; host: string; port: number; kind: "connect" | "http"; client: Duplex; head?: Buffer }) => Promise<boolean> | boolean;
  /**
   * Handles plain-HTTP proxy requests (absolute-form URL, destination already checked) instead of the
   * default passthrough. Requests with an Upgrade header are refused by the proxy when this is set.
   */
  http?: (ctx: { source: RegistryEntry; req: http.IncomingMessage; res: http.ServerResponse; url: URL }) => Promise<void>;
  log?: Logger;
}

const HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);

function refuse(socket: Duplex, status: number, text: string): void {
  socket.end(`HTTP/1.1 ${status} ${text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
}

function parseHostPort(target: string): { host: string; port: number } | null {
  const m = /^(\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(target);
  if (!m) return null;
  const port = Number(m[2]);
  if (port < 1 || port > 65535) return null;
  return { host: m[1]!.replace(/^\[|\]$/g, ""), port };
}

const tunnelSets = new WeakMap<http.Server, Set<Duplex>>();

/** CONNECT tunnels leave the http.Server's connection tracking; keep them so closeAllConnections() reaches them. */
function trackTunnels(server: http.Server): Set<Duplex> {
  let set = tunnelSets.get(server);
  if (!set) {
    const tunnels = (set = new Set<Duplex>());
    tunnelSets.set(server, tunnels);
    const orig = server.closeAllConnections.bind(server);
    server.closeAllConnections = () => {
      orig();
      for (const t of tunnels) t.destroy();
    };
  }
  return set;
}

function pipeTunnel(server: http.Server, client: Duplex, upstream: net.Socket): void {
  const tunnels = trackTunnels(server);
  tunnels.add(client);
  tunnels.add(upstream);
  const end = () => {
    tunnels.delete(client);
    tunnels.delete(upstream);
    client.destroy();
    upstream.destroy();
  };
  client.on("error", end);
  upstream.on("error", end);
  client.on("close", end);
  upstream.on("close", end);
  upstream.setTimeout(30 * 60_000, end);
  client.pipe(upstream);
  upstream.pipe(client);
}

export function createSandboxProxy(opts: SandboxProxyOptions): http.Server {
  const log = opts.log ?? silentLogger;
  const allow = opts.allowDestination ?? isPublicIp;
  const resolve = opts.resolve ?? defaultResolve;

  async function pickAddress(host: string): Promise<string | null> {
    try {
      for (const ip of await resolve(host)) if (allow(ip)) return ip;
    } catch {
      /* unresolvable */
    }
    return null;
  }

  const server = http.createServer(async (req, res) => {
    const source = opts.registry.get(req.socket.remoteAddress);
    if (!source) {
      res.writeHead(403, { "content-length": "0", connection: "close" }).end();
      return;
    }
    let url: URL;
    try {
      url = new URL(req.url ?? "");
    } catch {
      res.writeHead(400, { "content-length": "0" }).end();
      return;
    }
    if (url.protocol !== "http:") {
      res.writeHead(400, { "content-length": "0" }).end();
      return;
    }
    const port = Number(url.port || 80);
    const ip = await pickAddress(url.hostname.replace(/^\[|\]$/g, ""));
    if (!ip) {
      res.writeHead(403, { "content-length": "0" }).end();
      return;
    }
    if (opts.intercept && (await opts.intercept({ source, host: url.hostname, port, kind: "http", client: req.socket }))) return;
    if (opts.http) {
      try {
        await opts.http({ source, req, res, url });
      } catch (e) {
        log.warn("http intercept failed", { error: (e as Error).name });
        if (!res.headersSent) res.writeHead(502, { "content-length": "0" });
        res.end();
      }
      return;
    }
    const headers: http.OutgoingHttpHeaders = {};
    for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k)) headers[k] = v;
    const up = http.request({ host: ip, port, method: req.method, path: `${url.pathname}${url.search}`, headers, agent: false, timeout: 60_000 }, (ur) => {
      const h: http.OutgoingHttpHeaders = {};
      for (const [k, v] of Object.entries(ur.headers)) if (!HOP.has(k)) h[k] = v;
      res.writeHead(ur.statusCode ?? 502, h);
      ur.pipe(res);
    });
    up.on("timeout", () => up.destroy(new Error("upstream timeout")));
    up.on("error", (e) => {
      log.debug("http proxy upstream error", { error: e.message });
      if (!res.headersSent) res.writeHead(502, { "content-length": "0" });
      res.end();
    });
    req.pipe(up);
  });

  if (opts.http) server.on("upgrade", (_req, socket: Duplex) => refuse(socket, 403, "Forbidden"));

  server.on("connect", async (req, socket: net.Socket, head: Buffer) => {
    socket.on("error", () => socket.destroy());
    const source = opts.registry.get(socket.remoteAddress);
    if (!source) return refuse(socket, 403, "Forbidden");
    const target = parseHostPort(req.url ?? "");
    if (!target) return refuse(socket, 400, "Bad Request");
    const ip = await pickAddress(target.host);
    if (!ip) return refuse(socket, 403, "Forbidden");
    if (opts.intercept && (await opts.intercept({ source, host: target.host, port: target.port, kind: "connect", client: socket, head }))) return;
    const upstream = net.connect({ host: ip, port: target.port });
    upstream.once("connect", () => {
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) upstream.write(head);
      pipeTunnel(server, socket, upstream);
    });
    upstream.once("error", () => refuse(socket, 502, "Bad Gateway"));
  });
  return server;
}

export interface PlatformProxyOptions {
  /** Exact `host:port` pairs the orchestrator may CONNECT to. */
  allow: string[];
  log?: Logger;
}

/** CONNECT-only proxy for the orchestrator's own platform traffic. Everything else is refused. */
export function createPlatformProxy(opts: PlatformProxyOptions): http.Server {
  const allowed = new Set(opts.allow.map((a) => a.toLowerCase()));
  const server = http.createServer((_req, res) => {
    res.writeHead(405, { "content-length": "0", connection: "close" }).end();
  });
  server.on("connect", (req, socket: net.Socket, head: Buffer) => {
    socket.on("error", () => socket.destroy());
    const target = parseHostPort(req.url ?? "");
    if (!target || !allowed.has(`${target.host}:${target.port}`.toLowerCase())) return refuse(socket, 403, "Forbidden");
    const upstream = net.connect({ host: target.host, port: target.port });
    upstream.once("connect", () => {
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) upstream.write(head);
      pipeTunnel(server, socket, upstream);
    });
    upstream.once("error", () => refuse(socket, 502, "Bad Gateway"));
  });
  return server;
}

/** Registry API. Mount ONLY on the control interface. */
export function createRegistryApi(registry: IpRegistry, log: Logger = silentLogger): http.Server {
  const json = (res: http.ServerResponse, status: number, body: unknown) => {
    const b = JSON.stringify(body);
    res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(b) }).end(b);
  };
  const validEntry = (e: any): e is RegistryEntry =>
    e && (e.resource === "workspace" || e.resource === "browser" || e.resource === "mcp") && typeof e.key === "string" && /^[a-z0-9-]{1,64}$/.test(e.key) &&
    (e.sessionId === undefined || typeof e.sessionId === "string") && (e.epoch === undefined || Number.isInteger(e.epoch));
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://x");
      if (req.method === "GET" && url.pathname === "/healthz") return json(res, 200, { ok: true });
      if (req.method === "GET" && url.pathname === "/v1/registry") return json(res, 200, { entries: registry.list() });
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const c of req) {
        size += (c as Buffer).length;
        if (size > 1024 * 1024) return json(res, 413, { error: "too_large" });
        chunks.push(c as Buffer);
      }
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : undefined;
      if (req.method === "PUT" && url.pathname === "/v1/registry") {
        const list = body?.entries;
        if (!Array.isArray(list) || !list.every((e) => typeof e?.ip === "string" && net.isIP(e.ip) && validEntry(e))) return json(res, 400, { error: "invalid_entries" });
        registry.replaceAll(list);
        return json(res, 200, { ok: true, count: registry.size });
      }
      const m = /^\/v1\/registry\/([^/]+)$/.exec(url.pathname);
      if (m) {
        const ip = decodeURIComponent(m[1]!);
        if (!net.isIP(ip)) return json(res, 400, { error: "invalid_ip" });
        if (req.method === "PUT") {
          if (!validEntry(body)) return json(res, 400, { error: "invalid_entry" });
          registry.set(ip, { resource: body.resource, key: body.key, sessionId: body.sessionId, epoch: body.epoch });
          return json(res, 200, { ok: true });
        }
        if (req.method === "DELETE") return json(res, 200, { ok: true, removed: registry.delete(ip) });
      }
      json(res, 404, { error: "not_found" });
    } catch (e) {
      log.warn("registry api error", { error: (e as Error).message });
      json(res, 400, { error: "bad_request" });
    }
  });
}

export function listen(server: http.Server, addr: ListenAddr): Promise<net.AddressInfo> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(addr.port, addr.host, () => {
      server.off("error", reject);
      resolve(server.address() as net.AddressInfo);
    });
  });
}
