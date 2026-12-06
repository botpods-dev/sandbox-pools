/**
 * Outbound transport for the connector: plain/TLS sockets, optionally through an HTTP CONNECT
 * proxy (the pool egress). Used for enrollment, challenge and the tunnel WebSocket.
 */
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import type { Duplex } from "node:stream";
import { WsConn, wsClientHandshake } from "./ws";

export interface TransportOptions {
  /** `http://host:port` of an HTTP CONNECT proxy. Absent: connect directly. */
  proxy?: string;
  connectTimeoutMs?: number;
  /** Test hook: extra TLS options (e.g. a private CA). */
  tlsOptions?: tls.ConnectionOptions;
}

function targetPort(u: URL): number {
  if (u.port) return Number(u.port);
  return u.protocol === "https:" || u.protocol === "wss:" ? 443 : 80;
}
const isTls = (u: URL) => u.protocol === "https:" || u.protocol === "wss:";

function connectThroughProxy(proxy: URL, host: string, port: number, timeoutMs: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: proxy.hostname,
      port: Number(proxy.port || 80),
      method: "CONNECT",
      path: `${host}:${port}`,
      headers: { Host: `${host}:${port}` },
      timeout: timeoutMs,
    });
    req.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`proxy CONNECT refused: HTTP ${res.statusCode}`));
        return;
      }
      resolve(socket);
    });
    req.on("timeout", () => req.destroy(new Error("proxy CONNECT timeout")));
    req.on("error", reject);
    req.end();
  });
}

export async function openSocket(url: URL, opts: TransportOptions = {}): Promise<Duplex> {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const port = targetPort(url);
  const timeout = opts.connectTimeoutMs ?? 15_000;
  let raw: net.Socket;
  if (opts.proxy) {
    raw = await connectThroughProxy(new URL(opts.proxy), host, port, timeout);
  } else {
    raw = await new Promise<net.Socket>((resolve, reject) => {
      const s = net.connect({ host, port, timeout });
      s.once("connect", () => {
        s.setTimeout(0);
        resolve(s);
      });
      s.once("timeout", () => s.destroy(new Error("connect timeout")));
      s.once("error", reject);
    });
  }
  if (!isTls(url)) return raw;
  return new Promise<Duplex>((resolve, reject) => {
    const t = tls.connect({ socket: raw, servername: host, ...opts.tlsOptions });
    t.once("secureConnect", () => resolve(t));
    t.once("error", reject);
  });
}

export interface JsonResponse<T = any> {
  status: number;
  body: T;
}

/** One-shot JSON request over openSocket (so it honours the proxy). */
export async function httpJson<T = any>(
  url: string,
  init: { method?: string; body?: unknown; headers?: Record<string, string> } = {},
  opts: TransportOptions = {},
): Promise<JsonResponse<T>> {
  const u = new URL(url);
  const socket = await openSocket(u, opts);
  const payload = init.body === undefined ? undefined : Buffer.from(JSON.stringify(init.body));
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        createConnection: () => socket as net.Socket,
        host: u.hostname,
        port: targetPort(u),
        method: init.method ?? (payload ? "POST" : "GET"),
        path: `${u.pathname}${u.search}`,
        headers: {
          accept: "application/json",
          ...(payload ? { "content-type": "application/json", "content-length": String(payload.length) } : {}),
          ...init.headers,
        },
        // No `agent` here: Node only honours `createConnection` when no agent is set. With `agent: false` it builds a
        // fresh Agent that resolves and dials `host` itself, bypassing the proxy (and TLS) the socket above went through.
        timeout: 30_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size > 1024 * 1024) req.destroy(new Error("response too large"));
          else chunks.push(c);
        });
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let body: any = text;
          try {
            body = text ? JSON.parse(text) : null;
          } catch {
            /* keep text */
          }
          resolve({ status: res.statusCode ?? 0, body });
        });
        res.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error("request timeout")));
    req.on("error", reject);
    req.end(payload);
  });
}

export async function connectWebSocket(url: string, opts: TransportOptions = {}, headers: Record<string, string> = {}): Promise<WsConn> {
  const u = new URL(url);
  const socket = await openSocket(u, opts);
  return wsClientHandshake(socket, u, headers);
}
