/**
 * Minimal RFC 6455 WebSocket over a duplex socket (client and server roles).
 * Written against node:net so the connector can tunnel through an HTTP CONNECT proxy
 * and so tests can run an in-process server without extra dependencies.
 */
import { createHash, randomBytes } from "node:crypto";
import { EventEmitter } from "node:events";
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_MESSAGE_BYTES = 8 * 1024 * 1024;

export interface WsEvents {
  text: [string];
  binary: [Uint8Array];
  ping: [Uint8Array];
  pong: [Uint8Array];
  close: [number, string];
  error: [Error];
}

export class WsConn extends EventEmitter {
  private buf: Buffer = Buffer.alloc(0);
  private frags: Buffer[] = [];
  private fragOpcode = 0;
  private fragBytes = 0;
  private closeSent = false;
  private closed = false;
  private closeTimer: NodeJS.Timeout | null = null;

  constructor(private socket: Duplex, readonly role: "client" | "server", head?: Buffer) {
    super();
    socket.on("data", (d: Buffer) => this.onData(d));
    socket.on("error", (e: Error) => this.emit("error", e));
    socket.on("close", () => this.finish(1006, "connection lost"));
    socket.on("end", () => socket.end());
    if (head && head.length) this.onData(head);
  }

  on<K extends keyof WsEvents>(ev: K, fn: (...a: WsEvents[K]) => void): this {
    return super.on(ev, fn as (...a: any[]) => void);
  }

  get isOpen(): boolean {
    return !this.closed && !this.closeSent;
  }

  /** Bytes queued in the socket write buffer; used by streaming producers for backpressure. */
  get bufferedAmount(): number {
    return (this.socket as any).writableLength ?? 0;
  }

  drain(): Promise<void> {
    if (!(this.socket as any).writableNeedDrain) return Promise.resolve();
    return new Promise((resolve) => {
      const done = () => {
        this.socket.off("drain", done);
        this.socket.off("close", done);
        resolve();
      };
      this.socket.once("drain", done);
      this.socket.once("close", done);
    });
  }

  sendText(text: string): void {
    this.writeFrame(0x1, Buffer.from(text, "utf8"));
  }

  sendBinary(data: Uint8Array): void {
    this.writeFrame(0x2, Buffer.from(data.buffer, data.byteOffset, data.byteLength));
  }

  ping(payload: Uint8Array = new Uint8Array(0)): void {
    this.writeFrame(0x9, Buffer.from(payload));
  }

  close(code = 1000, reason = ""): void {
    if (this.closed || this.closeSent) return;
    this.closeSent = true;
    const r = Buffer.from(reason, "utf8").subarray(0, 120);
    const body = Buffer.alloc(2 + r.length);
    body.writeUInt16BE(code, 0);
    r.copy(body, 2);
    this.writeFrame(0x8, body, true);
    this.closeTimer = setTimeout(() => this.terminate(), 2000);
    this.closeTimer.unref?.();
  }

  terminate(): void {
    this.socket.destroy();
    this.finish(1006, "terminated");
  }

  private finish(code: number, reason: string): void {
    if (this.closed) return;
    this.closed = true;
    if (this.closeTimer) clearTimeout(this.closeTimer);
    this.emit("close", code, reason);
  }

  private writeFrame(opcode: number, payload: Buffer, force = false): void {
    if (this.closed || (this.closeSent && !force)) return;
    const masked = this.role === "client";
    const len = payload.length;
    let header: Buffer;
    if (len < 126) {
      header = Buffer.alloc(2);
      header[1] = len;
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    header[0] = 0x80 | opcode;
    if (masked) {
      header[1] = header[1]! | 0x80;
      const mask = randomBytes(4);
      const out = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) out[i] = payload[i]! ^ mask[i & 3]!;
      this.socket.write(Buffer.concat([header, mask, out]));
    } else {
      this.socket.write(len ? Buffer.concat([header, payload]) : header);
    }
  }

  private fail(code: number, reason: string): void {
    this.close(code, reason);
    this.socket.destroy();
    this.finish(code, reason);
  }

  private onData(d: Buffer): void {
    this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d;
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0]!;
      const b1 = this.buf[1]!;
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        const big = this.buf.readBigUInt64BE(2);
        if (big > BigInt(MAX_MESSAGE_BYTES)) return this.fail(1009, "message too big");
        len = Number(big);
        off = 10;
      }
      if (len > MAX_MESSAGE_BYTES) return this.fail(1009, "message too big");
      if (masked !== (this.role === "server")) return this.fail(1002, "bad masking");
      const total = off + (masked ? 4 : 0) + len;
      if (this.buf.length < total) return;
      let payload = this.buf.subarray(off + (masked ? 4 : 0), total);
      if (masked) {
        const mask = this.buf.subarray(off, off + 4);
        const out = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) out[i] = payload[i]! ^ mask[i & 3]!;
        payload = out;
      } else {
        payload = Buffer.from(payload);
      }
      this.buf = this.buf.subarray(total);
      if (opcode >= 0x8) {
        if (!fin || len > 125) return this.fail(1002, "bad control frame");
        this.control(opcode, payload);
        continue;
      }
      if (opcode === 0x0) {
        if (!this.fragOpcode) return this.fail(1002, "unexpected continuation");
      } else if (this.fragOpcode) {
        return this.fail(1002, "expected continuation");
      } else {
        this.fragOpcode = opcode;
      }
      this.frags.push(payload);
      this.fragBytes += payload.length;
      if (this.fragBytes > MAX_MESSAGE_BYTES) return this.fail(1009, "message too big");
      if (fin) {
        const msg = this.frags.length === 1 ? this.frags[0]! : Buffer.concat(this.frags);
        const op = this.fragOpcode;
        this.frags = [];
        this.fragBytes = 0;
        this.fragOpcode = 0;
        if (op === 0x1) this.emit("text", msg.toString("utf8"));
        else if (op === 0x2) this.emit("binary", new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength));
        else return this.fail(1002, "unknown opcode");
      }
    }
  }

  private control(opcode: number, payload: Buffer): void {
    if (opcode === 0x8) {
      const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
      const reason = payload.length > 2 ? payload.subarray(2).toString("utf8") : "";
      if (!this.closeSent) {
        this.closeSent = true;
        this.writeFrame(0x8, payload.subarray(0, 2), true);
      }
      this.socket.end();
      this.finish(code, reason);
    } else if (opcode === 0x9) {
      this.writeFrame(0xa, payload);
      this.emit("ping", new Uint8Array(payload));
    } else if (opcode === 0xa) {
      this.emit("pong", new Uint8Array(payload));
    } else {
      this.fail(1002, "unknown control opcode");
    }
  }
}

export class WsHandshakeError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = "WsHandshakeError";
  }
}

/** Client handshake over an already-connected (and, for wss, already TLS-wrapped) socket. */
export function wsClientHandshake(socket: Duplex, url: URL, headers: Record<string, string> = {}, timeoutMs = 15_000): Promise<WsConn> {
  return new Promise((resolve, reject) => {
    const key = randomBytes(16).toString("base64");
    const accept = createHash("sha1").update(key + GUID).digest("base64");
    const lines = [
      `GET ${url.pathname}${url.search} HTTP/1.1`,
      `Host: ${url.host}`,
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Key: ${key}`,
      "Sec-WebSocket-Version: 13",
      ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
      "",
      "",
    ];
    let data = Buffer.alloc(0);
    const timer = setTimeout(() => fail(new Error("websocket handshake timeout")), timeoutMs);
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("error", fail);
      socket.off("close", onClose);
    };
    const fail = (e: Error) => {
      cleanup();
      socket.destroy();
      reject(e);
    };
    const onClose = () => fail(new Error("socket closed during websocket handshake"));
    const onData = (d: Buffer) => {
      data = Buffer.concat([data, d]);
      const end = data.indexOf("\r\n\r\n");
      if (end < 0) {
        if (data.length > 16 * 1024) fail(new Error("handshake response too large"));
        return;
      }
      const head = data.subarray(0, end).toString("latin1");
      const rest = data.subarray(end + 4);
      const status = Number(/^HTTP\/1\.[01] (\d{3})/.exec(head)?.[1] ?? 0);
      if (status !== 101) return fail(new WsHandshakeError(status, `websocket upgrade refused: HTTP ${status}`));
      const got = /^sec-websocket-accept:\s*(.+)$/im.exec(head)?.[1]?.trim();
      if (got !== accept) return fail(new Error("bad Sec-WebSocket-Accept"));
      cleanup();
      resolve(new WsConn(socket, "client", rest));
    };
    socket.on("data", onData);
    socket.on("error", fail);
    socket.on("close", onClose);
    socket.write(lines.join("\r\n"));
  });
}

/** Server side of the handshake (used by tests and any future listener). */
export function wsServerAccept(req: IncomingMessage, socket: Duplex, head: Buffer): WsConn {
  const key = req.headers["sec-websocket-key"];
  if (typeof key !== "string") {
    socket.destroy();
    throw new Error("missing Sec-WebSocket-Key");
  }
  const accept = createHash("sha1").update(key + GUID).digest("base64");
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  return new WsConn(socket, "server", head);
}
