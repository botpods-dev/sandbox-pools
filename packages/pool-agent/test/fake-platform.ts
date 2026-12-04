/** In-process fake of the platform connector API (enroll, challenge, WebSocket connect, tunnel peer). */
import http from "node:http";
import type { Duplex } from "node:stream";
import {
  CONNECTOR_PATHS,
  STREAM_WINDOW_BYTES,
  connectSignaturePayload,
  decodeChunk,
  newKeyId,
  newNonce,
  newPoolId,
  parseConnectorTextFrame,
  verify,
  type ConnectorTextFrame,
  type EnrollRequest,
  type PoolOp,
  type PoolOpArgs,
} from "@botpods-dev/sandbox-pool-protocol";
import { WsConn, wsServerAccept } from "../src/ws";

export interface ResFrame {
  ok: boolean;
  result?: any;
  error?: { code: string; message: string };
}

export class FakePlatform {
  server = http.createServer((req, res) => void this.onHttp(req, res));
  url = "";
  poolId = newPoolId();
  tenantId = "acct-1";
  orchestratorKeyId = newKeyId();
  egressKeyId = newKeyId();
  validToken = "sbpr_" + "A".repeat(43);
  tokenSpent = false;
  enrollRequests: EnrollRequest[] = [];
  orchestratorPublicKey = "";
  nonces = new Map<string, number>();
  connectAttempts = 0;
  rejectConnect: number | null = null; // HTTP status to answer connect with
  /** Optional handler for /v1/sandbox-pools/connector/egress/*. */
  egressApi: ((req: http.IncomingMessage, res: http.ServerResponse) => Promise<void>) | null = null;
  conn: WsConn | null = null;
  frames: ConnectorTextFrame[] = [];
  chunks: Array<{ id: string; seq: number; stream: string; payload: Uint8Array }> = [];
  pings = 0;
  closeEvents: number[] = [];
  welcomeLimits = { maxTextFrameBytes: 1024 * 1024, maxChunkBytes: 256 * 1024, maxInFlight: 64, streamWindowBytes: STREAM_WINDOW_BYTES };
  private waiters: Array<() => void> = [];
  private seq = 0;

  async start(host = "127.0.0.1"): Promise<void> {
    this.server.on("upgrade", (req, socket, head) => void this.onUpgrade(req, socket, head));
    await new Promise<void>((r) => this.server.listen(0, host, r));
    this.url = `http://127.0.0.1:${(this.server.address() as any).port}`;
  }

  async stop(): Promise<void> {
    this.conn?.terminate();
    this.server.closeAllConnections();
    await new Promise<void>((r) => this.server.close(() => r()));
  }

  private json(res: http.ServerResponse, status: number, body: unknown) {
    const b = JSON.stringify(body);
    res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(b) }).end(b);
  }

  private async body(req: http.IncomingMessage): Promise<any> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    return JSON.parse(Buffer.concat(chunks).toString("utf8") || "null");
  }

  private async onHttp(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://x");
    if (this.egressApi && (url.pathname === CONNECTOR_PATHS.egressSnapshot || url.pathname === CONNECTOR_PATHS.egressSwap)) return this.egressApi(req, res);
    if (req.method === "POST" && url.pathname === CONNECTOR_PATHS.enroll) {
      const b = (await this.body(req)) as EnrollRequest;
      this.enrollRequests.push(b);
      if (b.token !== this.validToken || this.tokenSpent) return this.json(res, 401, { error: "invalid_token" });
      this.tokenSpent = true;
      this.orchestratorPublicKey = b.orchestrator.publicKey;
      return this.json(res, 200, {
        poolId: this.poolId,
        tenantId: this.tenantId,
        orchestratorKeyId: this.orchestratorKeyId,
        egressKeyId: this.egressKeyId,
        protocol: 1,
      });
    }
    if (req.method === "POST" && url.pathname === CONNECTOR_PATHS.challenge) {
      const b = await this.body(req);
      if (b?.poolId !== this.poolId || b?.keyId !== this.orchestratorKeyId) return this.json(res, 401, { error: "unknown_key" });
      const nonce = newNonce();
      const expiresAt = Date.now() + 30_000;
      this.nonces.set(nonce, expiresAt);
      return this.json(res, 200, { nonce, expiresAt });
    }
    this.json(res, 404, { error: "not_found" });
  }

  private async onUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
    this.connectAttempts++;
    const deny = (status: number): void => void socket.end(`HTTP/1.1 ${status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
    if (this.rejectConnect) return deny(this.rejectConnect);
    const url = new URL(req.url ?? "/", "http://x");
    if (url.pathname !== CONNECTOR_PATHS.connect) return deny(404);
    const pool = url.searchParams.get("pool") ?? "";
    const key = url.searchParams.get("key") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const sig = url.searchParams.get("sig") ?? "";
    const exp = this.nonces.get(nonce);
    this.nonces.delete(nonce); // single use
    if (!exp || exp < Date.now() || pool !== this.poolId || key !== this.orchestratorKeyId) return deny(401);
    if (!(await verify(this.orchestratorPublicKey, connectSignaturePayload(pool, key, nonce), sig))) return deny(401);
    this.conn?.close(4409, "replaced");
    const ws = wsServerAccept(req, socket, head);
    this.conn = ws;
    this.frames = [];
    ws.on("ping", () => this.pings++);
    ws.on("close", (c) => this.closeEvents.push(c));
    ws.on("text", (t) => {
      const f = parseConnectorTextFrame(t);
      this.frames.push(f);
      if (f.t === "hello") ws.sendText(JSON.stringify({ t: "welcome", protocol: 1, poolId: this.poolId, limits: this.welcomeLimits }));
      this.notify();
    });
    ws.on("binary", (b) => {
      const { header, payload } = decodeChunk(b);
      this.chunks.push({ id: header.id, seq: header.seq, stream: header.stream, payload });
      this.notify();
    });
  }

  private notify() {
    for (const w of this.waiters.splice(0)) w();
  }

  async until<T>(fn: () => T | undefined | false, timeoutMs = 5000): Promise<T> {
    const end = Date.now() + timeoutMs;
    for (;;) {
      const v = fn();
      if (v) return v;
      if (Date.now() > end) throw new Error("fake platform: timeout waiting for condition");
      await new Promise<void>((r) => {
        this.waiters.push(r);
        setTimeout(r, 25);
      });
    }
  }

  req<O extends PoolOp>(op: O, args: PoolOpArgs[O], deadlineMs?: number): string {
    const id = `r${++this.seq}`;
    this.conn!.sendText(JSON.stringify({ t: "req", id, op, args, deadlineMs }));
    return id;
  }

  async res(id: string): Promise<ResFrame> {
    return (await this.until(() => this.frames.find((f) => f.t === "res" && f.id === id))) as unknown as ResFrame;
  }

  async call<O extends PoolOp>(op: O, args: PoolOpArgs[O], deadlineMs?: number): Promise<ResFrame> {
    return this.res(this.req(op, args, deadlineMs));
  }

  credit(id: string, bytes: number) {
    this.conn!.sendText(JSON.stringify({ t: "credit", id, bytes }));
  }

  cancel(id: string) {
    this.conn!.sendText(JSON.stringify({ t: "cancel", id }));
  }

  chunkBytes(id: string): number {
    return this.chunks.filter((c) => c.id === id).reduce((n, c) => n + c.payload.length, 0);
  }

  hasEnd(id: string): boolean {
    return this.frames.some((f) => f.t === "end" && f.id === id);
  }
}
