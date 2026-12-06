/**
 * Tunnel client. Provider independent: all sandbox work is
 * delegated to a SandboxDriver.
 *
 *  - connect: POST challenge, sign "sbp-connect-v1\n{pool}\n{key}\n{nonce}", WebSocket upgrade
 *  - hello -> welcome handshake, protocol check
 *  - request dispatch with deadlines, cancel, <= MAX_IN_FLIGHT
 *  - streaming `data` chunks with credit windows (STREAM_WINDOW_BYTES)
 *  - status frames, at most one per STATUS_MIN_INTERVAL_MS
 *  - keepalive with protocol pings ONLY (never application frames)
 *  - reconnect with jittered exponential backoff
 */
import { EventEmitter } from "node:events";
import {
  CLOSE_PROTOCOL_MISMATCH,
  CLOSE_REPLACED,
  CLOSE_REVOKED,
  CONNECTOR_PATHS,
  DEFAULT_DEADLINE_MS,
  MAX_CHUNK_BYTES,
  MAX_DEADLINE_MS,
  MAX_IN_FLIGHT,
  POOL_PROTOCOL_VERSION,
  STATUS_MIN_INTERVAL_MS,
  STREAM_WINDOW_BYTES,
  connectSignaturePayload,
  encodeChunk,
  isCompatibleProtocol,
  parsePlatformTextFrame,
  sign,
  type ChallengeResponse,
  type PlatformTextFrame,
  type PoolError,
  type PoolErrorCode,
  type RequestFrame,
  type StatusFrame,
  type WelcomeFrame,
} from "@botpods-dev/sandbox-pool-protocol";
import { DriverError, type SandboxDriver } from "./driver";
import type { Logger } from "./log";
import { silentLogger } from "./log";
import { connectWebSocket, httpJson, type TransportOptions } from "./transport";
import { backoffDelay, errMessage, sleep } from "./util";
import { WsHandshakeError, type WsConn } from "./ws";

export interface ConnectorOptions {
  platformUrl: string;
  poolId: string;
  keyId: string;
  /** Orchestrator Ed25519 private key (PKCS#8, base64url). */
  privateKey: string;
  version: string;
  driver: SandboxDriver;
  transport?: TransportOptions;
  log?: Logger;
  pingIntervalMs?: number;
  statusMinIntervalMs?: number;
  backoff?: { baseMs?: number; maxMs?: number; random?: () => number };
  welcomeTimeoutMs?: number;
}

interface Inflight {
  abort: AbortController;
  timer: NodeJS.Timeout | null;
  responded: boolean;
  credits: number;
  creditWaiters: Array<() => void>;
  cancelled: boolean;
}

export class TunnelClient extends EventEmitter {
  private stopped = false;
  private ws: WsConn | null = null;
  private inflight = new Map<string, Inflight>();
  private loopDone: Promise<void> | null = null;
  private wake: (() => void) | null = null;
  private lastStatusAt = 0;
  private lastStatusJson = "";
  private statusTimer: NodeJS.Timeout | null = null;
  private log: Logger;
  private limits = { maxChunkBytes: MAX_CHUNK_BYTES, maxInFlight: MAX_IN_FLIGHT, streamWindowBytes: STREAM_WINDOW_BYTES };
  connected = false;

  constructor(private opts: ConnectorOptions) {
    super();
    this.log = (opts.log ?? silentLogger).child({ poolId: opts.poolId });
    opts.driver.onChange = () => this.requestStatus();
  }

  start(): void {
    if (this.loopDone) return;
    this.loopDone = this.loop();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.wake?.();
    this.ws?.close(1001, "connector stopping");
    this.abortAll("disconnect");
    if (this.statusTimer) clearTimeout(this.statusTimer);
    await Promise.race([this.loopDone, sleep(3000)]);
    this.ws?.terminate();
  }

  // ---------- connection loop ----------

  private async loop(): Promise<void> {
    let attempt = 0;
    while (!this.stopped) {
      let welcomed = false;
      let fatal = false;
      try {
        const r = await this.connectOnce();
        welcomed = r.welcomed;
        fatal = r.fatal;
      } catch (e) {
        this.log.warn("connect failed", { error: errMessage(e) });
        if (e instanceof WsHandshakeError && e.status === 403) {
          // pool revoked (or key revoked): retrying fast is pointless, back off to the ceiling
          attempt = Math.max(attempt, 8);
        }
      }
      this.connected = false;
      this.abortAll("disconnect");
      if (fatal) {
        this.emit("fatal");
        return;
      }
      if (this.stopped) return;
      attempt = welcomed ? 0 : attempt + 1;
      const delay = backoffDelay(attempt, this.opts.backoff);
      this.log.info("reconnecting", { inMs: delay });
      await new Promise<void>((resolve) => {
        const t = setTimeout(resolve, delay);
        this.wake = () => {
          clearTimeout(t);
          resolve();
        };
      });
      this.wake = null;
    }
  }

  private wsUrl(nonce: string, sig: string): string {
    const u = new URL(CONNECTOR_PATHS.connect, this.opts.platformUrl);
    u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
    u.searchParams.set("pool", this.opts.poolId);
    u.searchParams.set("key", this.opts.keyId);
    u.searchParams.set("nonce", nonce);
    u.searchParams.set("sig", sig);
    return u.toString();
  }

  /** One connection attempt. Resolves when the socket closes. */
  private async connectOnce(): Promise<{ welcomed: boolean; fatal: boolean }> {
    const { poolId, keyId } = this.opts;
    const ch = await httpJson<ChallengeResponse & { error?: string }>(
      new URL(CONNECTOR_PATHS.challenge, this.opts.platformUrl).toString(),
      { method: "POST", body: { poolId, keyId } },
      this.opts.transport,
    );
    if (ch.status !== 200 || typeof ch.body?.nonce !== "string") {
      throw new Error(`challenge failed: HTTP ${ch.status}${ch.body?.error ? ` ${ch.body.error}` : ""}`);
    }
    const sig = await sign(this.opts.privateKey, connectSignaturePayload(poolId, keyId, ch.body.nonce));
    const ws = await connectWebSocket(this.wsUrl(ch.body.nonce, sig), this.opts.transport);
    this.ws = ws;
    const driver = this.opts.driver;

    return new Promise((resolve) => {
      let welcomed = false;
      let lastRx = Date.now();
      const pingMs = this.opts.pingIntervalMs ?? 25_000;
      const welcomeTimer = setTimeout(() => {
        this.log.warn("welcome timeout");
        ws.terminate();
      }, this.opts.welcomeTimeoutMs ?? 15_000);
      // Keepalive: protocol pings only. No inbound traffic for 2.5 intervals means a dead path.
      const pinger = setInterval(() => {
        if (Date.now() - lastRx > pingMs * 2.5) {
          this.log.warn("keepalive timeout");
          ws.terminate();
          return;
        }
        ws.ping();
      }, pingMs);
      pinger.unref?.();

      ws.on("ping", () => (lastRx = Date.now()));
      ws.on("pong", () => (lastRx = Date.now()));
      ws.on("error", (e) => this.log.warn("socket error", { error: e.message }));
      ws.on("binary", () => {
        lastRx = Date.now(); // binary frames are not expected; they only count as liveness
      });
      ws.on("text", (text) => {
        lastRx = Date.now();
        let frame: PlatformTextFrame;
        try {
          frame = parsePlatformTextFrame(text);
        } catch (e) {
          this.log.warn("bad frame from platform", { error: errMessage(e) });
          return;
        }
        if (frame.t === "welcome") {
          clearTimeout(welcomeTimer);
          if (!isCompatibleProtocol(frame.protocol)) {
            ws.close(CLOSE_PROTOCOL_MISMATCH, "protocol_mismatch");
            return;
          }
          this.onWelcome(frame);
          welcomed = true;
          this.connected = true;
          this.emit("connected", frame);
          this.sendStatus(true);
          return;
        }
        if (!welcomed) return; // ignore anything before welcome
        this.onFrame(frame);
      });
      ws.on("close", (code, reason) => {
        clearTimeout(welcomeTimer);
        clearInterval(pinger);
        if (this.ws === ws) this.ws = null;
        this.log.info("tunnel closed", { code, reason });
        this.emit("disconnected", code);
        const fatal = code === CLOSE_REVOKED || code === CLOSE_PROTOCOL_MISMATCH;
        // Replaced by a newer connection: another process owns the pool; wait out a longer backoff.
        resolve({ welcomed: welcomed && code !== CLOSE_REPLACED, fatal });
      });

      ws.sendText(
        JSON.stringify({
          t: "hello",
          protocol: POOL_PROTOCOL_VERSION,
          version: this.opts.version,
          driver: driver.name,
          capabilities: driver.capabilities,
          capacity: driver.capacity(),
          ...(driver.instances ? { instances: driver.instances } : {}),
        }),
      );
    });
  }

  private onWelcome(w: WelcomeFrame): void {
    this.limits = {
      maxChunkBytes: Math.min(w.limits.maxChunkBytes, MAX_CHUNK_BYTES),
      maxInFlight: Math.min(w.limits.maxInFlight, MAX_IN_FLIGHT),
      streamWindowBytes: w.limits.streamWindowBytes,
    };
  }

  // ---------- status ----------

  requestStatus(): void {
    if (!this.connected) return;
    const wait = this.lastStatusAt + (this.opts.statusMinIntervalMs ?? STATUS_MIN_INTERVAL_MS) - Date.now();
    if (wait <= 0) this.sendStatus(false);
    else if (!this.statusTimer) {
      this.statusTimer = setTimeout(() => {
        this.statusTimer = null;
        this.sendStatus(false);
      }, wait);
      this.statusTimer.unref?.();
    }
  }

  private sendStatus(force: boolean): void {
    const ws = this.ws;
    if (!ws?.isOpen || !this.connected) return;
    const frame: StatusFrame = { t: "status", capacity: this.opts.driver.capacity(), sandboxes: this.opts.driver.sandboxes() };
    const json = JSON.stringify(frame);
    if (!force && json === this.lastStatusJson) return;
    this.lastStatusJson = json;
    this.lastStatusAt = Date.now();
    ws.sendText(json);
  }

  // ---------- frames ----------

  private onFrame(frame: PlatformTextFrame): void {
    switch (frame.t) {
      case "req":
        void this.handleRequest(frame);
        break;
      case "cancel": {
        const f = this.inflight.get(frame.id);
        if (f) {
          f.cancelled = true;
          f.abort.abort("cancelled");
        }
        break;
      }
      case "credit": {
        const f = this.inflight.get(frame.id);
        if (f) {
          f.credits += frame.bytes;
          const w = f.creditWaiters.splice(0);
          for (const fn of w) fn();
        }
        break;
      }
      default:
        break;
    }
  }

  private abortAll(reason: string): void {
    for (const f of this.inflight.values()) {
      f.abort.abort(reason);
      if (f.timer) clearTimeout(f.timer);
      for (const fn of f.creditWaiters.splice(0)) fn();
    }
    this.inflight.clear();
  }

  private send(frame: object): void {
    const ws = this.ws;
    if (ws?.isOpen) ws.sendText(JSON.stringify(frame));
  }

  private async handleRequest(req: RequestFrame): Promise<void> {
    const ws = this.ws;
    if (!ws) return;
    if (this.inflight.has(req.id)) return; // duplicate id: ignore
    const f: Inflight = {
      abort: new AbortController(),
      timer: null,
      responded: false,
      credits: this.limits.streamWindowBytes,
      creditWaiters: [],
      cancelled: false,
    };
    if (this.inflight.size >= this.limits.maxInFlight) {
      this.send({ t: "res", id: req.id, ok: false, error: { code: "internal", message: "too many requests in flight" } });
      return;
    }
    this.inflight.set(req.id, f);
    const deadline = Math.min(req.deadlineMs ?? DEFAULT_DEADLINE_MS, MAX_DEADLINE_MS);
    f.timer = setTimeout(() => f.abort.abort("deadline"), deadline);
    const finish = () => {
      if (f.timer) clearTimeout(f.timer);
      this.inflight.delete(req.id);
    };
    const failure = (e: unknown): PoolError => {
      if (f.abort.signal.aborted) {
        if (f.abort.signal.reason === "deadline") return { code: "command_timeout", message: "deadline exceeded" };
        if (f.cancelled) return { code: "cancelled", message: "cancelled" };
      }
      if (e instanceof DriverError) return { code: e.code, message: e.message };
      return { code: "internal" as PoolErrorCode, message: errMessage(e).slice(0, 500) };
    };

    try {
      const out = await this.opts.driver.invoke(req.op, req.args as never, { signal: f.abort.signal });
      if (f.abort.signal.aborted) throw f.abort.signal.reason === "deadline" ? new DriverError("command_timeout", "deadline exceeded") : new DriverError("cancelled", "cancelled");
      f.responded = true;
      this.send({ t: "res", id: req.id, ok: true, result: out.result });
      if (out.body) await this.streamBody(req.id, f, out.body);
    } catch (e) {
      const err = failure(e);
      if (this.inflight.has(req.id)) {
        // mid-stream failures reuse the response frame (ok: false)
        f.responded = true;
        this.send({ t: "res", id: req.id, ok: false, error: err });
      }
      if (err.code === "internal") this.log.warn("op failed", { op: req.op, error: err.message });
    } finally {
      finish();
    }
  }

  private async waitCredit(f: Inflight, need: number): Promise<void> {
    while (f.credits < need) {
      if (f.abort.signal.aborted) throw new DriverError("cancelled", "cancelled");
      await new Promise<void>((resolve) => f.creditWaiters.push(resolve));
    }
  }

  private async streamBody(id: string, f: Inflight, body: AsyncIterable<Uint8Array>): Promise<void> {
    let seq = 0;
    const max = this.limits.maxChunkBytes;
    const it = body[Symbol.asyncIterator]();
    try {
      for (;;) {
        if (f.abort.signal.aborted) throw new DriverError(f.cancelled ? "cancelled" : "command_timeout", "stream aborted");
        const next = await it.next();
        if (next.done) break;
        const data = next.value;
        for (let off = 0; off < data.length; ) {
          await this.waitCredit(f, 1);
          const n = Math.min(max, data.length - off, f.credits);
          const piece = data.subarray(off, off + n);
          const ws = this.ws;
          if (!ws?.isOpen || f.abort.signal.aborted) throw new DriverError("cancelled", "tunnel closed");
          f.credits -= n;
          off += n;
          ws.sendBinary(encodeChunk({ t: "chunk", id, seq: seq++, stream: "data" }, piece));
          if (ws.bufferedAmount > 4 * 1024 * 1024) await ws.drain();
        }
      }
      this.send({ t: "end", id });
    } finally {
      await it.return?.(undefined).catch(() => undefined);
    }
  }
}
