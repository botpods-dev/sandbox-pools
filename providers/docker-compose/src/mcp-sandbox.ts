/**
 * MCP sandboxes of the Docker driver: one disposable `ROLE=mcp` container per key, running one stdio MCP server behind
 * the launcher of the pool image (`/opt/local_mcp_launcher.py`), which exposes it as streamable HTTP on a private port.
 *
 * What the connector adds on top of the generic lifecycle (all of it customer side; the platform only ever sends
 * `sandbox.*` ops and `port.fetch { resource: "mcp" }`):
 *   - the per-launch BRIDGE TOKEN: generated here (32 random bytes) and kept in this process's memory. It is put in the
 *     container environment as MCP_LAUNCH_TOKEN (visible only to holders of the Docker API, like the browser service
 *     token; never in labels or argv); the launcher removes it from its environment at startup and requires it as the
 *     bearer of `POST /start`, so no other container on the network can start the server first. The same token then
 *     protects the MCP endpoint, and the orchestrator attaches it to every relayed request. The platform never sees it,
 *     and a request that carries an Authorization header of its own is overwritten. A container whose token this
 *     process does not know (orchestrator restart) cannot be addressed and is destroyed by reconcile;
 *   - the tunnel relays only the MCP endpoint (`POOL_MCP_SERVICE_PATH` on `POOL_MCP_SERVICE_PORT`; POST, GET, DELETE),
 *     response bodies are streamed (server-sent events must not be buffered);
 *   - launch env values are opaque placeholders. The egress swaps them for real values on the way out, exactly as for a
 *     workspace; the pool never holds a secret value for this resource;
 *   - hardening like the workspace (read-only rootfs, no volume, network `sandbox` only, no-new-privileges, pids/memory
 *     limits, cap-drop ALL) plus the only three capabilities the launcher needs to run the server as 1000:1000:
 *     SETUID and SETGID (drop privileges) and KILL (stop the server's process group). The MCP server itself runs with none.
 *
 * Why the launcher is the container's main process (ROLE=mcp in entrypoint.sh) rather than an exec started afterwards:
 * there is no moment at which the container runs something else, nothing to start twice or to lose after a restart, and
 * the container ends if the launcher ends (a half-alive sandbox cannot linger holding a capacity slot).
 */
import { createHash, randomBytes } from "node:crypto";
import http from "node:http";
import {
  POOL_MCP_SERVICE_PATH,
  POOL_MCP_SERVICE_PORT,
  PoolProtocolError,
  RESOURCE_KEY_RE,
  validateMcpLaunch,
  type McpLaunchSpec,
  type PoolOpArgs,
  type PoolOpResult,
} from "@botpods-dev/sandbox-pool-protocol";
import { DriverError, type OpOutput } from "@botpods-dev/sandbox-pool-agent";
import { FenceTable } from "@botpods-dev/sandbox-pool-agent";
import type { Logger } from "@botpods-dev/sandbox-pool-agent";
import { KeyedLock, errMessage } from "@botpods-dev/sandbox-pool-agent";
import { resolveInstance, type DriverConfig, type InstanceLimits } from "./config";
import type { ContainerInfo, ContainerListItem, ContainerSpec, DockerClient } from "./docker-api";

export const MCP_WORKDIR = "/workspace";
export const MCP_USER = "1000:1000";
const READY_TIMEOUT_MS = 30_000;
const READY_INTERVAL_MS = 250;
const START_TIMEOUT_MS = 75_000;
const RELAY_METHODS = new Set(["POST", "GET", "DELETE"]);
/** Request headers never forwarded: hop-by-hop, framing (recomputed) and the credentials the connector alone supplies. */
const DROP_REQUEST_HEADERS = new Set([
  "authorization", "proxy-authorization", "proxy-connection", "host", "cookie", "connection", "keep-alive", "te", "trailer",
  "transfer-encoding", "upgrade", "content-length", "expect",
]);
const DROP_RESPONSE_HEADERS = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);
const L = "sandbox-pool.";
const HASH_LABEL = `${L}launch-hash`;
const LAUNCH_TOKEN_ENV = "MCP_LAUNCH_TOKEN";

export const mcpContainerName = (key: string) => `sbx-mcp-${key}`;
export const mcpSlot = (key: string) => `mcp:${key}`;

/** What the mcp part needs from the driver (capacity accounting, registry resync, change notification). */
export interface McpHost {
  docker: DockerClient;
  cfg: DriverConfig;
  log: Logger;
  now(): number;
  lock: KeyedLock;
  reserveSlot(slot: string): Promise<void>;
  releaseSlot(slot: string): void;
  isReserved(slot: string): boolean;
  syncRegistry(): Promise<void>;
  changed(): void;
}

interface Activity {
  lastAt: number;
  inactivityMs: number;
}

function invalid(msg: string): never {
  throw new DriverError("invalid_args", msg);
}
function assertKey(key: unknown): asserts key is string {
  if (typeof key !== "string" || !RESOURCE_KEY_RE.test(key)) invalid("key must match ^[a-z0-9-]{1,64}$");
}
function checkSession(sessionId: unknown, epoch: unknown): void {
  if (typeof sessionId !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(sessionId)) invalid("invalid sessionId");
  if (typeof epoch !== "number" || !Number.isInteger(epoch) || epoch < 0) invalid("invalid epoch");
}

/** The `launch` arg of an mcp ensure, validated by the protocol codec; failures are `invalid_args`. */
export function parseLaunch(raw: unknown): McpLaunchSpec {
  if (raw === undefined || raw === null) return invalid("launch is required for mcp sandboxes");
  try {
    return validateMcpLaunch(raw);
  } catch (e) {
    if (e instanceof PoolProtocolError) return invalid(e.message);
    throw e;
  }
}

/** Stable digest of a launch spec (env sorted by name): equal specs hash equal. It is stored in a container label. */
export function launchHash(spec: McpLaunchSpec): string {
  const env = Object.keys(spec.env).sort().map((k) => [k, spec.env[k]]);
  return createHash("sha256").update(JSON.stringify([spec.command, spec.args, env])).digest("hex");
}

interface RawResponse {
  status: number;
  headers: Array<[string, string]>;
  res: http.IncomingMessage;
}

export class McpSandboxes {
  readonly running = new Set<string>();
  private ips = new Map<string, string>();
  private activity = new Map<string, Activity>();
  private tokens = new Map<string, string>();
  private openStreams = new Map<string, number>();
  private fences = new FenceTable();
  private lastAttach = new Map<string, { sessionId: string; epoch: number }>();

  constructor(private h: McpHost) {}

  get enabled(): boolean {
    return this.h.cfg.mcpEnabled === true;
  }

  get port(): number {
    return this.h.cfg.mcpServicePort ?? POOL_MCP_SERVICE_PORT;
  }

  entries(): Array<{ ip: string; resource: "mcp"; key: string; sessionId?: string; epoch?: number }> {
    const out: Array<{ ip: string; resource: "mcp"; key: string; sessionId?: string; epoch?: number }> = [];
    for (const key of this.running) {
      const ip = this.ips.get(key);
      if (!ip) continue;
      const att = this.lastAttach.get(key);
      out.push({ ip, resource: "mcp", key, ...(att ? { sessionId: att.sessionId, epoch: att.epoch } : {}) });
    }
    return out;
  }

  // ---------- spec ----------

  private limitsFor(instance?: string): InstanceLimits {
    return resolveInstance(this.h.cfg, instance, this.h.cfg.defaultMcpInstance ?? this.h.cfg.defaultInstance);
  }

  /** Exact container spec for an mcp sandbox (exported through the driver for tests and docs). */
  buildSpec(a: PoolOpArgs["sandbox.ensure"], hash: string, token: string): ContainerSpec {
    const cfg = this.h.cfg;
    const lim = this.limitsFor(a.instance);
    const proxy = cfg.proxyUrl;
    const noProxy = "localhost,127.0.0.1,::1";
    const tmp = `rw,nosuid,nodev,size=${cfg.tmpfsMb}m`;
    return {
      Image: cfg.image,
      Hostname: `sbx-${a.key}`.slice(0, 63),
      User: "0:0", // the launcher drops the MCP server to 1000:1000 itself; with no other capability root can do nothing else
      WorkingDir: MCP_WORKDIR,
      Env: [
        "ROLE=mcp",
        `HOME=${MCP_WORKDIR}`,
        // Read and removed from its environment by the launcher at startup; /start must present it as a bearer.
        `${LAUNCH_TOKEN_ENV}=${token}`,
        `HTTP_PROXY=${proxy}`, `HTTPS_PROXY=${proxy}`, `http_proxy=${proxy}`, `https_proxy=${proxy}`,
        `NO_PROXY=${noProxy}`, `no_proxy=${noProxy}`,
      ],
      Labels: {
        [`${L}pool`]: cfg.poolId,
        [`${L}resource`]: "mcp",
        [`${L}key`]: a.key,
        [`${L}session`]: "",
        [`${L}epoch`]: "",
        [`${L}persistence`]: "none",
        [`${L}inactivity-ms`]: String(a.inactivityMs),
        [HASH_LABEL]: hash,
      },
      HostConfig: {
        NetworkMode: cfg.sandboxNetwork,
        Binds: [`${cfg.caVolume}:/etc/pool-ca:ro`],
        ReadonlyRootfs: true,
        Tmpfs: {
          "/tmp": `${tmp},mode=1777`,
          "/var/tmp": `${tmp},mode=1777`,
          "/run": "rw,nosuid,nodev,size=16m,mode=0755",
          // The server's working directory and HOME (package caches, scratch files): memory-backed, gone with the container.
          // `exec` because Docker mounts tmpfs noexec by default, and package runners (`npx -y`, `uvx`) install the
          // server under HOME and execute it from there. The server is the launched command itself, so this grants nothing new.
          [MCP_WORKDIR]: `${tmp},exec,uid=1000,gid=1000,mode=0755`,
        },
        CapDrop: ["ALL"],
        CapAdd: ["SETUID", "SETGID", "KILL"],
        SecurityOpt: ["no-new-privileges:true"],
        Privileged: false,
        Init: true,
        Memory: lim.memoryMb * 1024 * 1024,
        MemorySwap: lim.memoryMb * 1024 * 1024,
        NanoCpus: Math.round(lim.cpus * 1e9),
        PidsLimit: lim.pids,
        RestartPolicy: { Name: "no" },
        LogConfig: { Type: "json-file", Config: { "max-size": "10m", "max-file": "2" } },
        ...(cfg.runtime ? { Runtime: cfg.runtime } : {}),
      },
    };
  }

  // ---------- lifecycle ----------

  private touch(key: string): void {
    const a = this.activity.get(key);
    if (a) a.lastAt = this.h.now();
  }

  private markRunning(key: string, on: boolean): void {
    const had = this.running.has(key);
    if (on) this.running.add(key);
    else {
      this.running.delete(key);
      this.ips.delete(key);
      this.activity.delete(key);
      this.tokens.delete(key);
      this.openStreams.delete(key);
    }
    if (had !== on) this.h.changed();
  }

  private forget(key: string): void {
    this.markRunning(key, false);
    this.fences.drop(key);
    this.lastAttach.delete(key);
  }

  private requireRunning(key: unknown): asserts key is string {
    assertKey(key);
    if (!this.running.has(key)) throw new DriverError("sandbox_not_found", `no running mcp sandbox ${key}`);
  }

  private ipOf(info: ContainerInfo): string | undefined {
    return info.NetworkSettings.Networks[this.h.cfg.sandboxNetwork]?.IPAddress || undefined;
  }

  async ensure(a: PoolOpArgs["sandbox.ensure"], limits: { min: number; max: number }): Promise<PoolOpResult["sandbox.ensure"]> {
    assertKey(a.key);
    if (!this.enabled) invalid("mcp resources are not enabled on this pool (POOL_MCP is off)");
    if (a.persistence !== "none") invalid("mcp sandboxes are disposable: persistence must be none");
    if (!Number.isInteger(a.inactivityMs) || a.inactivityMs < limits.min || a.inactivityMs > limits.max) {
      invalid(`inactivityMs must be an integer between ${limits.min} and ${limits.max}`);
    }
    const launch = parseLaunch(a.launch);
    this.limitsFor(a.instance); // unknown instance fails before anything is created
    const hash = launchHash(launch);
    const { docker } = this.h;
    const key = a.key;
    return this.h.lock.run(mcpSlot(key), async () => {
      const t0 = this.h.now();
      const cn = mcpContainerName(key);
      const existing = await docker.inspectContainer(cn);
      if (existing?.State.Running && this.tokens.has(key) && existing.Config.Labels[HASH_LABEL] === hash) {
        const ip = this.ipOf(existing);
        if (ip) this.ips.set(key, ip);
        this.activity.set(key, { lastAt: this.h.now(), inactivityMs: a.inactivityMs });
        this.markRunning(key, true);
        await this.h.syncRegistry();
        return { restored: "warm", startMs: 0, readyMs: this.h.now() - t0 };
      }
      // Anything else (different launch spec, stopped, or a container this process cannot address) is replaced.
      if (existing) {
        await docker.removeContainer(cn);
        this.forget(key);
        await this.h.syncRegistry();
      }
      await this.h.reserveSlot(mcpSlot(key));
      try {
        const token = randomBytes(32).toString("hex");
        this.tokens.set(key, token); // before the container exists: a concurrent reconcile must not mistake it for foreign
        try {
          await docker.createContainer(cn, this.buildSpec(a, hash, token));
          const tStart = this.h.now();
          await docker.startContainer(cn);
          const startMs = this.h.now() - tStart;
          const info = await docker.inspectContainer(cn);
          if (!info) throw new DriverError("internal", "mcp container vanished after start");
          const ip = this.ipOf(info);
          if (ip) this.ips.set(key, ip);
          this.activity.set(key, { lastAt: this.h.now(), inactivityMs: a.inactivityMs });
          this.markRunning(key, true);
          // Registered before the server starts: its first requests (package downloads) already go through the egress.
          await this.h.syncRegistry();
          await this.waitReady(key);
          await this.startServer(key, token, launch);
          this.touch(key);
          return { restored: "fresh" as const, startMs, readyMs: this.h.now() - t0 };
        } catch (e) {
          // Not usable: never leave a half-started sandbox holding a slot.
          await docker.removeContainer(cn).catch(() => undefined);
          this.forget(key);
          await this.h.syncRegistry();
          throw e instanceof DriverError ? e : new DriverError("internal", `could not start mcp sandbox: ${errMessage(e)}`);
        }
      } finally {
        this.h.releaseSlot(mcpSlot(key));
      }
    });
  }

  private async waitReady(key: string): Promise<void> {
    const timeoutMs = this.h.cfg.mcpReadyTimeoutMs ?? READY_TIMEOUT_MS;
    const deadline = Date.now() + timeoutMs;
    let last: unknown;
    for (;;) {
      try {
        const r = await this.request(key, { method: "GET", path: "/ready", headers: [], timeoutMs: 2000, auth: false });
        r.res.resume();
        if (r.status === 200) return;
        last = new Error(`launcher status ${r.status}`);
      } catch (e) {
        last = e;
      }
      if (Date.now() >= deadline) break;
      await new Promise((r) => setTimeout(r, READY_INTERVAL_MS));
    }
    throw new DriverError("internal", `mcp launcher did not become ready: ${errMessage(last)}`);
  }

  /** Hands the token and the launch spec to the launcher (once per container) and waits until the server answers. */
  private async startServer(key: string, token: string, launch: McpLaunchSpec): Promise<void> {
    const body = Buffer.from(JSON.stringify({ token, command: launch.command, args: launch.args, env: launch.env }));
    const r = await this.request(key, {
      method: "POST", path: "/start", headers: [["content-type", "application/json"], ["authorization", `Bearer ${token}`]], body, timeoutMs: this.h.cfg.mcpStartTimeoutMs ?? START_TIMEOUT_MS, auth: false,
    });
    const chunks: Buffer[] = [];
    for await (const c of r.res) chunks.push(c as Buffer);
    if (r.status !== 200) {
      const text = Buffer.concat(chunks).toString("utf8").replace(/[^\x20-\x7e]/g, " ").trim().slice(0, 200);
      throw new DriverError("internal", `mcp server failed to start (launcher status ${r.status}${text ? `: ${text}` : ""})`);
    }
  }

  /** One HTTP request to the launcher. The bearer token is added here and nowhere else. */
  private request(
    key: string,
    o: { method: string; path: string; headers: Array<[string, string]>; body?: Buffer; timeoutMs?: number; signal?: AbortSignal; auth: boolean },
  ): Promise<RawResponse> {
    const ip = this.ips.get(key);
    const token = this.tokens.get(key);
    if (!ip || !token) return Promise.reject(new DriverError("sandbox_not_found", "mcp sandbox has no network address"));
    const headers: Record<string, string> = {};
    for (const [k, v] of o.headers) headers[k.toLowerCase()] = v;
    if (o.body) headers["content-length"] = String(o.body.length);
    if (o.auth) headers.authorization = `Bearer ${token}`;
    return new Promise((resolve, reject) => {
      const req = http.request({ host: ip, port: this.port, method: o.method, path: o.path, headers, agent: false, signal: o.signal }, (res) => {
        clearTimeout(timer);
        const out: Array<[string, string]> = [];
        for (let i = 0; i < res.rawHeaders.length; i += 2) out.push([res.rawHeaders[i]!, res.rawHeaders[i + 1]!]);
        resolve({ status: res.statusCode ?? 502, headers: out, res });
      });
      // The timeout bounds the wait for the response HEAD only; a streamed body may run as long as the server keeps it open.
      const timer = setTimeout(() => req.destroy(new Error("timeout")), o.timeoutMs ?? 60_000);
      req.on("close", () => clearTimeout(timer));
      req.on("error", (e) => reject(o.signal?.aborted ? new DriverError("cancelled", "cancelled") : new DriverError("internal", `mcp sandbox unreachable: ${e.message}`)));
      req.end(o.body);
    });
  }

  async attach(a: PoolOpArgs["sandbox.attach"]): Promise<Record<string, never>> {
    this.requireRunning(a.key);
    checkSession(a.sessionId, a.epoch);
    return this.h.lock.run(mcpSlot(a.key), async () => {
      const r = this.fences.attach(a.key, a.sessionId, a.epoch);
      if (r.stale) return {};
      this.lastAttach.set(a.key, { sessionId: a.sessionId, epoch: a.epoch });
      this.touch(a.key);
      await this.h.syncRegistry();
      return {};
    });
  }

  async detach(a: PoolOpArgs["sandbox.detach"]): Promise<PoolOpResult["sandbox.detach"]> {
    assertKey(a.key);
    checkSession(a.sessionId, a.epoch);
    return this.h.lock.run(mcpSlot(a.key), async () => {
      const r = this.fences.detach(a.key, a.sessionId, a.epoch);
      if (!r.detached) return { detached: false, stale: r.stale, killed: 0 };
      const last = this.lastAttach.get(a.key);
      if (last?.sessionId === a.sessionId) {
        const rest = this.fences.list(a.key).at(-1);
        if (rest) this.lastAttach.set(a.key, rest);
        else this.lastAttach.delete(a.key);
      }
      if (this.running.has(a.key)) await this.h.syncRegistry();
      return { detached: true, stale: false, killed: 0 };
    });
  }

  /** There is nothing to keep from a disposable sandbox, so a stop is a destroy (idempotent). */
  async stop(a: PoolOpArgs["sandbox.stop"]): Promise<PoolOpResult["sandbox.stop"]> {
    assertKey(a.key);
    return this.h.lock.run(mcpSlot(a.key), async () => ({ stopped: await this.destroyLocked(a.key) }));
  }

  async destroy(a: PoolOpArgs["sandbox.destroy"]): Promise<Record<string, never>> {
    assertKey(a.key);
    await this.h.lock.run(mcpSlot(a.key), () => this.destroyLocked(a.key));
    return {};
  }

  async deleteVolume(a: PoolOpArgs["volume.delete"]): Promise<PoolOpResult["volume.delete"]> {
    assertKey(a.key);
    return this.h.lock.run(mcpSlot(a.key), async () => ({ deleted: await this.destroyLocked(a.key) }));
  }

  /** Removes the container, forgets the token and the slot. Returns whether a container existed. */
  private async destroyLocked(key: string): Promise<boolean> {
    const removed = await this.h.docker.removeContainer(mcpContainerName(key));
    this.forget(key);
    await this.h.syncRegistry();
    return removed;
  }

  // ---------- the MCP endpoint (private HTTP on the sandbox network) ----------

  /** The tunnel's mcp transport: only the MCP path on the launcher port; the connector alone supplies the credential. */
  async portFetch(a: PoolOpArgs["port.fetch"], signal: AbortSignal): Promise<OpOutput> {
    this.requireRunning(a.key);
    if (a.port !== this.port) invalid("mcp sandboxes expose only the MCP service port");
    if (typeof a.method !== "string" || !RELAY_METHODS.has(a.method)) invalid("mcp sandboxes accept only POST, GET and DELETE");
    if (typeof a.path !== "string" || /[\s\0#]/.test(a.path) || !(a.path === POOL_MCP_SERVICE_PATH || a.path.startsWith(`${POOL_MCP_SERVICE_PATH}?`))) {
      invalid(`mcp sandboxes accept only ${POOL_MCP_SERVICE_PATH}`);
    }
    if (!Array.isArray(a.headers) || !a.headers.every((h) => Array.isArray(h) && h.length === 2 && typeof h[0] === "string" && typeof h[1] === "string")) invalid("invalid headers");
    if (a.body !== undefined && (typeof a.body !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(a.body))) invalid("body must be standard base64");
    const body = a.body !== undefined ? Buffer.from(a.body, "base64") : undefined;
    const headers = a.headers.filter(([k]) => !DROP_REQUEST_HEADERS.has(k.toLowerCase()));
    this.touch(a.key);
    const r = await this.request(a.key, { method: a.method, path: a.path, headers, ...(body && body.length > 0 ? { body } : {}), signal, auth: true, timeoutMs: 60_000 });
    const self = this;
    const key = a.key;
    async function* stream(): AsyncGenerator<Uint8Array> {
      self.openStreams.set(key, (self.openStreams.get(key) ?? 0) + 1);
      try {
        for await (const c of r.res) {
          self.touch(key);
          yield c as Buffer;
        }
      } finally {
        r.res.destroy();
        const n = (self.openStreams.get(key) ?? 1) - 1;
        if (n > 0) self.openStreams.set(key, n);
        else self.openStreams.delete(key);
        self.touch(key);
      }
    }
    const outHeaders = r.headers.filter(([k]) => !DROP_RESPONSE_HEADERS.has(k.toLowerCase()) && k.toLowerCase() !== "content-length");
    return { result: { status: r.status, headers: outHeaders }, body: stream() };
  }

  // ---------- reconcile / idle ----------

  /**
   * One container of this pool with `resource=mcp`, from `docker ps`. A container this process started (it knows the
   * token) is kept; any other one cannot be addressed (the token existed only in memory) and is reclaimed.
   */
  async reconcileOne(c: ContainerListItem, key: string, seen: Set<string>): Promise<void> {
    const known = this.tokens.has(key) || this.h.isReserved(mcpSlot(key));
    if (known) {
      if (this.h.isReserved(mcpSlot(key))) {
        if (c.State === "running") seen.add(key);
        return;
      }
      if (c.State === "running") {
        seen.add(key);
        const info = await this.h.docker.inspectContainer(c.Id);
        const ip = info ? this.ipOf(info) : undefined;
        if (ip) this.ips.set(key, ip);
        return;
      }
    }
    this.h.log.info("reclaiming mcp container", { key, known });
    await this.h.docker.removeContainer(c.Id).catch(() => undefined);
    if (known) this.forget(key);
  }

  /** Drop mcp sandboxes Docker no longer reports as running. */
  finishReconcile(seen: Set<string>, reserved: (slot: string) => boolean): void {
    for (const key of [...this.running]) if (!seen.has(key) && !reserved(mcpSlot(key))) this.forget(key);
  }

  async sweep(): Promise<void> {
    const now = this.h.now();
    for (const [key, act] of [...this.activity]) {
      if ((this.openStreams.get(key) ?? 0) > 0) {
        act.lastAt = now; // an open response stream (server-sent events) is activity
        continue;
      }
      if (now - act.lastAt < act.inactivityMs) continue;
      await this.h.lock.run(mcpSlot(key), async () => {
        const cur = this.activity.get(key);
        if (!cur || (this.openStreams.get(key) ?? 0) > 0 || this.h.now() - cur.lastAt < cur.inactivityMs) return;
        this.h.log.info("idle", { key, persistence: "none", resource: "mcp" });
        await this.destroyLocked(key);
      });
    }
  }
}
