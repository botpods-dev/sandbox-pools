/**
 * Docker driver: implements the SandboxDriver interface over the Docker Engine API (docs: README.md).
 *
 * State lives in Docker, not in a file. Container name `sbx-<ws|br>-<key>` is deterministic (no duplicates), labels
 * carry pool/resource/key/persistence/inactivity, volumes are `ws-<key>` / `br-<key>`. After an orchestrator restart,
 * `start()` rebuilds the in-memory view from `docker ps` labels. Session attachments (which Docker labels cannot
 * hold, they are immutable) are mirrored into /run/pool/attachments.json inside the container and read back.
 */
import { randomBytes } from "node:crypto";
import http from "node:http";
import {
  POOL_OUTPUT_CAP_BYTES,
  RESOURCE_KEY_RE,
  type PoolCapability,
  type PoolCapacity,
  type PoolInstanceType,
  type PoolOp,
  type PoolOpArgs,
  type PoolOpResult,
  type StatusFrame,
} from "@botpods-dev/sandbox-pool-protocol";
import { DriverError, type OpContext, type OpOutput, type SandboxDriver } from "@botpods-dev/sandbox-pool-agent";
import { FenceTable, type Attachment } from "@botpods-dev/sandbox-pool-agent";
import { silentLogger, type Logger } from "@botpods-dev/sandbox-pool-agent";
import { KeyedLock, errMessage } from "@botpods-dev/sandbox-pool-agent";
import { resolveInstance, type DriverConfig, type InstanceLimits } from "./config";
import { BrowserSandboxes } from "./browser-sandbox";
import { McpSandboxes } from "./mcp-sandbox";
import { DockerClient, DockerError, demuxDocker, type ContainerInfo, type ContainerSpec, type ExecSpec } from "./docker-api";

export const AGENT_USER = "1000:1000";
export const WORKSPACE_DIR = "/workspace";
export const POOL_FS = "/usr/local/bin/pool-fs";
const ATTACHMENTS_FILE = "/run/pool/attachments.json";
const L = "sandbox-pool.";
const FILE_CAP = 64 * 1024;
const MIN_INACTIVITY_MS = 1000;
const MAX_INACTIVITY_MS = 6 * 3600_000;
const JOB_RETENTION_MS = 15 * 60_000;

/** Entries pushed to the egress registry (full replace). */
export interface RegistrySyncEntry {
  ip: string;
  resource: "workspace" | "browser" | "mcp";
  key: string;
  sessionId?: string;
  epoch?: number;
}
export interface RegistrySink {
  sync(entries: RegistrySyncEntry[]): Promise<void>;
}

export interface DriverDeps {
  docker: DockerClient;
  config: DriverConfig;
  registry: RegistrySink;
  log?: Logger;
  now?: () => number;
  /** Idle/refresh sweep period; 0 disables the timer (tests call sweep()). */
  sweepMs?: number;
}

interface Activity {
  lastAt: number;
  inactivityMs: number;
  persistence: "none" | "pool-volume";
}

interface Job {
  id: string;
  key: string;
  user: string;
  stdout: Buffer;
  stderr: Buffer;
  exitCode: number | null;
  finished: boolean;
  finishedAt: number;
  done: Promise<void>;
}

const containerName = (key: string) => `sbx-ws-${key}`;
const volumeName = (key: string) => `ws-${key}`;

function invalid(msg: string): never {
  throw new DriverError("invalid_args", msg);
}

function assertKey(key: unknown): asserts key is string {
  if (typeof key !== "string" || !RESOURCE_KEY_RE.test(key)) invalid("key must match ^[a-z0-9-]{1,64}$");
}
function assertPath(p: unknown): asserts p is string {
  if (typeof p !== "string" || p.length === 0 || p.length > 4096 || p.includes("\0")) invalid("invalid path");
}
function assertWorkspace(resource: unknown): void {
  if (resource !== "workspace") invalid("unknown resource");
}

export class DockerDriver implements SandboxDriver {
  readonly name = "docker-compose";
  /** `browser` only when the pool is configured with a browser image (POOL_BROWSER_IMAGE). */
  readonly capabilities: PoolCapability[];
  /** The configured size list (POOL_INSTANCE_TYPES), reported in `hello.instances`. */
  readonly instances: PoolInstanceType[];
  onChange: (() => void) | null = null;

  private docker: DockerClient;
  private cfg: DriverConfig;
  private log: Logger;
  private now: () => number;
  private lock = new KeyedLock();
  private capLock = new KeyedLock();
  private fences = new FenceTable();
  private running = new Set<string>();
  private reserved = new Set<string>();
  private activity = new Map<string, Activity>();
  private ips = new Map<string, string>();
  private lastAttach = new Map<string, Attachment>();
  private jobs = new Map<string, Job>();
  private jobUsers = new Map<string, Set<string>>();
  private runningJobs = new Map<string, number>();
  private timer: NodeJS.Timeout | null = null;
  private browsers: BrowserSandboxes;
  private mcps: McpSandboxes;

  constructor(private deps: DriverDeps) {
    this.docker = deps.docker;
    this.cfg = deps.config;
    this.log = deps.log ?? silentLogger;
    this.now = deps.now ?? Date.now;
    this.capabilities = ["workspace", ...(this.cfg.browserImage ? (["browser"] as const) : []), ...(this.cfg.mcpEnabled ? (["mcp"] as const) : [])];
    this.instances = this.cfg.instances.map((i) => ({ ...i }));
    this.browsers = new BrowserSandboxes({
      docker: this.docker,
      cfg: this.cfg,
      log: this.log.child({ part: "browser" }),
      now: () => this.now(),
      lock: this.lock,
      reserveSlot: (slot) => this.reserveSlot(slot),
      releaseSlot: (slot) => void this.reserved.delete(slot),
      syncRegistry: () => this.syncRegistry(),
      changed: () => this.onChange?.(),
      fsExec: async (container, cmd, user) => {
        const r = await this.execIn(container, { Cmd: cmd, User: user, WorkingDir: "/" }, { capBytes: 128 * 1024 });
        return { stdout: r.stdout, exitCode: r.exitCode };
      },
    });
    this.mcps = new McpSandboxes({
      docker: this.docker,
      cfg: this.cfg,
      log: this.log.child({ part: "mcp" }),
      now: () => this.now(),
      lock: this.lock,
      reserveSlot: (slot) => this.reserveSlot(slot),
      releaseSlot: (slot) => void this.reserved.delete(slot),
      isReserved: (slot) => this.reserved.has(slot),
      syncRegistry: () => this.syncRegistry(),
      changed: () => this.onChange?.(),
    });
  }

  /** The exact browser container spec (tests and docs). */
  buildBrowserSpec(a: PoolOpArgs["sandbox.ensure"], token: string): ContainerSpec {
    return this.browsers.buildSpec(a, token);
  }

  /** The exact mcp container spec for a launch-spec hash and token (tests and docs). */
  buildMcpSpec(a: PoolOpArgs["sandbox.ensure"], launchHash: string, token: string): ContainerSpec {
    return this.mcps.buildSpec(a, launchHash, token);
  }

  // ---------- SandboxDriver ----------

  async start(): Promise<void> {
    await this.reconcile();
    const ms = this.deps.sweepMs ?? 5000;
    if (ms > 0) {
      this.timer = setInterval(() => void this.sweep().catch((e) => this.log.warn("sweep failed", { error: errMessage(e) })), ms);
      this.timer.unref?.();
    }
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null; // sandboxes keep running: they belong to Docker, not to this process
  }

  capacity(): PoolCapacity {
    return { max: this.cfg.maxSandboxes, active: this.running.size + this.browsers.running.size + this.mcps.running.size };
  }

  sandboxes(): StatusFrame["sandboxes"] {
    return [
      ...[...this.running].map((key) => ({ resource: "workspace" as const, key, running: true })),
      ...[...this.browsers.running].map((key) => ({ resource: "browser" as const, key, running: true })),
      ...[...this.mcps.running].map((key) => ({ resource: "mcp" as const, key, running: true })),
    ];
  }

  async invoke<O extends PoolOp>(op: O, args: PoolOpArgs[O], ctx: OpContext): Promise<OpOutput<O>> {
    try {
      const out = await this.dispatch(op, args as any, ctx);
      return out as OpOutput<O>;
    } catch (e) {
      throw this.translate(e);
    }
  }

  private translate(e: unknown): unknown {
    if (e instanceof DriverError) return e;
    if (e instanceof DockerError && (e.status === 404 || e.status === 409)) return new DriverError("sandbox_not_found", e.message);
    return e;
  }

  private async dispatch(op: PoolOp, a: any, ctx: OpContext): Promise<OpOutput> {
    const other: BrowserSandboxes | McpSandboxes | null = a?.resource === "browser" ? this.browsers : a?.resource === "mcp" ? this.mcps : null;
    // process.* and files.* carry no resource: they address workspaces. A key that only exists as an mcp sandbox is a clear error.
    if ((op.startsWith("process.") || op.startsWith("files.")) && typeof a?.key === "string" && !this.running.has(a.key) && this.mcps.running.has(a.key)) {
      invalid("mcp sandboxes do not support processes or files");
    }
    switch (op) {
      case "sandbox.ensure": return { result: other ? await other.ensure(a, { min: MIN_INACTIVITY_MS, max: MAX_INACTIVITY_MS }) : await this.ensure(a) };
      case "sandbox.attach": return { result: other ? await other.attach(a) : await this.attach(a) };
      case "sandbox.detach": return { result: other ? await other.detach(a) : await this.detach(a) };
      case "sandbox.stop": return { result: other ? await other.stop(a) : await this.stopSandbox(a) };
      case "sandbox.destroy": return { result: other ? await other.destroy(a) : await this.destroy(a) };
      case "volume.delete": return { result: other ? await other.deleteVolume(a) : await this.deleteVolume(a) };
      case "process.spawn": return { result: await this.spawn(a) };
      case "process.wait": return { result: await this.wait(a, ctx.signal) };
      case "process.kill": return { result: await this.kill(a) };
      case "files.read": return { result: await this.readFile(a) };
      case "files.write": return { result: await this.writeFile(a) };
      case "files.list": return { result: await this.listFiles(a) };
      case "files.info": return { result: await this.fileInfo(a) };
      case "files.stream": return this.streamFile(a, ctx.signal);
      case "port.fetch": return other ? other.portFetch(a, ctx.signal) : this.portFetch(a, ctx.signal);
      default: return invalid(`unsupported op ${String(op)}`);
    }
  }

  // ---------- helpers ----------

  private touch(key: string): void {
    const a = this.activity.get(key);
    if (a) a.lastAt = this.now();
  }

  private markRunning(key: string, on: boolean): void {
    const had = this.running.has(key);
    if (on) this.running.add(key);
    else {
      this.running.delete(key);
      this.ips.delete(key);
      this.activity.delete(key);
    }
    if (had !== on) this.onChange?.();
  }

  private requireRunning(key: unknown): asserts key is string {
    assertKey(key);
    if (!this.running.has(key)) throw new DriverError("sandbox_not_found", `no running sandbox ${key}`);
  }

  private limitsFor(instance?: string): InstanceLimits {
    return resolveInstance(this.cfg, instance, this.cfg.defaultInstance);
  }

  private labels(a: PoolOpArgs["sandbox.ensure"]): Record<string, string> {
    return {
      [`${L}pool`]: this.cfg.poolId,
      [`${L}resource`]: a.resource,
      [`${L}key`]: a.key,
      // Docker labels are immutable; the live attachment lives in /run/pool/attachments.json (see class doc).
      [`${L}session`]: "",
      [`${L}epoch`]: "",
      [`${L}persistence`]: a.persistence,
      [`${L}inactivity-ms`]: String(a.inactivityMs),
    };
  }

  /** Exact container spec for a sandbox (exported through buildSpec for tests and docs). */
  buildSpec(a: PoolOpArgs["sandbox.ensure"]): ContainerSpec {
    const lim = this.limitsFor(a.instance);
    const proxy = this.cfg.proxyUrl;
    const noProxy = "localhost,127.0.0.1,::1";
    const tmp = `rw,nosuid,nodev,size=${this.cfg.tmpfsMb}m`;
    return {
      Image: this.cfg.image,
      Hostname: `sbx-${a.key}`.slice(0, 63),
      User: "0:0", // the entrypoint (root, no capabilities) prepares the CA bundle; agent commands run via exec as 1000:1000
      WorkingDir: WORKSPACE_DIR,
      Env: [
        "ROLE=workspace",
        `HOME=${WORKSPACE_DIR}`,
        `HTTP_PROXY=${proxy}`, `HTTPS_PROXY=${proxy}`, `http_proxy=${proxy}`, `https_proxy=${proxy}`,
        `NO_PROXY=${noProxy}`, `no_proxy=${noProxy}`,
        "SSL_CERT_FILE=/run/pool/ca-bundle.crt",
        "REQUESTS_CA_BUNDLE=/run/pool/ca-bundle.crt",
        "CURL_CA_BUNDLE=/run/pool/ca-bundle.crt",
        "GIT_SSL_CAINFO=/run/pool/ca-bundle.crt",
        "PIP_CERT=/run/pool/ca-bundle.crt",
        "NODE_EXTRA_CA_CERTS=/etc/pool-ca/ca.crt",
      ],
      Labels: this.labels(a),
      HostConfig: {
        NetworkMode: this.cfg.sandboxNetwork,
        Binds: [`${volumeName(a.key)}:${WORKSPACE_DIR}`, `${this.cfg.caVolume}:/etc/pool-ca:ro`],
        ReadonlyRootfs: true,
        Tmpfs: {
          "/tmp": `${tmp},mode=1777`,
          "/var/tmp": `${tmp},mode=1777`,
          "/run": "rw,nosuid,nodev,size=16m,mode=0755",
        },
        CapDrop: ["ALL"],
        CapAdd: [],
        SecurityOpt: ["no-new-privileges:true"],
        Privileged: false,
        Init: true,
        Memory: lim.memoryMb * 1024 * 1024,
        MemorySwap: lim.memoryMb * 1024 * 1024,
        NanoCpus: Math.round(lim.cpus * 1e9),
        PidsLimit: lim.pids,
        RestartPolicy: { Name: "no" },
        LogConfig: { Type: "json-file", Config: { "max-size": "10m", "max-file": "2" } },
        ...(this.cfg.runtime ? { Runtime: this.cfg.runtime } : {}),
      },
    };
  }

  // ---------- exec primitives ----------

  private execCollect(
    key: string,
    spec: ExecSpec,
    opts: { capBytes?: number; signal?: AbortSignal } = {},
  ): Promise<{ stdout: Buffer; stderr: Buffer; exitCode: number }> {
    return this.execIn(containerName(key), spec, opts);
  }

  private async execIn(
    container: string,
    spec: ExecSpec,
    opts: { capBytes?: number; signal?: AbortSignal } = {},
  ): Promise<{ stdout: Buffer; stderr: Buffer; exitCode: number }> {
    const id = await this.docker.createExec(container, spec);
    const res = await this.docker.startExec(id, opts.signal);
    const cap = opts.capBytes ?? POOL_OUTPUT_CAP_BYTES;
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let ol = 0;
    let el = 0;
    for await (const f of demuxDocker(res.stream)) {
      if (f.stream === "stdout") {
        if (ol < cap) out.push(f.data.subarray(0, cap - ol));
        ol += f.data.length;
      } else {
        if (el < cap) err.push(f.data.subarray(0, cap - el));
        el += f.data.length;
      }
    }
    return { stdout: Buffer.concat(out), stderr: Buffer.concat(err), exitCode: await this.exitCodeOf(id) };
  }

  private async exitCodeOf(execId: string): Promise<number> {
    for (let i = 0; i < 50; i++) {
      try {
        const r = await this.docker.inspectExec(execId);
        if (!r.Running) return r.ExitCode ?? -1;
      } catch {
        return 137; // container gone (stopped/destroyed while running)
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    return -1;
  }

  private poolFs(key: string, args: string[], user: string = AGENT_USER, opts: { capBytes?: number; signal?: AbortSignal } = {}) {
    return this.execCollect(key, { Cmd: [POOL_FS, ...args], User: user, WorkingDir: WORKSPACE_DIR }, opts);
  }

  // ---------- lifecycle ----------

  private async countStartingSlot(key: string): Promise<void> {
    await this.capLock.run("capacity", async () => {
      if (this.running.has(key) || this.reserved.has(key)) return;
      if (this.running.size + this.browsers.running.size + this.mcps.running.size + this.reserved.size >= this.cfg.maxSandboxes) {
        throw new DriverError("pool_capacity", `pool is at capacity (${this.cfg.maxSandboxes} sandboxes)`);
      }
      this.reserved.add(key);
    });
  }

  /** Capacity slot of a browser start. Workspace and browser keys share one namespace of capacity, not of identity. */
  private async reserveSlot(slot: string): Promise<void> {
    await this.capLock.run("capacity", async () => {
      if (this.reserved.has(slot)) return;
      if (this.running.size + this.browsers.running.size + this.mcps.running.size + this.reserved.size >= this.cfg.maxSandboxes) {
        throw new DriverError("pool_capacity", `pool is at capacity (${this.cfg.maxSandboxes} sandboxes)`);
      }
      this.reserved.add(slot);
    });
  }

  private async ensure(a: PoolOpArgs["sandbox.ensure"]): Promise<PoolOpResult["sandbox.ensure"]> {
    assertWorkspace(a.resource);
    assertKey(a.key);
    if (a.launch !== undefined) invalid("launch is only valid for mcp sandboxes");
    if (a.persistence !== "none" && a.persistence !== "pool-volume") invalid("persistence must be none or pool-volume");
    if (!Number.isInteger(a.inactivityMs) || a.inactivityMs < MIN_INACTIVITY_MS || a.inactivityMs > MAX_INACTIVITY_MS) {
      invalid(`inactivityMs must be an integer between ${MIN_INACTIVITY_MS} and ${MAX_INACTIVITY_MS}`);
    }
    this.limitsFor(a.instance); // unknown instance fails before anything is created
    this.limitsFor(a.instance); // unknown instance fails before anything is created
    return this.lock.run(a.key, async () => {
      const t0 = this.now();
      const cn = containerName(a.key);
      const existing = await this.docker.inspectContainer(cn);
      if (existing?.State.Running) {
        this.adopt(a.key, existing, { persistence: a.persistence, inactivityMs: a.inactivityMs });
        this.touch(a.key);
        await this.syncRegistry();
        return { restored: "warm", startMs: 0, readyMs: this.now() - t0 };
      }
      // A stopped container is always recreated: it picks up the current image and limits, the volume keeps the data.
      if (existing) await this.docker.removeContainer(cn);
      let volumeExisted = (await this.docker.inspectVolume(volumeName(a.key))) !== null;
      if (a.persistence === "none" && volumeExisted) {
        // "none" never restores: drop leftovers and start clean
        await this.docker.removeVolume(volumeName(a.key));
        volumeExisted = false;
        this.fences.drop(a.key);
        this.lastAttach.delete(a.key);
      }
      await this.countStartingSlot(a.key);
      try {
        if (!volumeExisted) {
          await this.docker.createVolume(volumeName(a.key), {
            [`${L}pool`]: this.cfg.poolId,
            [`${L}resource`]: a.resource,
            [`${L}key`]: a.key,
            [`${L}persistence`]: a.persistence,
          });
        }
        await this.docker.createContainer(cn, this.buildSpec(a));
        const tStart = this.now();
        try {
          await this.docker.startContainer(cn);
        } catch (e) {
          if (volumeExisted) throw new DriverError("restore_failed", `could not start sandbox: ${errMessage(e)}`);
          throw e;
        }
        const startMs = this.now() - tStart;
        await this.waitReady(a.key);
        const info = await this.docker.inspectContainer(cn);
        if (!info) throw new DriverError("internal", "container vanished after start");
        this.adopt(a.key, info, { persistence: a.persistence, inactivityMs: a.inactivityMs });
        await this.persistAttachments(a.key).catch((e) => this.log.warn("attachment mirror failed", { error: errMessage(e) }));
        await this.syncRegistry();
        return { restored: volumeExisted ? "volume" : "fresh", startMs, readyMs: this.now() - t0 };
      } finally {
        this.reserved.delete(a.key);
      }
    });
  }

  private adopt(key: string, info: ContainerInfo, a: { persistence: "none" | "pool-volume"; inactivityMs: number }): void {
    const ip = info.NetworkSettings.Networks[this.cfg.sandboxNetwork]?.IPAddress;
    if (ip) this.ips.set(key, ip);
    this.activity.set(key, { lastAt: this.now(), inactivityMs: a.inactivityMs, persistence: a.persistence });
    this.markRunning(key, true);
  }

  private async waitReady(key: string): Promise<void> {
    let last: unknown;
    for (let i = 0; i < 100; i++) {
      try {
        const r = await this.execCollect(key, { Cmd: ["true"], User: AGENT_USER });
        if (r.exitCode === 0) return;
      } catch (e) {
        last = e;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new DriverError("internal", `sandbox did not become ready: ${errMessage(last)}`);
  }

  private async attach(a: PoolOpArgs["sandbox.attach"]): Promise<Record<string, never>> {
    assertWorkspace(a.resource);
    this.requireRunning(a.key);
    this.checkSession(a.sessionId, a.epoch);
    return this.lock.run(a.key, async () => {
      const r = this.fences.attach(a.key, a.sessionId, a.epoch);
      if (r.stale) return {};
      if (r.superseded !== undefined) await this.killTagged(a.key, `${a.sessionId}:${r.superseded}`, 9);
      this.lastAttach.set(a.key, { sessionId: a.sessionId, epoch: a.epoch });
      await this.persistAttachments(a.key).catch((e) => this.log.warn("attachment mirror failed", { error: errMessage(e) }));
      this.touch(a.key);
      await this.syncRegistry();
      return {};
    });
  }

  private async detach(a: PoolOpArgs["sandbox.detach"]): Promise<PoolOpResult["sandbox.detach"]> {
    assertWorkspace(a.resource);
    assertKey(a.key);
    this.checkSession(a.sessionId, a.epoch);
    return this.lock.run(a.key, async () => {
      const r = this.fences.detach(a.key, a.sessionId, a.epoch);
      if (!r.detached) return { detached: false, stale: r.stale, killed: 0 };
      const killed = this.running.has(a.key) ? await this.killTagged(a.key, `${a.sessionId}:${a.epoch}`, 9) : 0;
      const last = this.lastAttach.get(a.key);
      if (last?.sessionId === a.sessionId) {
        const rest = this.fences.list(a.key).at(-1);
        if (rest) this.lastAttach.set(a.key, rest);
        else this.lastAttach.delete(a.key);
      }
      if (this.running.has(a.key)) {
        await this.persistAttachments(a.key).catch((e) => this.log.warn("attachment mirror failed", { error: errMessage(e) }));
        await this.syncRegistry();
      }
      return { detached: true, stale: false, killed };
    });
  }

  private checkSession(sessionId: unknown, epoch: unknown): void {
    if (typeof sessionId !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(sessionId)) invalid("invalid sessionId");
    if (typeof epoch !== "number" || !Number.isInteger(epoch) || epoch < 0) invalid("invalid epoch");
  }

  private async stopSandbox(a: PoolOpArgs["sandbox.stop"]): Promise<PoolOpResult["sandbox.stop"]> {
    assertWorkspace(a.resource);
    assertKey(a.key);
    return this.lock.run(a.key, () => this.stopLocked(a.key));
  }

  private async stopLocked(key: string): Promise<{ stopped: boolean }> {
    const stopped = await this.docker.stopContainer(containerName(key), this.cfg.stopTimeoutSeconds);
    this.markRunning(key, false);
    this.endJobsOf(key);
    await this.syncRegistry();
    return { stopped };
  }

  private async destroy(a: PoolOpArgs["sandbox.destroy"]): Promise<Record<string, never>> {
    assertWorkspace(a.resource);
    assertKey(a.key);
    await this.lock.run(a.key, () => this.destroyLocked(a.key));
    return {};
  }

  private async destroyLocked(key: string): Promise<void> {
    const info = await this.docker.inspectContainer(containerName(key));
    const vol = await this.docker.inspectVolume(volumeName(key));
    const persistence = info?.Config.Labels[`${L}persistence`] ?? vol?.Labels?.[`${L}persistence`] ?? this.activity.get(key)?.persistence;
    await this.docker.removeContainer(containerName(key));
    this.forget(key);
    if (persistence === "none") await this.docker.removeVolume(volumeName(key));
    await this.syncRegistry();
  }

  private forget(key: string): void {
    this.markRunning(key, false);
    this.fences.drop(key);
    this.lastAttach.delete(key);
    this.endJobsOf(key);
  }

  private async deleteVolume(a: PoolOpArgs["volume.delete"]): Promise<PoolOpResult["volume.delete"]> {
    assertWorkspace(a.resource);
    assertKey(a.key);
    return this.lock.run(a.key, async () => {
      const hadContainer = await this.docker.removeContainer(containerName(a.key));
      this.forget(a.key);
      const hadVolume = await this.docker.removeVolume(volumeName(a.key));
      await this.syncRegistry();
      return { deleted: hadVolume || hadContainer };
    });
  }

  // ---------- processes ----------

  private async spawn(a: PoolOpArgs["process.spawn"]): Promise<PoolOpResult["process.spawn"]> {
    this.requireRunning(a.key);
    if (!Array.isArray(a.argv) || a.argv.length === 0 || a.argv.length > 4096 || !a.argv.every((s) => typeof s === "string" && !s.includes("\0"))) {
      invalid("argv must be a non-empty array of strings");
    }
    if (a.cwd !== undefined) assertPath(a.cwd);
    const user = a.user ?? AGENT_USER;
    if (!/^\d+(:\d+)?$/.test(user)) invalid("user must be a numeric uid or uid:gid");
    if (a.timeoutSeconds !== undefined && (!Number.isInteger(a.timeoutSeconds) || a.timeoutSeconds < 1 || a.timeoutSeconds > 86400)) invalid("invalid timeoutSeconds");
    const env: string[] = [];
    for (const [k, v] of Object.entries(a.env ?? {})) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) || typeof v !== "string" || v.includes("\0")) invalid("invalid env");
      if (k.startsWith("POOL_JOB_")) invalid("env names starting with POOL_JOB_ are reserved");
      env.push(`${k}=${v}`);
    }
    if (a.context) this.checkSession(a.context.sessionId, a.context.epoch);
    if (!this.fences.allows(a.key, a.context)) throw new DriverError("stale_epoch", "execution epoch is not the attached epoch");

    const id = `p_${randomBytes(12).toString("hex")}`;
    env.push(`POOL_JOB_ID=${id}`);
    if (a.context) env.push(`POOL_JOB_TAG=${a.context.sessionId}:${a.context.epoch}`);
    const cmd = a.timeoutSeconds ? ["timeout", "-k", "5", String(a.timeoutSeconds), ...a.argv] : a.argv;
    const execId = await this.docker.createExec(containerName(a.key), { Cmd: cmd, User: user, WorkingDir: a.cwd ?? WORKSPACE_DIR, Env: env });
    const res = await this.docker.startExec(execId);
    const job: Job = { id, key: a.key, user, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), exitCode: null, finished: false, finishedAt: 0, done: Promise.resolve() };
    this.jobs.set(id, job);
    this.runningJobs.set(a.key, (this.runningJobs.get(a.key) ?? 0) + 1);
    let users = this.jobUsers.get(a.key);
    if (!users) this.jobUsers.set(a.key, (users = new Set()));
    users.add(user);
    job.done = (async () => {
      const out: Buffer[] = [];
      const err: Buffer[] = [];
      let ol = 0;
      let el = 0;
      try {
        for await (const f of demuxDocker(res.stream)) {
          if (f.stream === "stdout") {
            if (ol < POOL_OUTPUT_CAP_BYTES) out.push(f.data.subarray(0, POOL_OUTPUT_CAP_BYTES - ol));
            ol += f.data.length;
          } else {
            if (el < POOL_OUTPUT_CAP_BYTES) err.push(f.data.subarray(0, POOL_OUTPUT_CAP_BYTES - el));
            el += f.data.length;
          }
        }
      } catch {
        /* stream torn down: container stopped */
      }
      job.stdout = Buffer.concat(out);
      job.stderr = Buffer.concat(err);
      job.exitCode = await this.exitCodeOf(execId);
      job.finished = true;
      job.finishedAt = this.now();
      this.runningJobs.set(a.key, Math.max(0, (this.runningJobs.get(a.key) ?? 1) - 1));
      this.touch(a.key);
    })();
    this.touch(a.key);
    return { processId: id };
  }

  private async wait(a: PoolOpArgs["process.wait"], signal: AbortSignal): Promise<PoolOpResult["process.wait"]> {
    assertKey(a.key);
    const job = typeof a.processId === "string" ? this.jobs.get(a.processId) : undefined;
    if (!job || job.key !== a.key) throw new DriverError("sandbox_not_found", "unknown process");
    await new Promise<void>((resolve, reject) => {
      if (signal.aborted) return reject(new DriverError("cancelled", "cancelled"));
      const onAbort = () => reject(new DriverError("cancelled", "cancelled"));
      signal.addEventListener("abort", onAbort, { once: true });
      job.done.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
    });
    this.touch(a.key);
    return { stdout: job.stdout.toString("utf8"), stderr: job.stderr.toString("utf8"), exitCode: job.exitCode ?? -1 };
  }

  private async kill(a: PoolOpArgs["process.kill"]): Promise<Record<string, never>> {
    assertKey(a.key);
    const job = typeof a.processId === "string" ? this.jobs.get(a.processId) : undefined;
    if (!job || job.key !== a.key || job.finished || !this.running.has(a.key)) return {};
    const sig = a.signal ?? 15;
    if (!Number.isInteger(sig) || sig < 1 || sig > 64) invalid("invalid signal");
    await this.killEnv(a.key, `POOL_JOB_ID=${job.id}`, sig, [job.user]);
    return {};
  }

  /** Signals every process whose environment carries `want` (children inherit it). Returns distinct job ids hit. */
  private async killEnv(key: string, want: string, sig: number, users: string[]): Promise<Set<string>> {
    const hit = new Set<string>();
    for (const user of users) {
      const r = await this.poolFs(key, ["kill-env", want, String(sig)], user, { capBytes: 64 * 1024 });
      for (const line of r.stdout.toString("utf8").split("\n")) if (line.trim()) hit.add(line.trim());
    }
    return hit;
  }

  private async killTagged(key: string, tag: string, sig: number): Promise<number> {
    const users = [...(this.jobUsers.get(key) ?? [AGENT_USER])];
    try {
      const hit = await this.killEnv(key, `POOL_JOB_TAG=${tag}`, sig, users);
      return hit.size;
    } catch (e) {
      this.log.warn("tagged kill failed", { key, error: errMessage(e) });
      return 0;
    }
  }

  private endJobsOf(key: string): void {
    this.runningJobs.delete(key);
    this.jobUsers.delete(key);
  }

  // ---------- files (all as the agent user so permissions apply) ----------

  private async fsCall(key: string, args: string[], opts: { capBytes?: number } = {}): Promise<Buffer> {
    const r = await this.poolFs(key, args, AGENT_USER, opts);
    this.touch(key);
    if (r.exitCode === 0) return r.stdout;
    if (r.exitCode === 66) invalid("no such file or directory");
    if (r.exitCode === 75) invalid(`file exceeds the ${FILE_CAP} byte cap`);
    invalid(`file operation failed: ${r.stderr.toString("utf8").trim().slice(0, 200) || `exit ${r.exitCode}`}`);
  }

  private async readFile(a: PoolOpArgs["files.read"]): Promise<PoolOpResult["files.read"]> {
    this.requireRunning(a.key);
    assertPath(a.path);
    const out = await this.fsCall(a.key, ["read", a.path], { capBytes: FILE_CAP + 1 });
    if (out.length > FILE_CAP) invalid(`file exceeds the ${FILE_CAP} byte cap`);
    return { base64: out.toString("base64") };
  }

  private async writeFile(a: PoolOpArgs["files.write"]): Promise<Record<string, never>> {
    this.requireRunning(a.key);
    assertPath(a.path);
    if (typeof a.base64 !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(a.base64)) invalid("base64 must be standard base64");
    if (Buffer.from(a.base64, "base64").length > FILE_CAP) invalid(`file exceeds the ${FILE_CAP} byte cap`);
    await this.fsCall(a.key, ["write", a.path, a.base64]);
    return {};
  }

  private async listFiles(a: PoolOpArgs["files.list"]): Promise<PoolOpResult["files.list"]> {
    this.requireRunning(a.key);
    assertPath(a.path);
    const out = await this.fsCall(a.key, ["list", a.path], { capBytes: 1024 * 1024 });
    return { entries: out.toString("utf8").split("\n").filter(Boolean) };
  }

  private async fileInfo(a: PoolOpArgs["files.info"]): Promise<PoolOpResult["files.info"]> {
    this.requireRunning(a.key);
    assertPath(a.path);
    const out = await this.fsCall(a.key, ["info", a.path]);
    return { path: a.path, size: Number(out.toString("utf8").trim()) };
  }

  private async streamFile(a: PoolOpArgs["files.stream"], signal: AbortSignal): Promise<OpOutput> {
    this.requireRunning(a.key);
    assertPath(a.path);
    await this.fsCall(a.key, ["info", a.path]); // existence check before the response frame
    const execId = await this.docker.createExec(containerName(a.key), { Cmd: [POOL_FS, "cat", a.path], User: AGENT_USER, WorkingDir: WORKSPACE_DIR });
    const res = await this.docker.startExec(execId, signal);
    const self = this;
    const key = a.key;
    async function* body(): AsyncGenerator<Uint8Array> {
      try {
        for await (const f of demuxDocker(res.stream)) {
          self.touch(key);
          if (f.stream === "stdout") yield f.data;
        }
      } finally {
        res.abort();
      }
      const code = await self.exitCodeOf(execId);
      if (code !== 0 && !signal.aborted) throw new DriverError("internal", `stream failed with exit ${code}`);
    }
    return { result: {}, body: body() };
  }

  // ---------- ports ----------

  private async portFetch(a: PoolOpArgs["port.fetch"], signal: AbortSignal): Promise<OpOutput> {
    this.requireRunning(a.key);
    if (!Number.isInteger(a.port) || a.port < 1 || a.port > 65535) invalid("invalid port");
    if (typeof a.method !== "string" || !/^[A-Z]{3,10}$/.test(a.method)) invalid("invalid method");
    if (typeof a.path !== "string" || !a.path.startsWith("/") || /[\s\0]/.test(a.path)) invalid("invalid path");
    if (!Array.isArray(a.headers) || !a.headers.every((h) => Array.isArray(h) && h.length === 2 && typeof h[0] === "string" && typeof h[1] === "string")) invalid("invalid headers");
    const ip = this.ips.get(a.key);
    if (!ip) throw new DriverError("sandbox_not_found", "sandbox has no network address");
    const skip = new Set(["connection", "keep-alive", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "content-length"]);
    const headers: Array<[string, string]> = a.headers.filter(([k]) => !skip.has(k.toLowerCase()));
    if (!headers.some(([k]) => k.toLowerCase() === "host")) headers.push(["host", `localhost:${a.port}`]);
    // body: base64 (same encoding as files.write); the contract does not state it explicitly
    const body = a.body !== undefined ? Buffer.from(a.body, "base64") : undefined;
    this.touch(a.key);
    const res = await new Promise<http.IncomingMessage>((resolve, reject) => {
      const req = http.request({ host: ip, port: a.port, method: a.method, path: a.path, headers: Object.fromEntries(headers), agent: false, signal }, resolve);
      req.on("error", (e) => reject(signal.aborted ? new DriverError("cancelled", "cancelled") : new DriverError("internal", `port ${a.port} unreachable: ${e.message}`)));
      req.end(body);
    });
    const outHeaders: Array<[string, string]> = [];
    for (let i = 0; i < res.rawHeaders.length; i += 2) outHeaders.push([res.rawHeaders[i]!, res.rawHeaders[i + 1]!]);
    const self = this;
    const key = a.key;
    async function* stream(): AsyncGenerator<Uint8Array> {
      try {
        for await (const c of res) {
          self.touch(key);
          yield c as Buffer;
        }
      } finally {
        res.destroy();
      }
    }
    return { result: { status: res.statusCode ?? 502, headers: outHeaders }, body: stream() };
  }

  // ---------- reconcile, idle, registry ----------

  private async persistAttachments(key: string): Promise<void> {
    const body = Buffer.from(JSON.stringify(this.fences.list(key))).toString("base64");
    const r = await this.poolFs(key, ["write", ATTACHMENTS_FILE, body], "0:0");
    if (r.exitCode !== 0) throw new Error(`mirror write failed: exit ${r.exitCode}`);
  }

  private async loadAttachments(key: string): Promise<Attachment[]> {
    try {
      const r = await this.poolFs(key, ["cat", ATTACHMENTS_FILE], "0:0");
      if (r.exitCode !== 0) return [];
      const list = JSON.parse(r.stdout.toString("utf8"));
      return Array.isArray(list) ? list.filter((x) => typeof x?.sessionId === "string" && Number.isInteger(x?.epoch)) : [];
    } catch {
      return [];
    }
  }

  /** Rebuild the in-memory view from Docker. Safe to run repeatedly. */
  async reconcile(): Promise<void> {
    const items = await this.docker.listContainers([`${L}pool=${this.cfg.poolId}`], true);
    const seen = new Set<string>();
    const seenBrowsers = new Set<string>();
    const seenMcps = new Set<string>();
    for (const c of items) {
      const key = c.Labels[`${L}key`];
      if (key && RESOURCE_KEY_RE.test(key) && c.Labels[`${L}resource`] === "mcp") {
        await this.mcps.reconcileOne(c, key, seenMcps);
        continue;
      }
      if (key && RESOURCE_KEY_RE.test(key) && c.Labels[`${L}resource`] === "browser") {
        await this.browsers.reconcileOne(c, key, seenBrowsers);
        continue;
      }
      if (!key || !RESOURCE_KEY_RE.test(key) || c.Labels[`${L}resource`] !== "workspace") continue;
      const persistence = c.Labels[`${L}persistence`] === "none" ? "none" : "pool-volume";
      if (c.State !== "running") {
        if (persistence === "none") {
          // an orphaned throw-away sandbox: nothing to restore, reclaim it
          await this.docker.removeContainer(c.Id).catch(() => undefined);
          await this.docker.removeVolume(volumeName(key)).catch(() => undefined);
        }
        continue;
      }
      seen.add(key);
      const info = await this.docker.inspectContainer(c.Id);
      if (!info) continue;
      const inactivityMs = Number(c.Labels[`${L}inactivity-ms`]) || 10 * 60_000;
      const wasKnown = this.running.has(key);
      if (wasKnown) {
        const ip = info.NetworkSettings.Networks[this.cfg.sandboxNetwork]?.IPAddress;
        if (ip) this.ips.set(key, ip);
      } else {
        this.adopt(key, info, { persistence, inactivityMs });
        const att = await this.loadAttachments(key);
        this.fences.load(key, att);
        const last = att.at(-1);
        if (last) this.lastAttach.set(key, last);
        this.log.info("reconciled sandbox", { key, attachments: att.length });
      }
    }
    for (const key of [...this.running]) if (!seen.has(key) && !this.reserved.has(key)) this.markRunning(key, false);
    this.browsers.finishReconcile(seenBrowsers, (slot) => this.reserved.has(slot));
    this.mcps.finishReconcile(seenMcps, (slot) => this.reserved.has(slot));
    await this.syncRegistry();
  }

  /** Idle stop, refresh, job GC and registry resync. Called by the timer; directly callable in tests. */
  async sweep(): Promise<void> {
    await this.reconcile();
    const now = this.now();
    for (const [id, j] of this.jobs) if (j.finished && now - j.finishedAt > JOB_RETENTION_MS) this.jobs.delete(id);
    for (const [key, act] of [...this.activity]) {
      if ((this.runningJobs.get(key) ?? 0) > 0) {
        act.lastAt = now; // tracked running jobs extend idle
        continue;
      }
      if (now - act.lastAt < act.inactivityMs) continue;
      await this.lock.run(key, async () => {
        const cur = this.activity.get(key);
        if (!cur || (this.runningJobs.get(key) ?? 0) > 0 || this.now() - cur.lastAt < cur.inactivityMs) return;
        this.log.info("idle", { key, persistence: cur.persistence });
        if (cur.persistence === "none") await this.destroyLocked(key);
        else await this.stopLocked(key);
      });
    }
    await this.browsers.sweep();
    await this.mcps.sweep();
  }

  private async syncRegistry(): Promise<void> {
    const entries: RegistrySyncEntry[] = [];
    for (const key of this.running) {
      const ip = this.ips.get(key);
      if (!ip) continue;
      const att = this.lastAttach.get(key);
      entries.push({ ip, resource: "workspace", key, ...(att ? { sessionId: att.sessionId, epoch: att.epoch } : {}) });
    }
    entries.push(...this.browsers.entries());
    entries.push(...this.mcps.entries());
    entries.sort((a, b) => a.ip.localeCompare(b.ip));
    try {
      await this.deps.registry.sync(entries);
    } catch (e) {
      this.log.warn("egress registry sync failed", { error: errMessage(e) });
    }
  }
}
