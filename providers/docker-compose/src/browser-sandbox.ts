/**
 * Browser sandboxes of the Docker driver: one `ROLE=browser` container per browser key, running
 * the action service from images/browser (`POST /v1` on a private port, protocol v1).
 *
 * What the connector adds on top of the workspace lifecycle (all of it is customer side; the platform only ever sends
 * `sandbox.*` ops and `port.fetch { resource: "browser" }`):
 *   - the per-launch SERVICE CREDENTIAL: generated here, handed to the container environment, removed from the
 *     service's own environment by the service before Chromium starts, and attached by the orchestrator to every relayed
 *     request. The platform never sees it, and a request that carries a credential of its own is overwritten;
 *   - the tunnel only relays `POST /v1`: the profile archive/restore endpoints of the service are not reachable, so a
 *     persistent profile never leaves the volume `br-<key>`;
 *   - save = idle stop: before a persistent browser is stopped (idle or explicit), the orchestrator asks the service to
 *     freeze the profile (`profile_freeze` closes the Chromium context so the profile is flushed) and keeps the open web
 *     tabs in the volume, which the next `session_create` reopens;
 *   - hardening like the workspace (read-only rootfs, cap-drop ALL, no-new-privileges, network `sandbox` only, pids/memory
 *     limits) plus the ONE relaxation Chromium's own sandbox needs: a seccomp profile that allows user namespaces
 *     (`seccompProfile`, see README "Browser sandboxes").
 */
import { randomBytes } from "node:crypto";
import http from "node:http";
import {
  POOL_BROWSER_MAX_REQUEST_BYTES,
  RESOURCE_KEY_RE,
  type PoolOpArgs,
  type PoolOpResult,
} from "@botpods-dev/sandbox-pool-protocol";
import { DriverError, type OpOutput } from "@botpods-dev/sandbox-pool-agent";
import { FenceTable } from "@botpods-dev/sandbox-pool-agent";
import type { Logger } from "@botpods-dev/sandbox-pool-agent";
import { KeyedLock, errMessage } from "@botpods-dev/sandbox-pool-agent";
import { resolveInstance, type DriverConfig, type InstanceLimits } from "./config";
import type { ContainerInfo, ContainerListItem, ContainerSpec, DockerClient } from "./docker-api";

export const BROWSER_USER = "1000:1000";
export const BROWSER_PROFILE_DIR = "/profile";
export const BROWSER_TABS_FILE = "/profile/.pool-tabs.json";
export const BROWSER_SERVICE_PATH = "/v1";
/** Size class of a browser sandbox when the platform names none. */
const MAX_TABS = 20;
const MAX_TAB_URL = 2048;
const FREEZE_TIMEOUT_MS = 20_000;
const READY_ATTEMPTS = 240;
const READY_INTERVAL_MS = 250;
const TOKEN_ENV = "BROWSER_SERVICE_TOKEN";
/** Ops that are liveness or listing, never browser activity (they do not extend the idle window). */
const NON_ACTION_OPS = new Set(["ping", "session_list", "profile_freeze", "tabs"]);
const L = "sandbox-pool.";

export const browserContainerName = (key: string) => `sbx-br-${key}`;
export const browserVolumeName = (key: string) => `br-${key}`;
export const browserSlot = (key: string) => `br:${key}`;

/** What the browser part needs from the driver (capacity accounting, registry resync, change notification). */
export interface BrowserHost {
  docker: DockerClient;
  cfg: DriverConfig;
  log: Logger;
  now(): number;
  lock: KeyedLock;
  reserveSlot(slot: string): Promise<void>;
  releaseSlot(slot: string): void;
  syncRegistry(): Promise<void>;
  changed(): void;
  fsExec(container: string, cmd: string[], user: string): Promise<{ stdout: Buffer; exitCode: number }>;
}

interface Activity {
  lastAt: number;
  inactivityMs: number;
  persistence: "none" | "pool-volume";
}

function invalid(msg: string): never {
  throw new DriverError("invalid_args", msg);
}
function assertKey(key: unknown): asserts key is string {
  if (typeof key !== "string" || !RESOURCE_KEY_RE.test(key)) invalid("key must match ^[a-z0-9-]{1,64}$");
}

export class BrowserSandboxes {
  readonly running = new Set<string>();
  private ips = new Map<string, string>();
  private activity = new Map<string, Activity>();
  private tokens = new Map<string, string>();
  private fences = new FenceTable();
  private lastAttach = new Map<string, { sessionId: string; epoch: number }>();

  constructor(private h: BrowserHost) {}

  get port(): number {
    return this.h.cfg.browserServicePort ?? 3000;
  }

  entries(): Array<{ ip: string; resource: "browser"; key: string; sessionId?: string; epoch?: number }> {
    const out: Array<{ ip: string; resource: "browser"; key: string; sessionId?: string; epoch?: number }> = [];
    for (const key of this.running) {
      const ip = this.ips.get(key);
      if (!ip) continue;
      const att = this.lastAttach.get(key);
      out.push({ ip, resource: "browser", key, ...(att ? { sessionId: att.sessionId, epoch: att.epoch } : {}) });
    }
    return out;
  }

  // ---------- spec ----------

  private limitsFor(instance?: string): InstanceLimits {
    return resolveInstance(this.h.cfg, instance, this.h.cfg.defaultBrowserInstance);
  }

  /** Exact container spec for a browser sandbox (exported through the driver for tests and docs). */
  buildSpec(a: PoolOpArgs["sandbox.ensure"], token: string): ContainerSpec {
    const cfg = this.h.cfg;
    const lim = this.limitsFor(a.instance);
    const tmp = (extra = "") => `rw,nosuid,nodev,size=${cfg.tmpfsMb}m,uid=1000,gid=1000${extra}`;
    const small = "rw,nosuid,nodev,noexec,size=1m,uid=1000,gid=1000,mode=0755";
    return {
      Image: cfg.browserImage!,
      Hostname: `sbx-${a.key}`.slice(0, 63),
      // Straight to the unprivileged user: with every capability dropped a root entrypoint could not switch users anyway.
      User: BROWSER_USER,
      WorkingDir: "/srv/browser",
      Env: [
        "ROLE=browser",
        "HOME=/tmp",
        "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright",
        `${TOKEN_ENV}=${token}`,
        `BROWSER_SERVICE_PORT=${this.port}`,
        `BROWSER_PROFILE_DIR=${BROWSER_PROFILE_DIR}`,
        // Chromium does not read proxy environment variables from the service allowlist; the entrypoint turns this into a
        // managed browser policy (fixed proxy = the pool egress).
        `POOL_PROXY_SERVER=${proxyHostPort(cfg.proxyUrl)}`,
      ],
      Labels: {
        [`${L}pool`]: cfg.poolId,
        [`${L}resource`]: "browser",
        [`${L}key`]: a.key,
        [`${L}session`]: "",
        [`${L}epoch`]: "",
        [`${L}persistence`]: a.persistence,
        [`${L}inactivity-ms`]: String(a.inactivityMs),
      },
      HostConfig: {
        NetworkMode: cfg.sandboxNetwork,
        Binds: [`${browserVolumeName(a.key)}:${BROWSER_PROFILE_DIR}`, `${cfg.caVolume}:/etc/pool-ca:ro`],
        ReadonlyRootfs: true,
        Tmpfs: {
          "/tmp": tmp(",mode=1777"),
          "/var/tmp": tmp(",mode=1777"),
          "/run": "rw,nosuid,nodev,size=16m,uid=1000,gid=1000,mode=0755",
          // The service trusts the interception CA from this path and Chromium reads managed policy from these paths;
          // both are written by the entrypoint at start, so the rootfs stays read-only.
          "/etc/browser-ca": small,
          "/etc/chromium/policies/managed": small,
          "/etc/opt/chrome/policies/managed": small,
          "/etc/opt/chrome_for_testing/policies/managed": small,
        },
        CapDrop: ["ALL"],
        CapAdd: [],
        SecurityOpt: ["no-new-privileges:true", `seccomp=${cfg.browserSeccomp ?? "unconfined"}`],
        Privileged: false,
        Init: true,
        Memory: lim.memoryMb * 1024 * 1024,
        MemorySwap: lim.memoryMb * 1024 * 1024,
        NanoCpus: Math.round(lim.cpus * 1e9),
        PidsLimit: Math.max(lim.pids, 512),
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
    }
    if (had !== on) this.h.changed();
  }

  private adopt(key: string, info: ContainerInfo, a: Activity, token: string): void {
    const ip = info.NetworkSettings.Networks[this.h.cfg.sandboxNetwork]?.IPAddress;
    if (ip) this.ips.set(key, ip);
    this.tokens.set(key, token);
    this.activity.set(key, a);
    this.markRunning(key, true);
  }

  private requireRunning(key: unknown): asserts key is string {
    assertKey(key);
    if (!this.running.has(key)) throw new DriverError("sandbox_not_found", `no running browser ${key}`);
  }

  private static tokenOf(info: ContainerInfo): string | null {
    const raw = info.Config.Env?.find((e) => e.startsWith(`${TOKEN_ENV}=`));
    return raw ? raw.slice(TOKEN_ENV.length + 1) : null;
  }

  async ensure(a: PoolOpArgs["sandbox.ensure"], limits: { min: number; max: number }): Promise<PoolOpResult["sandbox.ensure"]> {
    assertKey(a.key);
    if (a.launch !== undefined) invalid("launch is only valid for mcp sandboxes");
    if (!this.h.cfg.browserImage) invalid("browser resources are not enabled on this pool (set POOL_BROWSER_IMAGE)");
    if (a.persistence !== "none" && a.persistence !== "pool-volume") invalid("persistence must be none or pool-volume");
    if (!Number.isInteger(a.inactivityMs) || a.inactivityMs < limits.min || a.inactivityMs > limits.max) {
      invalid(`inactivityMs must be an integer between ${limits.min} and ${limits.max}`);
    }
    this.limitsFor(a.instance); // unknown instance fails before anything is created
    this.limitsFor(a.instance); // unknown instance fails before anything is created
    const { docker } = this.h;
    return this.h.lock.run(browserSlot(a.key), async () => {
      const t0 = this.h.now();
      const cn = browserContainerName(a.key);
      const vn = browserVolumeName(a.key);
      const existing = await docker.inspectContainer(cn);
      if (existing?.State.Running) {
        const token = BrowserSandboxes.tokenOf(existing);
        if (token) {
          this.adopt(a.key, existing, { lastAt: this.h.now(), inactivityMs: a.inactivityMs, persistence: a.persistence }, token);
          await this.h.syncRegistry();
          return { restored: "warm", startMs: 0, readyMs: this.h.now() - t0 };
        }
      }
      // A stopped (or unusable) container is always recreated: it picks up the current image and limits, the volume keeps the profile.
      if (existing) await docker.removeContainer(cn);
      let volumeExisted = (await docker.inspectVolume(vn)) !== null;
      if (a.persistence === "none" && volumeExisted) {
        await docker.removeVolume(vn);
        volumeExisted = false;
        this.fences.drop(a.key);
        this.lastAttach.delete(a.key);
      }
      await this.h.reserveSlot(browserSlot(a.key));
      try {
        if (!volumeExisted) {
          await docker.createVolume(vn, {
            [`${L}pool`]: this.h.cfg.poolId, [`${L}resource`]: "browser", [`${L}key`]: a.key, [`${L}persistence`]: a.persistence,
          });
        }
        const token = randomBytes(32).toString("hex");
        await docker.createContainer(cn, this.buildSpec(a, token));
        const tStart = this.h.now();
        try {
          await docker.startContainer(cn);
        } catch (e) {
          if (volumeExisted) throw new DriverError("restore_failed", `could not start browser: ${errMessage(e)}`);
          throw e;
        }
        const startMs = this.h.now() - tStart;
        const info = await docker.inspectContainer(cn);
        if (!info) throw new DriverError("internal", "browser container vanished after start");
        this.adopt(a.key, info, { lastAt: this.h.now(), inactivityMs: a.inactivityMs, persistence: a.persistence }, token);
        try {
          await this.waitReady(a.key);
        } catch (e) {
          // Not usable: do not leave a half-started browser holding a slot (the volume, if any, is kept).
          await docker.removeContainer(cn).catch(() => undefined);
          this.markRunning(a.key, false);
          throw e;
        }
        await this.h.syncRegistry();
        return { restored: volumeExisted ? "volume" : "fresh", startMs, readyMs: this.h.now() - t0 };
      } finally {
        this.h.releaseSlot(browserSlot(a.key));
      }
    });
  }

  private async waitReady(key: string): Promise<void> {
    let last: unknown;
    for (let i = 0; i < READY_ATTEMPTS; i++) {
      try {
        const r = await this.service(key, { v: 1, op: "ping" }, 2000);
        if (r.status === 200) return;
        last = new Error(`service status ${r.status}`);
      } catch (e) {
        last = e;
      }
      await new Promise((r) => setTimeout(r, READY_INTERVAL_MS));
    }
    throw new DriverError("internal", `browser service did not become ready: ${errMessage(last)}`);
  }

  async attach(a: PoolOpArgs["sandbox.attach"]): Promise<Record<string, never>> {
    this.requireRunning(a.key);
    checkSession(a.sessionId, a.epoch);
    return this.h.lock.run(browserSlot(a.key), async () => {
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
    return this.h.lock.run(browserSlot(a.key), async () => {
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

  async stop(a: PoolOpArgs["sandbox.stop"]): Promise<PoolOpResult["sandbox.stop"]> {
    assertKey(a.key);
    return this.h.lock.run(browserSlot(a.key), () => this.stopLocked(a.key));
  }

  /** Save = stop: freeze the profile onto the volume first (persistent browsers), then stop the container. */
  private async stopLocked(key: string): Promise<{ stopped: boolean }> {
    if (this.activity.get(key)?.persistence === "pool-volume") await this.freeze(key);
    const stopped = await this.h.docker.stopContainer(browserContainerName(key), this.h.cfg.stopTimeoutSeconds);
    this.markRunning(key, false);
    await this.h.syncRegistry();
    return { stopped };
  }

  async destroy(a: PoolOpArgs["sandbox.destroy"]): Promise<Record<string, never>> {
    assertKey(a.key);
    await this.h.lock.run(browserSlot(a.key), () => this.destroyLocked(a.key));
    return {};
  }

  private async destroyLocked(key: string): Promise<void> {
    const { docker } = this.h;
    const info = await docker.inspectContainer(browserContainerName(key));
    const vol = await docker.inspectVolume(browserVolumeName(key));
    const persistence = info?.Config.Labels[`${L}persistence`] ?? vol?.Labels?.[`${L}persistence`] ?? this.activity.get(key)?.persistence;
    await docker.removeContainer(browserContainerName(key));
    this.forget(key);
    if (persistence === "none") await docker.removeVolume(browserVolumeName(key));
    await this.h.syncRegistry();
  }

  private forget(key: string): void {
    this.markRunning(key, false);
    this.fences.drop(key);
    this.lastAttach.delete(key);
  }

  async deleteVolume(a: PoolOpArgs["volume.delete"]): Promise<PoolOpResult["volume.delete"]> {
    assertKey(a.key);
    return this.h.lock.run(browserSlot(a.key), async () => {
      const hadContainer = await this.h.docker.removeContainer(browserContainerName(a.key));
      this.forget(a.key);
      const hadVolume = await this.h.docker.removeVolume(browserVolumeName(a.key));
      await this.h.syncRegistry();
      return { deleted: hadVolume || hadContainer };
    });
  }

  // ---------- the service (private HTTP on the sandbox network) ----------

  /** One authenticated request to the action service. The credential is added here and nowhere else. */
  private service(key: string, body: unknown, timeoutMs: number, signal?: AbortSignal): Promise<{ status: number; headers: Array<[string, string]>; res: http.IncomingMessage }> {
    const ip = this.ips.get(key);
    const token = this.tokens.get(key);
    if (!ip || !token) return Promise.reject(new DriverError("sandbox_not_found", "browser has no network address"));
    const payload = Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: ip, port: this.port, method: "POST", path: BROWSER_SERVICE_PATH, agent: false, signal,
          headers: { "content-type": "application/json", "content-length": String(payload.length), authorization: `Bearer ${token}` },
        },
        (res) => {
          const headers: Array<[string, string]> = [];
          for (let i = 0; i < res.rawHeaders.length; i += 2) headers.push([res.rawHeaders[i]!, res.rawHeaders[i + 1]!]);
          resolve({ status: res.statusCode ?? 502, headers, res });
        },
      );
      const timer = setTimeout(() => req.destroy(new Error("timeout")), timeoutMs);
      req.on("close", () => clearTimeout(timer));
      req.on("error", (e) => reject(signal?.aborted ? new DriverError("cancelled", "cancelled") : new DriverError("internal", `browser service unreachable: ${e.message}`)));
      req.end(payload);
    });
  }

  private async serviceJson(key: string, body: unknown, timeoutMs: number): Promise<{ status: number; json: any }> {
    const r = await this.service(key, body, timeoutMs);
    const chunks: Buffer[] = [];
    for await (const c of r.res) chunks.push(c as Buffer);
    let json: unknown = null;
    try { json = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* not JSON */ }
    return { status: r.status, json };
  }

  /** The tunnel's browser transport: only `POST /v1` on the service port, body capped at POOL_BROWSER_MAX_REQUEST_BYTES. */
  async portFetch(a: PoolOpArgs["port.fetch"], signal: AbortSignal): Promise<OpOutput> {
    this.requireRunning(a.key);
    if (a.port !== this.port) invalid("browser sandboxes expose only the action service port");
    if (a.method !== "POST" || a.path !== BROWSER_SERVICE_PATH) invalid("browser sandboxes accept only POST /v1");
    if (typeof a.body !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(a.body)) invalid("browser requests need a base64 body");
    const raw = Buffer.from(a.body, "base64");
    if (raw.length === 0 || raw.length > POOL_BROWSER_MAX_REQUEST_BYTES) invalid("browser request body is empty or too large");
    let parsed: any;
    try { parsed = JSON.parse(raw.toString("utf8")); } catch { return invalid("browser request body must be JSON"); }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || typeof parsed.op !== "string") invalid("browser request body must be an object with an op");
    // A restored persistent profile reopens the tabs frozen at the last stop.
    if (parsed.op === "session_create" && parsed.tabs === undefined) {
      const tabs = await this.takeTabs(a.key);
      if (tabs.length > 0) parsed = { ...parsed, tabs };
    }
    if (!NON_ACTION_OPS.has(parsed.op)) this.touch(a.key);
    const r = await this.service(a.key, parsed, 60_000, signal);
    const self = this;
    const key = a.key;
    async function* stream(): AsyncGenerator<Uint8Array> {
      try {
        for await (const c of r.res) {
          if (!NON_ACTION_OPS.has(parsed.op)) self.touch(key);
          yield c as Buffer;
        }
      } finally {
        r.res.destroy();
      }
    }
    // Hop-by-hop headers are dropped; the platform only needs the status and the content type.
    const headers = r.headers.filter(([k]) => k.toLowerCase() === "content-type");
    return { result: { status: r.status, headers }, body: stream() };
  }

  // ---------- profile freeze / tabs ----------

  private async freeze(key: string): Promise<void> {
    try {
      const r = await this.serviceJson(key, { v: 1, op: "profile_freeze" }, FREEZE_TIMEOUT_MS);
      const tabs = r.json?.ok === true && Array.isArray(r.json.tabs) ? sanitizeTabs(r.json.tabs) : null;
      if (tabs) await this.writeTabs(key, tabs);
    } catch (e) {
      // Chromium flushes its profile continuously; losing the freeze costs at most the very latest writes and the tabs.
      this.h.log.warn("profile freeze failed", { key, error: errMessage(e) });
    }
  }

  private async writeTabs(key: string, tabs: string[]): Promise<void> {
    const b64 = Buffer.from(JSON.stringify(tabs)).toString("base64");
    const r = await this.h.fsExec(browserContainerName(key), ["/usr/local/bin/pool-fs", "write", BROWSER_TABS_FILE, b64], BROWSER_USER);
    if (r.exitCode !== 0) throw new Error(`tabs write failed: exit ${r.exitCode}`);
  }

  /** Tabs saved at the last stop, consumed once (so a crash never replays stale tabs). */
  private async takeTabs(key: string): Promise<string[]> {
    try {
      const r = await this.h.fsExec(browserContainerName(key), ["/usr/local/bin/pool-fs", "read", BROWSER_TABS_FILE], BROWSER_USER);
      if (r.exitCode !== 0) return [];
      const tabs = sanitizeTabs(JSON.parse(r.stdout.toString("utf8")));
      if (tabs.length > 0) await this.writeTabs(key, []).catch(() => undefined);
      return tabs;
    } catch {
      return [];
    }
  }

  // ---------- reconcile / idle ----------

  /** One container of this pool with `resource=browser`, from `docker ps`. */
  async reconcileOne(c: ContainerListItem, key: string, seen: Set<string>): Promise<void> {
    const persistence = c.Labels[`${L}persistence`] === "none" ? "none" : "pool-volume";
    if (c.State !== "running") {
      if (persistence === "none") {
        await this.h.docker.removeContainer(c.Id).catch(() => undefined);
        await this.h.docker.removeVolume(browserVolumeName(key)).catch(() => undefined);
      }
      return;
    }
    const info = await this.h.docker.inspectContainer(c.Id);
    if (!info) return;
    seen.add(key);
    const token = BrowserSandboxes.tokenOf(info);
    if (!token) return; // not ours to drive; ensure() recreates it
    if (this.running.has(key)) {
      const ip = info.NetworkSettings.Networks[this.h.cfg.sandboxNetwork]?.IPAddress;
      if (ip) this.ips.set(key, ip);
      return;
    }
    const inactivityMs = Number(c.Labels[`${L}inactivity-ms`]) || 10 * 60_000;
    this.adopt(key, info, { lastAt: this.h.now(), inactivityMs, persistence }, token);
    this.h.log.info("reconciled browser", { key });
  }

  /** Drop browsers Docker no longer reports as running. */
  finishReconcile(seen: Set<string>, reserved: (slot: string) => boolean): void {
    for (const key of [...this.running]) if (!seen.has(key) && !reserved(browserSlot(key))) this.markRunning(key, false);
  }

  async sweep(): Promise<void> {
    const now = this.h.now();
    for (const [key, act] of [...this.activity]) {
      if (now - act.lastAt < act.inactivityMs) continue;
      await this.h.lock.run(browserSlot(key), async () => {
        const cur = this.activity.get(key);
        if (!cur || this.h.now() - cur.lastAt < cur.inactivityMs) return;
        this.h.log.info("idle", { key, persistence: cur.persistence, resource: "browser" });
        if (cur.persistence === "none") await this.destroyLocked(key);
        else await this.stopLocked(key);
      });
    }
  }
}

function checkSession(sessionId: unknown, epoch: unknown): void {
  if (typeof sessionId !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(sessionId)) invalid("invalid sessionId");
  if (typeof epoch !== "number" || !Number.isInteger(epoch) || epoch < 0) invalid("invalid epoch");
}

/** Web URLs only, bounded; anything else (about:, chrome:, file:, overlong) is dropped. */
export function sanitizeTabs(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const v of value) {
    if (out.length >= MAX_TABS) break;
    if (typeof v === "string" && v.length <= MAX_TAB_URL && /^https?:\/\//i.test(v)) out.push(v);
  }
  return out;
}

/** `http://egress-sandbox:3128` -> `egress-sandbox:3128` (the form of the browser proxy policy). */
export function proxyHostPort(proxyUrl: string): string {
  try {
    const u = new URL(proxyUrl);
    return `${u.hostname}:${u.port || (u.protocol === "https:" ? "443" : "80")}`;
  } catch {
    return proxyUrl;
  }
}
