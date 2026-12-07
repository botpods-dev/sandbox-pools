/**
 * In-process fake of the Docker Engine API subset the driver uses. It models containers, named volumes with a tiny
 * virtual filesystem (so data survives container recreation), exec (pool-fs commands + programmable processes) and
 * process kill by environment tag, like the real `pool-fs kill-env`.
 */
import http from "node:http";
import { randomBytes } from "node:crypto";
import { muxFrame } from "../src/docker-api";

export interface FakeProc {
  id: string;
  container: string;
  env: string[];
  cmd: string[];
  user?: string;
  finished: boolean;
  exitCode: number;
  kill(code: number): void;
}

interface FakeContainer {
  id: string;
  name: string;
  spec: any;
  running: boolean;
  ip: string;
  tmpfs: Map<string, Buffer>;
  procs: FakeProc[];
}

interface FakeExec {
  id: string;
  container: string;
  spec: any;
  exitCode: number | null;
  running: boolean;
}

export type Behavior = (cmd: string[], env: string[]) => { stdout?: string | Buffer; stderr?: string; code?: number; hang?: boolean } | undefined;

export class FakeDocker {
  server = http.createServer((req, res) => void this.handle(req, res));
  url = "";
  containers = new Map<string, FakeContainer>();
  volumes = new Map<string, { labels: Record<string, string>; files: Map<string, Buffer> }>();
  execs = new Map<string, FakeExec>();
  log: string[] = [];
  nextIp = 2;
  ipOverride = new Map<string, string>();
  failStart = false;
  behavior: Behavior = () => undefined;
  readyFailures = 0;

  async start(): Promise<void> {
    await new Promise<void>((r) => this.server.listen(0, "127.0.0.1", r));
    this.url = `tcp://127.0.0.1:${(this.server.address() as any).port}`;
  }
  async stop(): Promise<void> {
    for (const c of this.containers.values()) this.endProcs(c);
    this.server.closeAllConnections();
    await new Promise<void>((r) => this.server.close(() => r()));
  }

  private endProcs(c: FakeContainer) {
    for (const p of c.procs) if (!p.finished) p.kill(137);
  }

  private json(res: http.ServerResponse, status: number, body?: unknown) {
    const b = body === undefined ? "" : JSON.stringify(body);
    res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(b) }).end(b);
  }

  private async readBody(req: http.IncomingMessage): Promise<any> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const t = Buffer.concat(chunks).toString("utf8");
    return t ? JSON.parse(t) : undefined;
  }

  private info(c: FakeContainer) {
    const net = c.spec.HostConfig.NetworkMode as string;
    return {
      Id: c.id,
      Name: "/" + c.name,
      Config: { Labels: c.spec.Labels, Env: c.spec.Env ?? [] },
      State: { Running: c.running, Status: c.running ? "running" : "exited" },
      NetworkSettings: { Networks: { [net]: { IPAddress: c.running ? c.ip : "" } } },
    };
  }

  private find(ref: string): FakeContainer | undefined {
    return this.containers.get(ref) ?? [...this.containers.values()].find((c) => c.id === ref);
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://x");
    const p = url.pathname.replace(/^\/v1\.\d+/, "");
    const m = req.method ?? "GET";
    this.log.push(`${m} ${p}`);
    const body = await this.readBody(req);
    let mt: RegExpExecArray | null;
    if (m === "POST" && p === "/containers/create") {
      const name = url.searchParams.get("name")!;
      if (this.containers.has(name)) return this.json(res, 409, { message: "name in use" });
      const c: FakeContainer = { id: randomBytes(16).toString("hex"), name, spec: body, running: false, ip: this.ipOverride.get(name) ?? `10.0.0.${this.nextIp++}`, tmpfs: new Map(), procs: [] };
      this.containers.set(name, c);
      return this.json(res, 201, { Id: c.id });
    }
    if (m === "GET" && p === "/containers/json") {
      const filters = JSON.parse(url.searchParams.get("filters") ?? "{}");
      const all = url.searchParams.get("all") === "true";
      const labels: string[] = filters.label ?? [];
      const out = [...this.containers.values()]
        .filter((c) => (all || c.running) && labels.every((l) => { const [k, v] = l.split("="); return c.spec.Labels[k!] === v; }))
        .map((c) => ({ Id: c.id, Names: ["/" + c.name], State: c.running ? "running" : "exited", Labels: c.spec.Labels }));
      return this.json(res, 200, out);
    }
    if ((mt = /^\/containers\/([^/]+)\/(json|start|stop|exec)$/.exec(p)) || (mt = /^\/containers\/([^/]+)$/.exec(p))) {
      const c = this.find(decodeURIComponent(mt[1]!));
      const action = mt[2] ?? "";
      if (!c) return this.json(res, 404, { message: "No such container" });
      if (m === "DELETE") {
        this.endProcs(c);
        this.containers.delete(c.name);
        return this.json(res, 204);
      }
      if (m === "GET" && action === "json") return this.json(res, 200, this.info(c));
      if (m === "POST" && action === "start") {
        if (this.failStart) return this.json(res, 500, { message: "cannot start" });
        if (c.running) return this.json(res, 304);
        c.running = true;
        c.tmpfs.clear();
        this.readyFailures = 0;
        return this.json(res, 204);
      }
      if (m === "POST" && action === "stop") {
        if (!c.running) return this.json(res, 304);
        c.running = false;
        this.endProcs(c);
        return this.json(res, 204);
      }
      if (m === "POST" && action === "exec") {
        if (!c.running) return this.json(res, 409, { message: "container is not running" });
        const id = randomBytes(8).toString("hex");
        this.execs.set(id, { id, container: c.name, spec: body, exitCode: null, running: true });
        return this.json(res, 201, { Id: id });
      }
    }
    if (m === "POST" && p === "/volumes/create") {
      if (!this.volumes.has(body.Name)) this.volumes.set(body.Name, { labels: body.Labels ?? {}, files: new Map() });
      return this.json(res, 201, { Name: body.Name, Labels: body.Labels });
    }
    if ((mt = /^\/volumes\/([^/]+)$/.exec(p))) {
      const v = this.volumes.get(decodeURIComponent(mt[1]!));
      if (!v) return this.json(res, 404, { message: "No such volume" });
      if (m === "GET") return this.json(res, 200, { Name: mt[1], Labels: v.labels });
      if (m === "DELETE") {
        const inUse = [...this.containers.values()].some((c) => c.spec.HostConfig.Binds.some((b: string) => b.startsWith(mt![1] + ":")));
        if (inUse) return this.json(res, 409, { message: "volume is in use" });
        this.volumes.delete(mt[1]!);
        return this.json(res, 204);
      }
    }
    if ((mt = /^\/exec\/([^/]+)\/(start|json)$/.exec(p))) {
      const ex = this.execs.get(mt[1]!);
      if (!ex) return this.json(res, 404, { message: "No such exec" });
      if (mt[2] === "json") return this.json(res, 200, { ExitCode: ex.exitCode, Running: ex.running });
      return this.runExec(ex, res);
    }
    this.json(res, 404, { message: `unhandled ${m} ${p}` });
  }

  // ---------- exec simulation ----------

  private volFiles(c: FakeContainer, p: string): Map<string, Buffer> {
    if (p.startsWith("/run/")) return c.tmpfs;
    const vol = c.spec.HostConfig.Binds[0].split(":")[0] as string;
    return this.volumes.get(vol)!.files;
  }

  private runExec(ex: FakeExec, res: http.ServerResponse): void {
    const c = this.containers.get(ex.container)!;
    const cmd: string[] = ex.spec.Cmd;
    const env: string[] = ex.spec.Env ?? [];
    res.writeHead(200, { "content-type": "application/vnd.docker.multiplexed-stream" });
    res.flushHeaders();
    const finish = (code: number, stdoutIn?: string | Buffer, stderr?: string) => {
      const stdout = stdoutIn === undefined ? undefined : Buffer.from(stdoutIn);
      if (ex.running === false) return;
      if (stdout?.length) for (let i = 0; i < stdout.length; i += 60_000) res.write(muxFrame(1, Buffer.from(stdout.subarray(i, i + 60_000))));
      if (stderr) res.write(muxFrame(2, Buffer.from(stderr)));
      ex.exitCode = code;
      ex.running = false;
      res.end();
    };

    if (cmd[0] === "true") {
      if (this.readyFailures > 0) {
        this.readyFailures--;
        return finish(1);
      }
      return finish(0);
    }
    if (cmd[0] === "/usr/local/bin/pool-fs") return void this.poolFs(c, ex, cmd.slice(1), finish);

    // programmable process
    const inner = cmd[0] === "timeout" ? cmd.slice(4) : cmd;
    const out = this.behavior(inner, env) ?? (inner[0] === "echo" ? { stdout: inner.slice(1).join(" ") + "\n" } : { stdout: "" });
    const proc: FakeProc = {
      id: ((env.find((e) => e.startsWith("POOL_JOB_ID=")) ?? "").split("=")[1]) ?? "",
      container: c.name,
      env,
      cmd,
      user: ex.spec.User,
      finished: false,
      exitCode: -1,
      kill: (code) => {
        proc.finished = true;
        proc.exitCode = code;
        finish(code);
      },
    };
    c.procs.push(proc);
    if (out.hang) {
      // `timeout N cmd` turns a hanging command into exit 124 (coreutils); modelled immediately
      if (cmd[0] === "timeout") setTimeout(() => proc.kill(124), 5);
      return;
    }
    proc.finished = true;
    proc.exitCode = out.code ?? 0;
    finish(out.code ?? 0, out.stdout, out.stderr);
  }

  private poolFs(c: FakeContainer, ex: FakeExec, a: string[], finish: (code: number, out?: string | Buffer, err?: string) => void): void {
    const [op, p, arg] = a;
    const files = p && !p.startsWith("-") && op !== "kill-env" ? this.volFiles(c, p) : null;
    switch (op) {
      case "read": {
        const f = files!.get(p!);
        if (!f) return finish(66);
        if (f.length > 65536) return finish(75);
        return finish(0, f);
      }
      case "cat": {
        const f = files!.get(p!);
        return f ? finish(0, f) : finish(66);
      }
      case "write":
        files!.set(p!, Buffer.from(arg!, "base64"));
        return finish(0);
      case "info": {
        const f = files!.get(p!);
        return f ? finish(0, String(f.length) + "\n") : finish(66);
      }
      case "list": {
        const prefix = p!.endsWith("/") ? p! : p! + "/";
        const names = new Set<string>();
        for (const k of files!.keys()) if (k.startsWith(prefix)) { const rest = k.slice(prefix.length); const seg = rest.split("/")[0]!; names.add(rest.includes("/") ? seg + "/" : seg); }
        return finish(0, [...names].sort().join("\n") + (names.size ? "\n" : ""));
      }
      case "kill-env": {
        const want = a[1]!;
        const ids: string[] = [];
        for (const pr of c.procs) {
          if (pr.finished || !pr.env.includes(want)) continue;
          if (ex.spec.User && pr.user && ex.spec.User !== pr.user && ex.spec.User !== "0:0") continue; // other users' processes are invisible
          ids.push(pr.id);
          pr.kill(137);
        }
        return finish(0, ids.map((i) => i + "\n").join(""));
      }
      default:
        return finish(2, "", "unknown pool-fs op");
    }
  }

  // ---------- test helpers ----------

  container(key: string): FakeContainer | undefined {
    return this.containers.get(`sbx-ws-${key}`);
  }
  browser(key: string): FakeContainer | undefined {
    return this.containers.get(`sbx-br-${key}`);
  }
  mcp(key: string): FakeContainer | undefined {
    return this.containers.get(`sbx-mcp-${key}`);
  }
  procsOf(key: string): FakeProc[] {
    return this.container(key)?.procs ?? [];
  }
  calls(prefix: string): string[] {
    return this.log.filter((l) => l.includes(prefix));
  }
}
