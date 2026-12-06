/**
 * Minimal Docker Engine API client over HTTP (the socket proxy, `tcp://host:port`) or a unix socket.
 * Only the endpoints the driver needs; everything the socket proxy has to allow is listed in compose.yaml.
 */
import http from "node:http";

export const DOCKER_API_VERSION = "v1.41";

export class DockerError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = "DockerError";
  }
}

export interface ContainerSpec {
  Image: string;
  Env?: string[];
  Cmd?: string[];
  Entrypoint?: string[];
  User?: string;
  WorkingDir?: string;
  Labels?: Record<string, string>;
  Hostname?: string;
  HostConfig: Record<string, unknown>;
}

export interface ContainerInfo {
  Id: string;
  Name: string;
  Config: { Labels: Record<string, string>; Env?: string[] };
  State: { Running: boolean; Status: string };
  NetworkSettings: { Networks: Record<string, { IPAddress: string }> };
  HostConfig?: Record<string, any>;
}

export interface ContainerListItem {
  Id: string;
  Names: string[];
  State: string;
  Labels: Record<string, string>;
}

export interface ExecSpec {
  Cmd: string[];
  User?: string;
  WorkingDir?: string;
  Env?: string[];
}

export interface DockerResponse {
  status: number;
  stream: http.IncomingMessage;
  abort(): void;
}

export class DockerClient {
  private target: { socketPath?: string; host?: string; port?: number };

  constructor(host: string) {
    if (host.startsWith("unix://")) this.target = { socketPath: host.slice(7) };
    else {
      const u = new URL(host.replace(/^tcp:/, "http:"));
      this.target = { host: u.hostname, port: Number(u.port || 2375) };
    }
  }

  request(method: string, path: string, opts: { query?: Record<string, string>; body?: unknown; signal?: AbortSignal } = {}): Promise<DockerResponse> {
    const qs = opts.query ? "?" + new URLSearchParams(opts.query).toString() : "";
    const payload = opts.body === undefined ? undefined : Buffer.from(JSON.stringify(opts.body));
    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          ...this.target,
          method,
          path: `/${DOCKER_API_VERSION}${path}${qs}`,
          headers: payload ? { "content-type": "application/json", "content-length": String(payload.length) } : {},
          agent: false,
          signal: opts.signal,
        },
        (res) => resolve({ status: res.statusCode ?? 0, stream: res, abort: () => res.destroy() }),
      );
      req.on("error", reject);
      req.end(payload);
    });
  }

  private async collect(res: DockerResponse): Promise<string> {
    const chunks: Buffer[] = [];
    for await (const c of res.stream) chunks.push(c as Buffer);
    return Buffer.concat(chunks).toString("utf8");
  }

  /** JSON request; throws DockerError on any status >= 400 (404 carries status 404). */
  async json<T = any>(method: string, path: string, opts: { query?: Record<string, string>; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
    const res = await this.request(method, path, opts);
    const text = await this.collect(res);
    if (res.status >= 400) {
      let message = text;
      try {
        message = JSON.parse(text).message ?? text;
      } catch {
        /* plain text */
      }
      throw new DockerError(res.status, `docker ${method} ${path}: ${res.status} ${message}`.slice(0, 500));
    }
    return (text ? JSON.parse(text) : null) as T;
  }

  /** true when the call succeeded, false on 404. */
  private async found(p: Promise<unknown>): Promise<boolean> {
    try {
      await p;
      return true;
    } catch (e) {
      if (e instanceof DockerError && e.status === 404) return false;
      throw e;
    }
  }

  private async orNull<T>(p: Promise<T>): Promise<T | null> {
    try {
      return await p;
    } catch (e) {
      if (e instanceof DockerError && e.status === 404) return null;
      throw e;
    }
  }

  // ---------- containers ----------
  createContainer(name: string, spec: ContainerSpec): Promise<{ Id: string }> {
    return this.json("POST", "/containers/create", { query: { name }, body: spec });
  }
  async startContainer(name: string): Promise<void> {
    await this.json("POST", `/containers/${encodeURIComponent(name)}/start`); // 304 (already started) is not an error
  }
  async stopContainer(name: string, timeoutSeconds = 10): Promise<boolean> {
    return this.found(this.json("POST", `/containers/${encodeURIComponent(name)}/stop`, { query: { t: String(timeoutSeconds) } }));
  }
  async removeContainer(name: string): Promise<boolean> {
    return this.found(this.json("DELETE", `/containers/${encodeURIComponent(name)}`, { query: { force: "true", v: "false" } }));
  }
  inspectContainer(name: string): Promise<ContainerInfo | null> {
    return this.orNull(this.json<ContainerInfo>("GET", `/containers/${encodeURIComponent(name)}/json`));
  }
  listContainers(labels: string[], all = true): Promise<ContainerListItem[]> {
    return this.json("GET", "/containers/json", { query: { all: String(all), filters: JSON.stringify({ label: labels }) } });
  }

  // ---------- volumes ----------
  createVolume(name: string, labels: Record<string, string>): Promise<unknown> {
    return this.json("POST", "/volumes/create", { body: { Name: name, Labels: labels } });
  }
  inspectVolume(name: string): Promise<{ Name: string; Labels: Record<string, string> | null } | null> {
    return this.orNull(this.json("GET", `/volumes/${encodeURIComponent(name)}`));
  }
  async removeVolume(name: string): Promise<boolean> {
    return this.found(this.json("DELETE", `/volumes/${encodeURIComponent(name)}`));
  }

  // ---------- exec ----------
  async createExec(container: string, spec: ExecSpec): Promise<string> {
    const r = await this.json<{ Id: string }>("POST", `/containers/${encodeURIComponent(container)}/exec`, {
      body: { ...spec, AttachStdout: true, AttachStderr: true, AttachStdin: false, Tty: false },
    });
    return r.Id;
  }
  /** Starts the exec and returns the raw multiplexed stream (demux with `demuxDocker`). */
  async startExec(id: string, signal?: AbortSignal): Promise<DockerResponse> {
    const res = await this.request("POST", `/exec/${id}/start`, { body: { Detach: false, Tty: false }, signal });
    if (res.status >= 400) throw new DockerError(res.status, `docker exec start: ${res.status} ${(await this.collect(res)).slice(0, 300)}`);
    return res;
  }
  inspectExec(id: string): Promise<{ ExitCode: number | null; Running: boolean }> {
    return this.json("GET", `/exec/${id}/json`);
  }
}

export interface DockerFrame {
  stream: "stdout" | "stderr";
  data: Buffer;
}

/** Demultiplexes the Docker attach stream: [type, 0, 0, 0, size u32 BE] + payload. */
export async function* demuxDocker(stream: AsyncIterable<Buffer | Uint8Array>): AsyncGenerator<DockerFrame> {
  let buf = Buffer.alloc(0) as Buffer;
  for await (const chunk of stream) {
    buf = buf.length ? Buffer.concat([buf, chunk as Buffer]) : (chunk as Buffer);
    for (;;) {
      if (buf.length < 8) break;
      const size = buf.readUInt32BE(4);
      if (buf.length < 8 + size) break;
      const type = buf[0]!;
      const data = buf.subarray(8, 8 + size);
      buf = buf.subarray(8 + size);
      if (type === 1 || type === 2) yield { stream: type === 1 ? "stdout" : "stderr", data };
    }
  }
}

export function muxFrame(type: 1 | 2, data: Buffer): Buffer {
  const h = Buffer.alloc(8);
  h[0] = type;
  h.writeUInt32BE(data.length, 4);
  return Buffer.concat([h, data]);
}
