import http from "node:http";
import type { RegistrySink, RegistrySyncEntry } from "./docker-driver";

/** Pushes the full IP registry to the egress over the control network (full replace is idempotent). */
export class HttpRegistrySink implements RegistrySink {
  constructor(private baseUrl: string) {}

  sync(entries: RegistrySyncEntry[]): Promise<void> {
    const u = new URL("/v1/registry", this.baseUrl);
    const payload = Buffer.from(JSON.stringify({ entries }));
    return new Promise((resolve, reject) => {
      const req = http.request(
        { host: u.hostname, port: Number(u.port || 80), method: "PUT", path: u.pathname, agent: false, timeout: 5000, headers: { "content-type": "application/json", "content-length": String(payload.length) } },
        (res) => {
          res.resume();
          res.on("end", () => (res.statusCode === 200 ? resolve() : reject(new Error(`registry sync: HTTP ${res.statusCode}`))));
        },
      );
      req.on("timeout", () => req.destroy(new Error("registry sync timeout")));
      req.on("error", reject);
      req.end(payload);
    });
  }
}
