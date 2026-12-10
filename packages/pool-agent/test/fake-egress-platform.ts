/** In-process fake of the platform egress endpoints (snapshot + swap): real signature verification, real sealing. */
import http from "node:http";
import net from "node:net";
import { CONNECTOR_PATHS, newRunGrant, seal, verifySignedRequest } from "@botpods-dev/sandbox-pool-protocol";
import type { EgressIdentity } from "../src/identity";

export const SECRET = "s3cr3t-value-0123456789";
export const PLACEHOLDER = "ph_" + "a1b2c3d4".repeat(4);
export const HOST = "upstream.test";
const enc = new TextEncoder();

/** In-process platform: the two egress endpoints with real signature verification and real sealing. */
export class FakeEgressPlatform {
  server = http.createServer((req, res) => void this.onHttp(req, res));
  url = "";
  snapshotCalls: Array<{ resource: string; key: string }> = [];
  swapCalls: Array<{ resource: string; key: string; items: any[] }> = [];
  badSignatures = 0;
  grant = newRunGrant();
  allowedHosts = [HOST];
  agentAllowedHosts: string[] = [];
  /** Additional live secrets (name, placeholder, value, allowed hosts). */
  extraSecrets: Array<{ secretName: string; placeholder: string; value: string; allowedHosts: string[] }> = [];
  /** "ok" | "denied" | "stale-once" | 429 */
  swapMode: "ok" | "denied" | "stale-once" | 429 = "ok";
  /** Models a platform that predates `purpose`: any item carrying it is refused as malformed. */
  rejectPurpose = false;
  private staleServed = false;

  constructor(readonly identity: () => EgressIdentity) {}
  get id(): EgressIdentity {
    return this.identity();
  }

  reset(): void {
    this.snapshotCalls = [];
    this.swapCalls = [];
    this.swapMode = "ok";
    this.staleServed = false;
    this.allowedHosts = [HOST];
    this.agentAllowedHosts = [];
    this.extraSecrets = [];
    this.rejectPurpose = false;
  }

  async start(): Promise<void> {
    await new Promise<void>((r) => this.server.listen(0, "127.0.0.1", r));
    this.url = `http://127.0.0.1:${(this.server.address() as net.AddressInfo).port}`;
  }
  async stop(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise<void>((r) => this.server.close(() => r()));
  }

  async onHttp(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const raw = Buffer.concat(chunks).toString("utf8");
    const url = new URL(req.url ?? "/", "http://x");
    const json = (status: number, body: unknown) => {
      const b = JSON.stringify(body);
      res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(b) }).end(b);
    };
    const v = await verifySignedRequest({
      publicKey: this.id.signing.publicKey, method: req.method ?? "", path: url.pathname, body: raw, headers: req.headers as Record<string, string>, now: Date.now(),
    });
    if (!v.ok || v.keyId !== this.id.keyId) {
      this.badSignatures++;
      return json(401, { error: "bad_signature" });
    }
    const body = JSON.parse(raw);
    if (url.pathname === CONNECTOR_PATHS.egressSnapshot) {
      this.snapshotCalls.push({ resource: body.resource, key: body.key });
      const sealedGrant = await seal(this.id.sealing.publicKey, enc.encode(this.grant), `${this.id.poolId}\n${body.key}\ngrant`);
      return json(200, {
        ok: true,
        snapshot: {
          allowedHosts: this.agentAllowedHosts,
          placeholders: [{ placeholder: PLACEHOLDER, runId: "run-1", secretName: "API_KEY", allowedHosts: this.allowedHosts, expiresAt: Date.now() + 3600_000, revision: 3, sessionId: "sess-1" },
            ...this.extraSecrets.map((x) => ({ placeholder: x.placeholder, runId: "run-1", secretName: x.secretName, allowedHosts: x.allowedHosts, expiresAt: Date.now() + 3600_000, revision: 3, sessionId: "sess-1" }))],
          owner: { sessionId: "", userId: "user-1", tenantId: "acct-1" },
        },
        grants: [{ sessionId: "sess-1", sealedGrant, expiresAt: Date.now() + 3600_000 }],
      });
    }
    if (url.pathname === CONNECTOR_PATHS.egressSwap) {
      this.swapCalls.push({ resource: body.resource, key: body.key, items: body.items });
      if (this.swapMode === 429) return json(429, { error: "rate_limited" });
      if (this.swapMode === "denied") return json(200, { ok: false, error: "denied" });
      if (this.swapMode === "stale-once" && !this.staleServed) {
        this.staleServed = true;
        return json(200, { ok: false, error: "stale" });
      }
      const item = body.items[0];
      if (item.grant !== this.grant || item.sessionId !== "sess-1") return json(403, { error: "forbidden" });
      // Host scoping: delivery is released only inside the secret's allowed hosts; a scrub read is released for any host.
      const known = item.secret === "API_KEY"
        ? { value: SECRET, allowedHosts: this.allowedHosts }
        : this.extraSecrets.find((x) => x.secretName === item.secret);
      if (!known) return json(403, { error: "forbidden" });
      if (item.purpose !== undefined && (this.rejectPurpose || item.purpose !== "scrub")) return json(400, { error: "bad_request" });
      if (item.purpose !== "scrub" && !known.allowedHosts.includes(item.host)) return json(200, { ok: false, error: "denied" });
      const sealed = await seal(this.id.sealing.publicKey, enc.encode(JSON.stringify({ values: [known.value] })), `${this.id.poolId}\n${body.key}`);
      return json(200, { ok: true, sealed });
    }
    json(404, {});
  }
}

