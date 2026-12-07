/**
 * Egress -> platform client : snapshot pull and placeholder swap.
 *
 * Both calls are signed with the egress Ed25519 key. Results come back sealed to the egress X25519 key, so only
 * this process can read them. NO value cache: every swap is a platform call and the snapshot is
 * fetched per intercepted request. Nothing here logs request bodies, grants or values.
 */
import {
  CONNECTOR_PATHS,
  open,
  signRequest,
  type EgressSwapItem,
  type SealedBox,
} from "@botpods-dev/sandbox-pool-protocol";
import type { EgressSnapshot } from "@botpods-dev/sandbox-pool-egress";
import type { EgressIdentity } from "./identity";
import type { Logger } from "./log";
import { silentLogger } from "./log";

export type EgressResource = "workspace" | "browser" | "mcp";

export interface SnapshotBundle {
  snapshot: EgressSnapshot;
  /** sessionId -> opened run grant (plaintext; keep in memory for the request only). */
  grants: Map<string, { grant: string; expiresAt: number }>;
}

export type SwapResult = { value: string } | "stale" | null;

export interface PlatformClientOptions {
  platformUrl: string;
  /** The egress keys, or a loader (the keys appear only after the orchestrator enrolls; null = not yet: fail closed). */
  identity: EgressIdentity | (() => Promise<EgressIdentity | null>);
  /** Test hook / custom transport. Default: global fetch (Node, direct to the platform). */
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  log?: Logger;
}

export interface PlatformClient {
  snapshot(resource: EgressResource, key: string): Promise<SnapshotBundle>;
  /** One-item swap. `stale` asks the caller to reload the snapshot; null is any failure (never a swap). */
  swap(resource: EgressResource, key: string, item: EgressSwapItem): Promise<SwapResult>;
}

const utf8 = new TextDecoder();

export function createPlatformClient(opts: PlatformClientOptions): PlatformClient {
  const f = opts.fetchImpl ?? fetch;
  const log = opts.log ?? silentLogger;
  const timeoutMs = opts.timeoutMs ?? 10_000;
  let cached: EgressIdentity | null = typeof opts.identity === "function" ? null : opts.identity;
  async function identityOrThrow(): Promise<EgressIdentity> {
    if (!cached && typeof opts.identity === "function") cached = await opts.identity();
    if (!cached) throw new Error("egress identity not available yet");
    return cached;
  }

  async function post(path: string, payload: unknown): Promise<{ status: number; json: any }> {
    const identity = await identityOrThrow();
    const url = new URL(path, opts.platformUrl);
    const body = JSON.stringify(payload);
    const headers = await signRequest({ privateKey: identity.signing.privateKey, keyId: identity.keyId, method: "POST", path: url.pathname, body });
    const res = await f(url, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    let json: any = null;
    try {
      json = await res.json();
    } catch {
      /* non-JSON error body */
    }
    return { status: res.status, json };
  }

  return {
    async snapshot(resource, key) {
      const identity = await identityOrThrow();
      const { status, json } = await post(CONNECTOR_PATHS.egressSnapshot, { resource, key });
      if (status !== 200 || !json?.ok || !json.snapshot) {
        log.warn("egress snapshot failed", { status, resource });
        throw new Error(`snapshot failed: HTTP ${status}`);
      }
      const grants = new Map<string, { grant: string; expiresAt: number }>();
      for (const g of (json.grants ?? []) as Array<{ sessionId: string; sealedGrant: SealedBox; expiresAt: number }>) {
        try {
          const plain = await open(identity.sealing.privateKey, g.sealedGrant, `${identity.poolId}\n${key}\ngrant`);
          grants.set(g.sessionId, { grant: utf8.decode(plain), expiresAt: g.expiresAt });
        } catch {
          log.warn("egress grant could not be opened", { resource }); // that session simply cannot swap
        }
      }
      return { snapshot: json.snapshot as EgressSnapshot, grants };
    },

    async swap(resource, key, item) {
      let res: { status: number; json: any };
      try {
        res = await post(CONNECTOR_PATHS.egressSwap, { resource, key, items: [item] });
      } catch {
        log.warn("egress swap transport error", { resource });
        return null;
      }
      const identity = cached!;
      const { status, json } = res;
      if (status !== 200 || !json) {
        log.warn("egress swap refused", { status, resource }); // 4xx: not retried
        return null;
      }
      if (json.ok === false) return json.error === "stale" ? "stale" : null;
      try {
        const plain = await open(identity.sealing.privateKey, json.sealed as SealedBox, `${identity.poolId}\n${key}`);
        const values = JSON.parse(utf8.decode(plain))?.values;
        return Array.isArray(values) && typeof values[0] === "string" ? { value: values[0] } : null;
      } catch {
        log.warn("egress swap response unreadable", { resource });
        return null;
      }
    },
  };
}
