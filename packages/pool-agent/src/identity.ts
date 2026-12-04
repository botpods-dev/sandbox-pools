/**
 * Pool identity: key generation, enrollment and persistence.
 *
 * Layout under the identity directory (volume `pool-identity`):
 *   pool.json                 pool and key ids (written LAST: marks enrollment complete)
 *   orchestrator.json         orchestrator Ed25519 key pair              (orchestrator only)
 *   pending.json              all generated keys before enrollment succeeds (orchestrator only)
 *   egress/egress.json        egress Ed25519 + X25519 key pairs         (mounted read-only into egress)
 */
import { chmod, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  CONNECTOR_PATHS,
  POOL_PROTOCOL_VERSION,
  generateSealingKeyPair,
  generateSigningKeyPair,
  type B64KeyPair,
  type EnrollRequest,
  type EnrollResponse,
} from "@botpods-dev/sandbox-pool-protocol";
import { httpJson, type TransportOptions } from "./transport";
import type { Logger } from "./log";

export interface PoolIdentity {
  poolId: string;
  tenantId: string;
  orchestratorKeyId: string;
  egressKeyId: string;
  protocol: number;
  orchestrator: B64KeyPair;
}

export interface EgressIdentity {
  poolId: string;
  keyId: string;
  signing: B64KeyPair;
  sealing: B64KeyPair;
}

interface PendingKeys {
  orchestrator: B64KeyPair;
  egressSigning: B64KeyPair;
  egressSealing: B64KeyPair;
}

export class EnrollmentError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
    this.name = "EnrollmentError";
  }
}

async function writePrivate(file: string, data: unknown): Promise<void> {
  await mkdir(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  await writeFile(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  await chmod(tmp, 0o600);
  await rename(tmp, file);
}

async function readJson<T>(file: string): Promise<T | null> {
  try {
    return JSON.parse(await readFile(file, "utf8")) as T;
  } catch (e: any) {
    if (e?.code === "ENOENT") return null;
    throw e;
  }
}

export async function loadIdentity(dir: string): Promise<PoolIdentity | null> {
  const pool = await readJson<Omit<PoolIdentity, "orchestrator">>(path.join(dir, "pool.json"));
  if (!pool) return null;
  const orchestrator = await readJson<B64KeyPair>(path.join(dir, "orchestrator.json"));
  if (!orchestrator) throw new Error("identity volume is inconsistent: pool.json without orchestrator.json");
  return { ...pool, orchestrator };
}

export async function loadEgressIdentity(dir: string): Promise<EgressIdentity | null> {
  return readJson<EgressIdentity>(path.join(dir, "egress.json"));
}

export interface EnrollOptions {
  dir: string;
  platformUrl: string;
  /** Registration token; only required on first boot. */
  token?: string;
  connectorVersion: string;
  transport?: TransportOptions;
  log?: Logger;
}

/**
 * Returns the persisted identity, enrolling first when none exists. A restart never needs the token:
 * once pool.json exists the token is ignored. Keys are persisted before the enroll call, so a crash between
 * generation and enrollment re-uses the same keys (an unused token would be spent only on success).
 */
export async function ensureIdentity(opts: EnrollOptions): Promise<PoolIdentity> {
  const existing = await loadIdentity(opts.dir);
  if (existing) return existing;
  if (!opts.token) throw new EnrollmentError("POOL_TOKEN is required on first boot (no identity found in the identity volume)");

  const pendingFile = path.join(opts.dir, "pending.json");
  let keys = await readJson<PendingKeys>(pendingFile);
  if (!keys) {
    keys = {
      orchestrator: await generateSigningKeyPair(),
      egressSigning: await generateSigningKeyPair(),
      egressSealing: await generateSealingKeyPair(),
    };
    await writePrivate(pendingFile, keys);
  }

  const body: EnrollRequest = {
    token: opts.token,
    protocol: POOL_PROTOCOL_VERSION,
    connectorVersion: opts.connectorVersion,
    orchestrator: { publicKey: keys.orchestrator.publicKey },
    egress: { publicKey: keys.egressSigning.publicKey, encryptionKey: keys.egressSealing.publicKey },
  };
  const res = await httpJson<EnrollResponse & { error?: string }>(
    new URL(CONNECTOR_PATHS.enroll, opts.platformUrl).toString(),
    { method: "POST", body },
    opts.transport,
  );
  if (res.status !== 200) {
    const code = typeof res.body === "object" && res.body ? (res.body as any).error : undefined;
    throw new EnrollmentError(`enrollment failed: HTTP ${res.status}${code ? ` ${code}` : ""}`, res.status);
  }
  const r = res.body;
  if (!r || typeof r.poolId !== "string" || typeof r.orchestratorKeyId !== "string" || typeof r.egressKeyId !== "string") {
    throw new EnrollmentError("enrollment response malformed", res.status);
  }
  const egress: EgressIdentity = { poolId: r.poolId, keyId: r.egressKeyId, signing: keys.egressSigning, sealing: keys.egressSealing };
  await writePrivate(path.join(opts.dir, "orchestrator.json"), keys.orchestrator);
  await writePrivate(path.join(opts.dir, "egress", "egress.json"), egress);
  const identity: PoolIdentity = {
    poolId: r.poolId,
    tenantId: r.tenantId,
    orchestratorKeyId: r.orchestratorKeyId,
    egressKeyId: r.egressKeyId,
    protocol: r.protocol,
    orchestrator: keys.orchestrator,
  };
  const { orchestrator: _o, ...pub } = identity;
  await writePrivate(path.join(opts.dir, "pool.json"), pub);
  await rm(pendingFile, { force: true });
  opts.log?.info("enrolled", { poolId: r.poolId, orchestratorKeyId: r.orchestratorKeyId });
  return identity;
}
