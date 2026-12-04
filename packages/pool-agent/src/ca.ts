/**
 * Per-deployment egress CA. The private key lives only in the egress-ca volume (0600, owned by the egress
 * user); only `ca.crt` is published into the pool-ca volume that the orchestrator mounts into sandboxes.
 * Leaf-certificate issuance (MITM) lives in mitm.ts and builds on `loadCa` from here.
 */
import { createPrivateKey, webcrypto } from "node:crypto";
import { chmod, copyFile, mkdir, readFile, rename, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import * as x509 from "@peculiar/x509";
import type { Logger } from "./log";

const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } as const;

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

export interface LoadedCa {
  certPem: string;
  keyPem: string;
  created: boolean;
}

export function toPem(label: string, der: ArrayBuffer): string {
  const b64 = Buffer.from(der).toString("base64").replace(/(.{64})/g, "$1\n");
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

async function writeAtomic(file: string, data: string, mode: number): Promise<void> {
  const tmp = `${file}.tmp-${process.pid}`;
  await writeFile(tmp, data, { mode });
  await chmod(tmp, mode);
  await rename(tmp, file);
}

async function exists(p: string): Promise<boolean> {
  return stat(p).then(() => true, () => false);
}

/** Loads the CA from `dir` (ca.key + ca.crt) or generates it on first boot. */
export async function ensureCa(dir: string, log?: Logger): Promise<LoadedCa> {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const keyFile = path.join(dir, "ca.key");
  const crtFile = path.join(dir, "ca.crt");
  if ((await exists(keyFile)) && (await exists(crtFile))) {
    await chmod(keyFile, 0o600);
    const keyPem = await readFile(keyFile, "utf8");
    createPrivateKey(keyPem); // throws on a corrupt key
    return { certPem: await readFile(crtFile, "utf8"), keyPem, created: false };
  }
  const keys = (await webcrypto.subtle.generateKey(ALG, true, ["sign", "verify"])) as CryptoKeyPair;
  const serial = Buffer.from(webcrypto.getRandomValues(new Uint8Array(16))).toString("hex").replace(/^([89a-f])/, "0$1");
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: serial,
    name: `CN=Sandbox Pool Egress CA ${serial.slice(0, 8)}, O=Sandbox Pool`,
    notBefore: new Date(Date.now() - 5 * 60_000),
    notAfter: new Date(Date.now() + 5 * 365 * 24 * 3600_000),
    signingAlgorithm: ALG,
    keys,
    extensions: [
      new x509.BasicConstraintsExtension(true, 0, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
      await x509.SubjectKeyIdentifierExtension.create(keys.publicKey, false),
    ],
  });
  const keyPem = toPem("PRIVATE KEY", (await webcrypto.subtle.exportKey("pkcs8", keys.privateKey)) as ArrayBuffer);
  // key first (0600), certificate last: a half-written state is regenerated on the next boot
  await writeAtomic(keyFile, keyPem, 0o600);
  await writeAtomic(crtFile, cert.toString("pem") + "\n", 0o644);
  log?.info("generated egress CA", { subject: cert.subject });
  return { certPem: cert.toString("pem") + "\n", keyPem, created: true };
}

/** Copies ONLY the certificate into the published directory (the volume sandboxes mount read-only). */
export async function publishCaCert(caDir: string, publishDir: string): Promise<void> {
  await mkdir(publishDir, { recursive: true });
  const tmp = path.join(publishDir, `.ca.crt.tmp-${process.pid}`);
  await copyFile(path.join(caDir, "ca.crt"), tmp);
  await chmod(tmp, 0o644);
  await rename(tmp, path.join(publishDir, "ca.crt"));
}
