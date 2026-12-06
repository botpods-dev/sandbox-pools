/**
 * On-the-fly leaf certificates for TLS interception. Signed by the deployment CA from ca.ts; the CA key
 * is only ever in this process (loaded from the egress-ca volume). Leaf contexts are cached in memory by host with
 * a bounded LRU and a maximum age.
 */
import { createPrivateKey, webcrypto } from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import * as x509 from "@peculiar/x509";
import { toPem, type LoadedCa } from "./ca";

const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } as const;
x509.cryptoProvider.set(webcrypto as unknown as Crypto);

export interface LeafIssuerOptions {
  maxEntries?: number;
  /** Cached leaf contexts are re-issued after this long (the cert itself is valid for 3x as long). */
  maxAgeMs?: number;
  now?: () => number;
}

export interface LeafIssuer {
  contextFor(host: string): Promise<tls.SecureContext>;
  /** PEM of the leaf for `host` (tests / diagnostics). */
  certFor(host: string): Promise<string>;
  readonly size: number;
}

export async function createLeafIssuer(ca: LoadedCa, opts: LeafIssuerOptions = {}): Promise<LeafIssuer> {
  const maxEntries = opts.maxEntries ?? 512;
  const maxAge = opts.maxAgeMs ?? 6 * 3600_000;
  const now = opts.now ?? Date.now;
  const caCert = new x509.X509Certificate(ca.certPem);
  const der = createPrivateKey(ca.keyPem).export({ type: "pkcs8", format: "der" });
  const caKey = await webcrypto.subtle.importKey("pkcs8", der, ALG, false, ["sign"]);
  // One leaf key pair for all hosts: it never leaves this process and per-host key generation is pure latency.
  const leafKeys = (await webcrypto.subtle.generateKey(ALG, true, ["sign", "verify"])) as CryptoKeyPair;
  const leafKeyPem = toPem("PRIVATE KEY", (await webcrypto.subtle.exportKey("pkcs8", leafKeys.privateKey)) as ArrayBuffer);

  interface Entry { ctx: tls.SecureContext; pem: string; at: number }
  const cache = new Map<string, Entry>(); // insertion order = LRU order
  const inflight = new Map<string, Promise<Entry>>();

  async function issue(host: string): Promise<Entry> {
    const serial = Buffer.from(webcrypto.getRandomValues(new Uint8Array(16))).toString("hex").replace(/^([89a-f])/, "0$1");
    const t = now();
    const cert = await x509.X509CertificateGenerator.create({
      serialNumber: serial,
      subject: `CN=${host.length <= 64 ? host.replace(/[,+="\\<>#;]/g, "") : "pool-egress"}`,
      issuer: caCert.subject,
      notBefore: new Date(t - 5 * 60_000),
      notAfter: new Date(t + maxAge * 3),
      signingAlgorithm: ALG,
      publicKey: leafKeys.publicKey,
      signingKey: caKey as unknown as CryptoKey,
      extensions: [
        new x509.BasicConstraintsExtension(false, undefined, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
        new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth], false),
        new x509.SubjectAlternativeNameExtension([{ type: net.isIP(host) ? "ip" : "dns", value: host }], false),
        await x509.AuthorityKeyIdentifierExtension.create(caCert, false),
      ],
    });
    const pem = cert.toString("pem") + "\n";
    return { ctx: tls.createSecureContext({ key: leafKeyPem, cert: pem }), pem, at: t };
  }

  async function entryFor(rawHost: string): Promise<Entry> {
    const host = rawHost.toLowerCase().replace(/^\[|\]$/g, "");
    const hit = cache.get(host);
    if (hit && now() - hit.at < maxAge) {
      cache.delete(host);
      cache.set(host, hit);
      return hit;
    }
    let p = inflight.get(host);
    if (!p) {
      p = issue(host).then((e) => {
        cache.delete(host);
        cache.set(host, e);
        while (cache.size > maxEntries) cache.delete(cache.keys().next().value as string);
        return e;
      }).finally(() => inflight.delete(host));
      inflight.set(host, p);
    }
    return p;
  }

  return {
    contextFor: async (h) => (await entryFor(h)).ctx,
    certFor: async (h) => (await entryFor(h)).pem,
    get size() {
      return cache.size;
    },
  };
}
