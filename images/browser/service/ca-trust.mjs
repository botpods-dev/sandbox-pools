// Trust the per-instance interception CA for Chromium.
// NODE_EXTRA_CA_CERTS and SSL_CERT_FILE do not reach Chromium. We use the legacy
// $HOME/.pki/nssdb location on purpose: current Chromium's default store moved, but
// an existing legacy NSS DB is still honored (see
// https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md).
// HOME is service-owned (/tmp), so the store is rebuilt from scratch on every
// call: certutil -A with a changed CA under the same nickname ADDS a second
// trusted entry rather than replacing the first, so a surviving store could
// trust a stale CA. Exactly one CA is ever trusted. Certificate validation stays
// on for everything else (no ignore-errors flag anywhere).
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync } from "node:fs";

export const CA_PATH = "/etc/browser-ca/pool-ca.crt";
// A hung certutil is killed; a null status (timeout or signal) counts as failure, so setup fails closed.
export const CERTUTIL_TIMEOUT_MS = 10_000;
const NICK = "pool-ca";

const defaults = {
  exists: (p) => existsSync(p),
  rm: (p) => rmSync(p, { recursive: true, force: true }),
  mkdir: (p) => mkdirSync(p, { recursive: true, mode: 0o700 }),
  run: (cmd, args) => spawnSync(cmd, args, { stdio: "ignore", timeout: CERTUTIL_TIMEOUT_MS, killSignal: "SIGKILL", env: { PATH: process.env.PATH ?? "/usr/bin:/bin" } }).status,
};

/** Fixed message on any failure: the caller fails closed and never launches Chromium. */
export function trustInterceptionCa({ home = process.env.HOME ?? "/tmp", caPath = CA_PATH, ...io } = {}) {
  const { exists, rm, mkdir, run } = { ...defaults, ...io };
  if (!exists(caPath)) throw new Error("interception CA not present");
  const dir = `${home}/.pki/nssdb`;
  rm(dir); // never reuse a store that may hold an older CA
  mkdir(dir);
  const db = `sql:${dir}`;
  if (run("certutil", ["-d", db, "-N", "--empty-password"]) !== 0) throw new Error("nss database setup failed");
  if (run("certutil", ["-d", db, "-A", "-t", "C,,", "-n", NICK, "-i", caPath]) !== 0) {
    throw new Error("interception CA import failed");
  }
}
