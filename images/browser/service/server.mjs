// Private action service entrypoint (protocol v1). Authenticates BEFORE parsing.
// ONE persistent Chromium context on the profile directory; the profile
// archive/restore endpoints export that directory to the caller and
// restore it from an archive the caller sends.
import http from "node:http";
import { timingSafeEqual } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { chromium } from "playwright-core";
import { createBrowserService } from "./page-adapter.mjs";
import { trustInterceptionCa } from "./ca-trust.mjs";
import { createProfileArchive, restoreProfileArchive, ArchiveError } from "./profile-archive.mjs";

const token = process.env.BROWSER_SERVICE_TOKEN ?? "";
const port = Number(process.env.BROWSER_SERVICE_PORT ?? 3000);
if (token.length < 64) { console.error("BROWSER_SERVICE_TOKEN missing"); process.exit(1); }
delete process.env.BROWSER_SERVICE_TOKEN; // children and page-reachable env never see it
const expected = Buffer.from(`Bearer ${token}`);
const MAX_BODY = 256 * 1024;

// The ONE persistent profile. Lives on the container's disk; it is lost
// with the container unless the caller exports it.
const PROFILE_DIR = process.env.BROWSER_PROFILE_DIR ?? "/tmp/profile";
// Compressed bundle cap, set by the caller through the container env (default 16 MiB). Typed "profile_oversized" above it.
const MAX_BUNDLE_BYTES = Number(process.env.BROWSER_PROFILE_MAX_BYTES ?? 16 * 1024 * 1024);
// Archive-bomb bounds on extraction (operational safety, typed failures).
const MAX_UNPACKED_BYTES = Number(process.env.BROWSER_PROFILE_MAX_UNPACKED_BYTES ?? 4 * MAX_BUNDLE_BYTES);
const MAX_MEMBERS = Number(process.env.BROWSER_PROFILE_MAX_MEMBERS ?? 50_000);

let context = null;
const service = createBrowserService({
  async launch() {
    // Sandbox stays ON. If Chromium cannot sandbox on this host fix the host; do not disable the sandbox.
    // Allowlist, not a copy: Chrome and its children never see service secrets.
    const env = {};
    for (const k of ["PATH", "PLAYWRIGHT_BROWSERS_PATH", "HOME", "LANG"]) if (process.env[k] !== undefined) env[k] = process.env[k];
    if (!context) {
      // Trust the interception CA before the first page can load, on EVERY launch:
      // a restored profile is a new NSS store that must never trust a stale CA.
      trustInterceptionCa();
      // channel "chromium" = full Chromium (new headless).
      // One persistent context on the profile directory: cookies, storage and
      // cache live in it and are exactly what the archive captures on close.
      try {
        context = await chromium.launchPersistentContext(PROFILE_DIR, {
          channel: "chromium",
          chromiumSandbox: true,
          env,
          args: ["--disable-dev-shm-usage"],
          acceptDownloads: false,
        });
      } catch (err) {
        // Launch handles no page content, so the error message is safe to log. Page actions keep fixed messages only.
        console.error(JSON.stringify({ level: "error", event: "browser_launch_failed", name: err?.name ?? "Error", message: String(err?.message ?? err).slice(0, 2000) }));
        throw err;
      }
      context.on("close", () => { context = null; });
      // Only web schemes; file:, chrome:, devtools: and similar never load.
      await context.route((url) => !/^(https?|about|data|blob):/i.test(url.toString()) ? true : false, (route) => route.abort());
    }
    const page = context.pages()[0] ?? (await context.newPage());
    return { context, page, close: () => context.close(), browserVersion: context.browser()?.version() ?? null };
  },
});

/** Chromium build version of THIS image, for the restore compatibility check. */
function imageBrowserVersion() {
  try {
    const out = execFileSync(chromium.executablePath(), ["--version"], { timeout: 10_000, killSignal: "SIGKILL" }).toString("utf8");
    const m = out.match(/(\d+\.\d+\.\d+\.\d+)/);
    return m ? m[1] : null;
  } catch {
    return null;
  }
}

http.createServer((req, res) => {
  const send = (status, body) => { res.writeHead(status, { "content-type": "application/json" }); res.end(body); };
  const got = Buffer.from(req.headers.authorization ?? "");
  if (got.length !== expected.length || !timingSafeEqual(got, expected)) return send(401, '{"ok":false}');

  // Profile archive: stream the compressed profile. Only while no browser
  // is live (a frozen/closed profile is a stable on-disk state).
  if (req.method === "GET" && req.url === "/v1/profile-archive") {
    if (service.busy()) return send(409, '{"ok":false,"error":"profile_busy"}');
    if (!fs.existsSync(PROFILE_DIR)) return send(404, '{"ok":false,"error":"profile_missing"}');
    res.writeHead(200, { "content-type": "application/gzip" });
    const stream = createProfileArchive(PROFILE_DIR);
    stream.on("error", () => res.destroy());
    stream.pipe(res);
    return;
  }

  // Profile restore: capped body, validated members, fresh-dir extract,
  // atomic swap. The browser build must match the bundle's recorded version.
  if (req.method === "POST" && req.url === "/v1/profile-restore") {
    if (service.busy()) return send(409, '{"ok":false,"error":"profile_busy"}');
    // Bundle-vs-image Chromium build compatibility. The version travels in the
    // x-expected-browser header (the container's transport contract). Fail
    // CLOSED: an expected version the image cannot confirm refuses the restore.
    const expectedVersion = req.headers["x-expected-browser"];
    if (typeof expectedVersion === "string" && expectedVersion !== "") {
      const imageVersion = imageBrowserVersion();
      if (imageVersion === null) return send(409, '{"ok":false,"error":"browser_version_unknown"}');
      if (expectedVersion !== imageVersion) return send(409, '{"ok":false,"error":"browser_version_mismatch"}');
    }
    const chunks = []; let size = 0; let over = false;
    // Keep draining after the cap so the typed error can actually be sent.
    req.on("data", (c) => { size += c.length; if (size > MAX_BUNDLE_BYTES) { over = true; chunks.length = 0; } else if (!over) chunks.push(c); });
    req.on("end", async () => {
      if (over) return send(413, '{"ok":false,"error":"profile_oversized"}');
      try {
        await restoreProfileArchive(Buffer.concat(chunks), PROFILE_DIR, { maxUnpackedBytes: MAX_UNPACKED_BYTES, maxMembers: MAX_MEMBERS });
        send(200, '{"ok":true}');
      } catch (error) {
        const code = error instanceof ArchiveError ? error.message : "profile_restore_failed";
        send(422, JSON.stringify({ ok: false, error: code }));
      }
    });
    return;
  }

  if (req.method !== "POST" || req.url !== "/v1") return send(404, '{"ok":false}');
  const chunks = []; let size = 0; let over = false;
  req.on("data", (c) => { size += c.length; if (size > MAX_BODY) { over = true; req.destroy(); } else chunks.push(c); });
  req.on("end", async () => {
    if (over) return;
    let parsed;
    try { parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return send(400, '{"ok":false}'); }
    send(200, JSON.stringify(await service.handle(parsed)));
  });
}).listen(port, "0.0.0.0");
