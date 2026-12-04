// In-container browser action service core (protocol v1).
// Pure logic over a Playwright-shaped `launch()`; server.mjs wires the real one.
// Fixed vocabulary only: no evaluate-string, no CDP relay, no exec.

const MAX_SELECTOR = 500;
const MAX_TEXT = 100_000;
const MAX_SESSIONS = 1;

// Page-side functions. Serialized by Playwright: no closed-over helpers.
export function supportedSecretField(el) {
  return el.isConnected && el.ownerDocument.defaultView === globalThis &&
    (el.tagName === "TEXTAREA" || (el.tagName === "INPUT" &&
      ["text", "password", "email", "search", "tel", "url", "number"].includes(el.type ?? ""))) &&
    !el.disabled && !el.readOnly && !el.matches(":disabled");
}
export function stabilizeSecretField() {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), 1000);
    requestAnimationFrame(() => requestAnimationFrame(() => { clearTimeout(timer); resolve(true); }));
  });
}
export function secretFieldReady(el) {
  return el.isConnected && el.ownerDocument.defaultView === globalThis &&
    (el.tagName === "TEXTAREA" || (el.tagName === "INPUT" &&
      ["text", "password", "email", "search", "tel", "url", "number"].includes(el.type ?? ""))) &&
    !el.disabled && !el.readOnly && !el.matches(":disabled") &&
    el.ownerDocument.activeElement === el && el.value === "";
}
export function snapshotInPage() {
  const interactive = document.querySelectorAll("a, button, input, select, textarea, [role='button']");
  const elements = [];
  interactive.forEach((el, index) => {
    if (index >= 200) return;
    const tag = el.tagName.toLowerCase();
    const id = el.id ? `#${el.id}` : "";
    const name = el.getAttribute("name") ? `[name='${el.getAttribute("name")}']` : "";
    const text = (el.textContent ?? "").trim().replace(/\s+/g, " ").slice(0, 80);
    const type = el.getAttribute("type") ? `[type='${el.getAttribute("type")}']` : "";
    elements.push({ selector: `${tag}${id}${name}${type}`, text });
  });
  return { title: document.title, url: location.href, elements };
}

const fail = (error) => ({ ok: false, error });
/**
 * Fixed-class diagnostic for an unexpected driver failure. Never the
 * driver message: it can quote page text or typed values. Only the op, the
 * error constructor name (closed identifier shape) and a Chromium net error
 * token (net::ERR_*, a fixed code) are surfaced.
 */
export function failureClass(req, error) {
  const op = typeof req?.op === "string" && /^[a-z_]{1,32}$/.test(req.op) ? req.op : "unknown";
  const name = error instanceof Error && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : "NonError";
  const net = error instanceof Error ? /net::ERR_[A-Z0-9_]{1,60}/.exec(error.message)?.[0] : undefined;
  return net ? `${op}:${name}:${net}` : `${op}:${name}`;
}

/** Only web URLs are ever opened as tabs (restore). */
const isWebUrl = (url) => /^https?:\/\//i.test(url);
const str = (v, max = MAX_TEXT) => {
  if (typeof v !== "string" || v.length > max) throw new Error("invalid argument");
  return v;
};
const selectorArg = (v) => {
  const s = str(v, MAX_SELECTOR);
  if (s.length === 0 || s.includes("\0")) throw new Error("invalid argument");
  return s;
};
const originOf = (url) => { try { return new URL(url).origin; } catch { return null; } };

/**
 * @param launch async (storageState?) => { context, page, close() } over Playwright
 */
export function createBrowserService({ launch }) {
  const sessions = new Map(); // browser id -> state
  const pending = new Map(); // browser id -> launch promise (slot reserved before any await)

  /** Serialize storage swaps and close per browser; each context is disposed exactly once. */
  function locked(s, fn) {
    const run = (s.chain ?? Promise.resolve()).then(fn, fn);
    s.chain = run.catch(() => undefined);
    return run;
  }

  /**
   * One-time manual storageState seed applied to the LIVE persistent
   * context (cookies via addCookies, localStorage via a per-origin page
   * visit). No relaunch: the profile directory is the persistent state,
   * and the seed merges into it once.
   */
  async function applySeed(s, storageState) {
    const state = JSON.parse(storageState);
    const cookies = Array.isArray(state?.cookies) ? state.cookies : [];
    if (cookies.length > 0) await s.context.addCookies(cookies);
    const origins = Array.isArray(state?.origins) ? state.origins : [];
    for (const entry of origins) {
      const origin = typeof entry?.origin === "string" ? entry.origin : "";
      if (!isWebUrl(origin)) continue;
      const items = Array.isArray(entry?.localStorage) ? entry.localStorage : [];
      if (items.length === 0) continue;
      const seedPage = await s.context.newPage();
      try {
        await seedPage.goto(origin, { waitUntil: "domcontentloaded" });
        await seedPage.evaluate((pairs) => {
          for (const { name, value } of pairs) globalThis.localStorage.setItem(name, value);
        }, items.filter((i) => typeof i?.name === "string" && typeof i?.value === "string"));
      } finally {
        await seedPage.close().catch(() => undefined);
      }
    }
  }

  async function attach(id, storageState) {
    const s = sessions.get(id);
    if (!s || s.closed) throw new Error("unknown browser");
    if (storageState !== undefined) {
      await locked(s, async () => {
        if (s.closed) throw new Error("unknown browser");
        await applySeed(s, storageState);
        s.navGen += 1;
        invalidateField(s);
      });
    }
    return s;
  }

  function bind(s, handle) {
    s.close = handle.close;
    s.context = handle.context;
    s.page = handle.page;
    s.browserVersion = handle.browserVersion ?? null;
    s.navGen += 1;
    invalidateField(s);
    s.statuses = new Map();
    s.cdp = null;
    // Any main-frame navigation invalidates the prepared secret field.
    handle.page.on("framenavigated", (frame) => {
      if (frame === handle.page.mainFrame()) { s.navGen += 1; invalidateField(s); }
    });
  }

  function invalidateField(s) {
    const f = s.field;
    s.field = null;
    if (f) void f.el.dispose().catch(() => undefined);
  }

  async function cdp(s) {
    if (s.cdp) return s.cdp;
    s.cdp = (async () => {
      const session = await s.context.newCDPSession(s.page);
      session.on("Network.responseReceived", (e) => {
        if (e.type === "Document" && e.frameId && e.loaderId && typeof e.response?.status === "number") {
          s.statuses.set(`${e.frameId}|${e.loaderId}`, e.response.status);
          if (s.statuses.size > 50) s.statuses.delete(s.statuses.keys().next().value);
        }
      });
      await session.send("Network.enable");
      return session;
    })();
    return s.cdp;
  }

  function liveField(s, handle) {
    const f = s.field;
    // Handle, navigation generation and element must all still be the prepared ones.
    if (!f || f.id !== handle || f.gen !== s.navGen) throw new Error("secret field fill failed");
    return f;
  }

  async function page(s, req) {
    const p = s.page;
    switch (req.op) {
      case "goto": {
        const url = str(req.url, 4000);
        // Prime document-status tracking BEFORE navigating, so the first main-frame loader is correlated.
        await cdp(s);
        await p.goto(url);
        return {};
      }
      case "title": return { title: await p.title() };
      case "click": await p.click(selectorArg(req.selector)); return {};
      case "fill": await p.fill(selectorArg(req.selector), str(req.text)); return {};
      case "focus": await p.focus(selectorArg(req.selector)); return {};
      case "select": await p.selectOption(selectorArg(req.selector), str(req.value, 2000)); return {};
      case "back": await p.goBack(); return { title: await p.title() };
      case "screenshot": return { png: (await p.screenshot()).toString("base64") };
      case "snapshot": return { page: await p.evaluate(snapshotInPage) };
      case "storage_state": return { state: await s.context.storageState() };
      case "main_loader": {
        const session = await cdp(s);
        const { frameTree } = await session.send("Page.getFrameTree");
        const f = frameTree.frame;
        return { loader: { frameId: f.id, loaderId: f.loaderId, url: f.url, status: s.statuses.get(`${f.id}|${f.loaderId}`) ?? null } };
      }
      case "field_open": {
        invalidateField(s);
        const handles = await p.mainFrame().$$(selectorArg(req.selector));
        if (handles.length !== 1) { await Promise.all(handles.map((h) => h.dispose().catch(() => undefined))); throw new Error("secret field fill failed"); }
        const el = handles[0];
        if ((await el.ownerFrame()) !== p.mainFrame()) { await el.dispose().catch(() => undefined); throw new Error("secret field fill failed"); }
        const id = crypto.randomUUID();
        s.field = { id, el, gen: s.navGen };
        return { handle: id };
      }
      case "field_prepare": {
        const f = liveField(s, str(req.handle, 100));
        if (!(await f.el.evaluate(supportedSecretField))) return { value: false };
        await f.el.fill("", { timeout: 1000 });
        const ok = await f.el.evaluate(stabilizeSecretField);
        liveField(s, f.id);
        return { value: ok === true };
      }
      case "field_ready": {
        const f = liveField(s, str(req.handle, 100));
        const ok = await f.el.evaluate(secretFieldReady);
        liveField(s, f.id);
        return { value: ok === true };
      }
      case "field_insert": {
        // Bounded guarded insert: exact prepared handle, same navigation
        // generation, authorized origin, field still ready, checked in this one
        // operation. A navigation between the final check and the keystroke is
        // an acknowledged residual race (the caller re-checks the origin after).
        const f = liveField(s, str(req.handle, 100));
        const expected = str(req.expectedOrigin, 2000);
        const text = str(req.text);
        if (originOf(p.url()) !== expected) return { status: "origin_changed_pre" };
        if (!(await f.el.evaluate(secretFieldReady))) throw new Error("secret field fill failed");
        liveField(s, f.id);
        if (originOf(p.url()) !== expected) return { status: "origin_changed_pre" };
        await p.keyboard.insertText(text);
        return { status: "typed" };
      }
      case "field_dispose": invalidateField(s); return {};
      default: throw new Error("unknown operation");
    }
  }

  return {
    /** True while a browser is live or launching (the profile must not be exported or restored). */
    busy() {
      return sessions.size + pending.size > 0;
    },
    /** Dispatch one already-authenticated, size-checked request object. */
    async handle(req) {
      try {
        if (!req || typeof req !== "object" || req.v !== 1 || typeof req.op !== "string") return fail("bad request");
        switch (req.op) {
          case "ping": return { ok: true };
          case "session_create": {
            const id = str(req.browser, 100);
            if (sessions.has(id) || pending.has(id) || sessions.size + pending.size >= MAX_SESSIONS) return fail("browser limit reached");
            const s = { navGen: 0, field: null, statuses: new Map(), cdp: null };
            const tabs = Array.isArray(req.tabs) ? req.tabs.filter((t) => typeof t === "string" && isWebUrl(t)) : [];
            // Reserve synchronously, so a concurrent create cannot pass the limit while this one awaits launch.
            const launching = (async () => {
              bind(s, await launch());
              sessions.set(id, s);
              // Reopen the saved tabs in the restored profile.
              // The FIRST tab reuses the launch page: that page is the one every
              // action and snapshot targets (s.page), so opening all tabs as new
              // pages would leave the browser looking at the blank launch page.
              for (const [i, url] of tabs.entries()) {
                const tab = i === 0 ? s.page : await s.context.newPage();
                await tab.goto(url).catch(() => undefined); // a dead tab never fails the restore
              }
            })();
            pending.set(id, launching);
            try {
              await launching;
            } finally {
              pending.delete(id);
            }
            return { ok: true };
          }
          case "tabs": {
            const s = [...sessions.values()][0];
            if (!s) return fail("unknown browser");
            return { ok: true, tabs: s.context.pages().map((p) => p.url()).filter(isWebUrl) };
          }
          case "profile_freeze": {
            // Save-before-idle: close the persistent context so Chromium
            // flushes the profile to disk, then report the open web tabs and
            // the Chromium build (restore compatibility travels in the manifest).
            const s = [...sessions.values()][0];
            if (!s) return fail("no_live_browser");
            const tabs = s.context.pages().map((p) => p.url()).filter(isWebUrl);
            const browserVersion = s.browserVersion ?? null;
            for (const id of [...sessions.keys()]) sessions.delete(id);
            s.closed = true;
            invalidateField(s);
            await locked(s, () => s.close().catch(() => undefined));
            return { ok: true, tabs, browserVersion };
          }
          case "session_attach": {
            const s = await attach(str(req.browser, 100), req.storageState === undefined ? undefined : str(req.storageState, 4_000_000));
            return { ok: true, url: s.page.url() };
          }
          case "session_list": return { ok: true, browsers: [...sessions.keys()] };
          case "session_close": {
            const id = str(req.browser, 100);
            if (pending.has(id)) await pending.get(id).catch(() => undefined);
            const s = sessions.get(id);
            sessions.delete(id);
            if (s) {
              s.closed = true;
              invalidateField(s);
              // Waits behind any in-flight attach, then closes whichever context is bound.
              await locked(s, () => s.close().catch(() => undefined));
            }
            return { ok: true };
          }
          default: {
            const s = sessions.get(str(req.browser, 100));
            if (!s) return fail("unknown browser");
            const out = await page(s, req);
            return { ok: true, url: s.page.url(), ...out };
          }
        }
      } catch (error) {
        // Fixed messages only: driver errors can quote page text or typed values.
        const known = ["invalid argument", "unknown browser", "unknown operation", "secret field fill failed", "no_live_browser"];
        const m = error instanceof Error ? error.message : "";
        return fail(known.includes(m) ? m : `browser action failed (${failureClass(req, error)})`);
      }
    },
  };
}
