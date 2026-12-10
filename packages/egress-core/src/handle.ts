import { BROWSER_CONSUMER, CONSUMER_HEADER, CONTAINER_HEADER, MCP_CONSUMER, SANDBOX_HEADER, SHARED_WORKSPACE, WORKSPACE_HEADER } from "./identity";
import { egressLog, type EgressLogEvent } from "./log";
import {
  blockedResponse,
  findPlaceholderTokens,
  findPlaceholdersInBytes,
  isWebsocketUpgrade,
  loadBody,
  MAX_SCAN_BYTES,
  MIN_SCRUB_VALUE_BYTES,
  normalizeHost,
  prefixAndRest,
  readCapped,
  replaceAll,
  replaceAllBytes,
  scrubPairs,
  stripHopByHop,
  type Replacement,
} from "./policy";
import type { EgressSnapshot, LivePlaceholder, SecurityEventKind } from "./types";

const SANDBOX_NAME = /^[a-z0-9-]{1,64}$/;
const MAX_PLACEHOLDERS = 32;

export interface EgressDeps {
  load(sandboxName: string): Promise<EgressSnapshot>;
  record(sandboxName: string, kind: SecurityEventKind, host: string): Promise<void>;
  /** Shared-workspace variants of load/record. A shared request without these deps fails closed (502). */
  loadShared?(workspaceKey: string): Promise<EgressSnapshot>;
  recordShared?(workspaceKey: string, kind: SecurityEventKind, host: string): Promise<void>;
  /** null on any failure: the caller turns it into a 502, never a swap. "stale": reload and retry once. */
  resolveSecret(
    secretName: string,
    runId: string,
    host: string,
    revision?: number | null,
    /**
     * "deliver" (default when omitted): the value will be swapped into this request, so the resolver may
     * restrict it to the secret's allowed hosts. "scrub": the value is only used to scrub the response and is
     * never placed in a request, so a resolver may release it for any host.
     */
    purpose?: "deliver" | "scrub",
  ): Promise<{ value: string } | "stale" | null>;
  fetchImpl(request: Request): Promise<Response>;
  now(): number;
  log?(event: EgressLogEvent): void;
  maxScanBytes?: number;
  streamResponses?: boolean;
  resolveSwap?: (token: string, host: string) => Promise<string>;
  /** Optional: resolve a request token for the actual destination host in one step (scan and swap). */
  prepareActual?: (token: string, host: string) => Promise<string>;
  validatePrepared?: (tokens: string[], host: string, actualTokens: string[]) => Promise<void>;
}

/** Builds a 101 response carrying only the given upstream socket (no upstream headers). Callers that serve WebSocket upgrades supply their own upgrade handling. */
export function websocketResponse(socket: unknown, protocol?: string): Response {
  return new Response(null, { status: 101, webSocket: socket, ...(protocol ? { headers: { "sec-websocket-protocol": protocol } } : {}) } as ResponseInit);
}

const TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
/** The one reflected upstream header: a single selected subprotocol that the container itself offered, else refused. */
function selectedProtocol(offered: string | null, selected: string | null): { ok: true; protocol?: string } | { ok: false } {
  if (selected === null) return { ok: true };
  const offers = (offered ?? "").split(",").map((t) => t.trim()).filter((t) => t.length > 0 && TOKEN_RE.test(t));
  const choice = selected.trim();
  return TOKEN_RE.test(choice) && offers.includes(choice) ? { ok: true, protocol: choice } : { ok: false };
}

export type EgressOutcome =
  | { type: "response"; response: Response }
  /** An accepted upstream socket; the caller completes the upgrade. */
  | { type: "websocket"; host: string; socket: unknown; protocol?: string }


/**
 * Placeholder swap, allowlist, and response scrub for one intercepted request.
 * Identity headers are removed before scanning. Nothing from the URL, headers,
 * or body is written to the log event.
 */
export async function handleEgressRequest(
  request: Request,
  deps: EgressDeps,
): Promise<EgressOutcome> {
  const log = deps.log ?? egressLog;
  const maxScanBytes = deps.maxScanBytes ?? MAX_SCAN_BYTES;
  const headers = new Headers(request.headers);
  const identity = takeIdentity(headers);
  const method = safeMethod(request.method);

  if (!identity) {
    log(eventFor("", method, { status: 403, blocked: true, bodyScan: "empty" }));
    return { type: "response", response: blockedResponse() };
  }

  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    log(eventFor("", method, { status: 403, blocked: true, bodyScan: "empty" }));
    return { type: "response", response: blockedResponse() };
  }

  const host = normalizeHost(url.hostname);
  if (!host) {
    await recordBlock(deps, identity, "invalid-host");
    log(eventFor("invalid-host", method, { status: 403, blocked: true, bodyScan: "empty" }));
    return { type: "response", response: blockedResponse() };
  }

  let snapshot = identity.shared
    ? (deps.loadShared ? await deps.loadShared(identity.sandboxName) : null)
    : await deps.load(identity.sandboxName);
  if (snapshot === null) {
    // Fail closed: a shared workspace without a shared lookup never swaps.
    log(eventFor("", method, { status: 502, blocked: false, bodyScan: "empty" }));
    return { type: "response", response: new Response("egress error", { status: 502 }) };
  }
  // Browser profile: the browser never consumes issued placeholders (secrets
  // reach it only through origin-checked fill_secret and stored sessions), so
  // the live set is empty. No secret read, no swap and no all-live response
  // scrub happen, and any placeholder-shaped token in an HTTP URL, header or
  // body fails the token-host check below (403, no upstream call). WebSocket
  // frames stay unscanned, exactly as for the workspace.
  const liveOf = (s: EgressSnapshot) =>
    identity.browser
      ? []
      : s.placeholders.filter(
          (row) => row.expiresAt > deps.now() && row.runId.length > 0 && row.placeholder.length > 0,
        );
  let live = liveOf(snapshot);
  // Ordinary pass-through is default-ALLOW - the allowlist restricts it only
  // when one is actually configured (normally the set is empty and nothing is
  // refused here). Secret
  // delivery stays strictly restricted regardless: the per-placeholder host
  // intersection below still 403s a token sent to an unauthorized host, and
  // responses are scrubbed whenever secrets are live.
  const allowed = new Set(snapshot.allowedHosts.map((item) => normalizeHost(item)).filter(isString));

  // Telemetry-safe host for EVERY event and log line below: the request host
  // is container-influenced text and can carry a secret or a placeholder
  // (e.g. as a subdomain). Raw only when it is a known configured value -
  // the session allowlist or a live placeholder's authorized hosts; anything
  // else is recorded as a short digest marker, correlatable without
  // persisting the value. The functional path (upstream fetch, websocket
  // connect) keeps the raw host.
  const knownHosts = new Set(allowed);
  for (const row of live) {
    for (const item of row.allowedHosts) {
      const normalized = normalizeHost(item);
      if (normalized) knownHosts.add(normalized);
    }
  }
  const eventHost = knownHosts.has(host) ? host : await hostMarker(host);

  if (allowed.size > 0 && !allowed.has(host)) {
    await recordBlock(deps, identity, eventHost);
    log(eventFor(eventHost, method, { status: 403, blocked: true, bodyScan: "empty" }));
    return { type: "response", response: blockedResponse() };
  }

  const websocket = isWebsocketUpgrade(url, headers);
  const headerScan = scanHeaders(headers);
  if (headerScan.placeholderInName || findPlaceholderTokens(host).length > 0) {
    await recordBlock(deps, identity, eventHost);
    log(eventFor(eventHost, method, { status: 403, blocked: true, bodyScan: "empty" }));
    return { type: "response", response: blockedResponse() };
  }

  const body = websocket ? { kind: "empty" as const } : await loadBody(request, maxScanBytes);
  const bodyScan = body.kind === "buffered" ? "scanned" : body.kind === "skipped" ? "skipped" : "empty";
  if (body.kind === "skipped" && (live.length > 0 || identity.browser)) {
    // Fail closed: a body too large to scan cannot be
    // checked for placeholders, so while the session holds live secrets it is
    // never forwarded unscanned. With no live placeholders there is nothing
    // to swap or leak and the request proceeds (documented behavior).
    await recordSecurity(deps, identity, "body_unscanned", eventHost);
    log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan }));
    return { type: "response", response: new Response("egress error", { status: 502 }) };
  }

  const bodyTokens = body.kind === "buffered" ? findPlaceholdersInBytes(body.bytes) : [];
  const urlTokens = findPlaceholderTokens(`${url.pathname}${url.search}${url.hash}`);
  const found = unique([...headerScan.tokens, ...urlTokens, ...bodyTokens]);
  if (found.length > MAX_PLACEHOLDERS) {
    await recordBlock(deps, identity, eventHost);
    log(eventFor(eventHost, method, { status: 403, blocked: true, bodyScan }));
    return { type: "response", response: blockedResponse() };
  }

  const byPlaceholder = new Map(live.map((row) => [row.placeholder, row]));
  const checkTokenHosts = (): boolean => {
    for (const token of found) {
      const row = byPlaceholder.get(token);
      const hosts = row ? row.allowedHosts.map((item) => normalizeHost(item)).filter(isString) : [];
      if (!row || !hosts.includes(host)) return false;
    }
    return true;
  };
  if (!checkTokenHosts()) {
    await recordBlock(deps, identity, eventHost);
    log(eventFor(eventHost, method, { status: 403, blocked: true, bodyScan }));
    return { type: "response", response: blockedResponse() };
  }

  // Every live placeholder's value is resolved, including on pass-through:
  // the response scrub must cover the session's live values
  // whether or not this request carried a token. Each read carries the run id,
  // the request host and the placeholder's revision. On a "stale" answer the
  // snapshot is reloaded once, token hosts are rechecked, and the read is
  // retried; a second "stale" is a 502.
  const prepared = new Set<string>();
  // Only secrets whose placeholder appears in this request are resolved for delivery; every other live secret is
  // resolved for scrubbing only (its value may never be swapped into the request).
  const resolveForRequest = async (name: string, run: string, host: string, revision?: number | null, purpose: "deliver" | "scrub" = "deliver") => {
    const token = live.find(p => p.secretName === name && p.runId === run)?.placeholder;
    if (token && found.includes(token) && Number.isSafeInteger(revision) && revision! > 0 && deps.prepareActual && deps.validatePrepared) {
      try { const value = await deps.prepareActual(token, host); prepared.add(token); return { value }; }
      catch { return null; }
    }
    return deps.resolveSecret(name, run, host, revision, purpose);
  };
  const deliveredKeys = () => new Set(found.map((t) => byPlaceholder.get(t)).filter((r): r is LivePlaceholder => r !== undefined).map((r) => `${r.runId}${r.secretName}`));
  let delivered = deliveredKeys();
  let secrets = await secretValues(live, host, resolveForRequest, delivered);
  if (secrets === "stale") {
    snapshot = identity.shared
      ? (deps.loadShared ? await deps.loadShared(identity.sandboxName) : null)
      : await deps.load(identity.sandboxName);
    if (snapshot === null) {
      log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan }));
      return { type: "response", response: new Response("egress error", { status: 502 }) };
    }
    live = liveOf(snapshot);
    const refreshedAllowed = new Set(
      snapshot.allowedHosts.map((item) => normalizeHost(item)).filter(isString),
    );
    if (refreshedAllowed.size > 0 && !refreshedAllowed.has(host)) {
      await recordBlock(deps, identity, eventHost);
      log(eventFor(eventHost, method, { status: 403, blocked: true, bodyScan: "empty" }));
      return { type: "response", response: blockedResponse() };
    }
    byPlaceholder.clear();
    for (const row of live) byPlaceholder.set(row.placeholder, row);
    if (!checkTokenHosts()) {
      await recordBlock(deps, identity, eventHost);
      log(eventFor(eventHost, method, { status: 403, blocked: true, bodyScan }));
      return { type: "response", response: blockedResponse() };
    }
    prepared.clear();
    delivered = deliveredKeys();
    secrets = await secretValues(live, host, resolveForRequest, delivered);
    if (secrets === "stale") secrets = null;
  }
  if (secrets === null) {
    log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan }));
    return { type: "response", response: new Response("egress error", { status: 502 }) };
  }

  if (websocket) {
    // Upstream WebSocket transport: the handshake passes the same identity, allowlist and
    // placeholder-host gates above, then the socket is connected to the REAL upstream and returned to the
    // container. Frames are neither scanned nor swapped. Placeholders in the handshake URL or headers are refused
    // (no swap is defined for them), and a non-101 upstream answer is never forwarded (its body cannot be scrubbed).
    if (found.length > 0 || method !== "GET") {
      await recordBlock(deps, identity, eventHost);
      log(eventFor(eventHost, method, { status: 403, blocked: true, bodyScan, websocket: true }));
      return { type: "response", response: blockedResponse() };
    }
    const upstreamUrl = new URL(url.toString());
    if (upstreamUrl.protocol === "ws:") upstreamUrl.protocol = "http:";
    else if (upstreamUrl.protocol === "wss:") upstreamUrl.protocol = "https:";
    const wsHeaders = stripHopByHop(headerScan.forwardable);
    wsHeaders.set("upgrade", "websocket");
    let upstream: Response;
    try {
      upstream = await deps.fetchImpl(new Request(upstreamUrl.toString(), { method: "GET", headers: wsHeaders, signal: request.signal, redirect: "manual" }));
    } catch {
      log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan, websocket: true }));
      return { type: "response", response: new Response("egress error", { status: 502 }) };
    }
    const socket = (upstream as Response & { webSocket?: unknown }).webSocket;
    if (upstream.status !== 101 || !socket) {
      await upstream.body?.cancel().catch(() => undefined);
      log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan, websocket: true }));
      return { type: "response", response: new Response("egress error", { status: 502 }) };
    }
    const chosen = selectedProtocol(headers.get("sec-websocket-protocol"), upstream.headers.get("sec-websocket-protocol"));
    if (!chosen.ok) {
      // A protocol the container never offered (or several): the upstream socket is closed, never relayed.
      try { const w = socket as WebSocket; w.accept(); w.close(1002, "protocol"); } catch { /* already closed */ }
      log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan, websocket: true }));
      return { type: "response", response: new Response("egress error", { status: 502 }) };
    }
    log(eventFor(eventHost, method, { status: 101, blocked: false, bodyScan, websocket: true }));
    return { type: "websocket", host, socket, ...(chosen.protocol ? { protocol: chosen.protocol } : {}) };
  }

  if (deps.resolveSwap) {
    // Scrub-only reads use a synthetic authorized host; a real delivery resolves the token for the actual request destination.
    for (const token of found) {
      if (prepared.has(token)) continue;
      const row=byPlaceholder.get(token)!;
      try {
        const actual=await deps.resolveSwap(token,host);
        if(actual !== secrets.get(`${row.runId}${row.secretName}`)) throw new Error("credential changed during scan");
      } catch { return {type:"response",response:new Response("credential delivery denied",{status:502})}; }
    }
  }
  // Guarantee: only values resolved for delivery are ever swapped into the request. A found token whose key is
  // not in `delivered` would hold a scrub-only value, so fail closed.
  for (const token of found) {
    const row = byPlaceholder.get(token)!;
    if (!delivered.has(`${row.runId}${row.secretName}`)) {
      log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan }));
      return { type: "response", response: new Response("egress error", { status: 502 }) };
    }
  }
  const swapPairs: Replacement[] = found.map((token) => {
    const row = byPlaceholder.get(token)!;
    return { from: token, to: secrets.get(`${row.runId}${row.secretName}`)! };
  });
  const scrub = scrubPairs(
    live.map((row) => ({
      value: secrets.get(`${row.runId}${row.secretName}`)!,
      placeholder: row.placeholder,
    })),
  );

  const swappedUrl = swapUrl(url, swapPairs);
  if (!swappedUrl) {
    log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan }));
    return { type: "response", response: new Response("egress error", { status: 502 }) };
  }
  const swappedHeaders = swapHeaderValues(headerScan.forwardable, swapPairs);
  const swappedBody = body.kind === "buffered" ? replaceAllBytes(body.bytes, swapPairs) : null;

  const urlSwapped = swappedUrl !== url.toString() && pairsUsed(url.toString(), swapPairs);
  const headerSwapped = headerValuesChanged(headerScan.forwardable, swappedHeaders, swapPairs);
  const bodySwapped = swappedBody !== null && !sameBytes(body.kind === "buffered" ? body.bytes : new Uint8Array(), swappedBody);

  const outbound = buildOutbound(request.method, swappedUrl, swappedHeaders, body, swappedBody, request.signal);
  if (deps.validatePrepared && live.length) {
    try {
      if (live.some(p => p.expiresAt <= deps.now())) throw new Error("credential expired during preparation");
      await deps.validatePrepared(live.map(p=>p.placeholder), host, found);
    }
    catch { return { type: "response", response: new Response("credential delivery denied", { status: 502 }) }; }
  }
  const upstream = await deps.fetchImpl(outbound);

  const scrubbed = await scrubResponse(upstream, scrub, maxScanBytes, deps.streamResponses);
  if (scrubbed.kind === "unscannable") {
    // Fail closed: the response cannot be scrubbed and the request carried
    // real values, so forwarding it could echo a secret back to the
    // container. Responses are only ever forwarded scrubbed or not at all
    // while secrets are live.
    await recordSecurity(deps, identity, "body_unscanned", eventHost);
    log(eventFor(eventHost, method, { status: 502, blocked: false, bodyScan, urlSwapped, headerSwapped, bodySwapped }));
    return { type: "response", response: new Response("egress error", { status: 502 }) };
  }
  log(
    eventFor(eventHost, method, {
      status: scrubbed.response.status,
      blocked: false,
      bodyScan,
      urlSwapped,
      headerSwapped,
      bodySwapped,
      scrubbed: scrubbed.scrubbed,
    }),
  );
  return { type: "response", response: scrubbed.kind === "scrubbed" ? scrubbed.response : new Response("egress error", { status: 502 }) };
}

function eventFor(
  host: string,
  method: string,
  extra: Partial<EgressLogEvent> & { status: number; blocked: boolean; bodyScan: EgressLogEvent["bodyScan"] },
): EgressLogEvent {
  return {
    message: "egress",
    host,
    method,
    status: extra.status,
    blocked: extra.blocked,
    urlSwapped: extra.urlSwapped ?? false,
    headerSwapped: extra.headerSwapped ?? false,
    bodySwapped: extra.bodySwapped ?? false,
    scrubbed: extra.scrubbed ?? false,
    bodyScan: extra.bodyScan,
    websocket: extra.websocket ?? false,
  };
}

function takeIdentity(headers: Headers): { sandboxName: string; containerId: string; browser: boolean; shared: boolean } | null {
  const consumer = headers.get(CONSUMER_HEADER);
  headers.delete(CONSUMER_HEADER);
  const workspace = headers.get(WORKSPACE_HEADER);
  headers.delete(WORKSPACE_HEADER);
  const sandboxName = headers.get(SANDBOX_HEADER) ?? "";
  const containerId = headers.get(CONTAINER_HEADER) ?? "";
  headers.delete(SANDBOX_HEADER);
  headers.delete(CONTAINER_HEADER);
  if (!SANDBOX_NAME.test(sandboxName) || containerId.length === 0 || containerId.length > 128) {
    return null;
  }
  if (consumer !== null && consumer !== BROWSER_CONSUMER && consumer !== MCP_CONSUMER) return null;
  if (workspace !== null && workspace !== SHARED_WORKSPACE) return null;
  return { sandboxName, containerId, browser: consumer === BROWSER_CONSUMER, shared: workspace === SHARED_WORKSPACE };
}

function safeMethod(method: string): string {
  return /^[A-Z]{1,16}$/.test(method) ? method : "UNKNOWN";
}

async function recordSecurity(deps: EgressDeps, identity: { sandboxName: string; shared: boolean }, kind: SecurityEventKind, host: string): Promise<void> {
  if (identity.shared) {
    if (deps.recordShared) await deps.recordShared(identity.sandboxName, kind, host.slice(0, 253));
    return;
  }
  await deps.record(identity.sandboxName, kind, host.slice(0, 253));
}

async function recordBlock(deps: EgressDeps, identity: { sandboxName: string; shared: boolean }, host: string): Promise<void> {
  const trimmed = host.slice(0, 253);
  if (identity.shared) {
    if (deps.recordShared) await deps.recordShared(identity.sandboxName, "proxy_block", trimmed);
    return;
  }
  await deps.record(identity.sandboxName, "proxy_block", trimmed);
}

/** Non-allowlisted hosts are logged as unlisted:<digest>, never raw. */
async function hostMarker(host: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(host));
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  return `unlisted:${hex.slice(0, 12)}`;
}

function scanHeaders(headers: Headers): {
  tokens: string[];
  placeholderInName: boolean;
  forwardable: Headers;
} {
  const tokens: string[] = [];
  let placeholderInName = false;
  const forwardable = new Headers();
  for (const [name, value] of headers) {
    if (findPlaceholderTokens(name).length > 0) placeholderInName = true;
    tokens.push(...findPlaceholderTokens(value));
    forwardable.append(name, value);
  }
  return { tokens, placeholderInName, forwardable };
}

async function secretValues(
  live: LivePlaceholder[],
  host: string,
  resolveSecret: (
    secretName: string,
    runId: string,
    host: string,
    revision?: number | null,
    purpose?: "deliver" | "scrub",
  ) => Promise<{ value: string } | "stale" | null>,
  delivered: Set<string>,
): Promise<Map<string, string> | "stale" | null> {
  const values = new Map<string, string>();
  for (const row of live) {
    // Cache key: run id plus secret name.
    const key = `${row.runId}${row.secretName}`;
    if (values.has(key)) continue;
    const result = await resolveSecret(row.secretName, row.runId, host, row.revision ?? null, delivered.has(key) ? "deliver" : "scrub");
    if (result === "stale") return "stale";
    if (result === null || result.value.length === 0) return null;
    // Fail closed on short values: below MIN_SCRUB_VALUE_BYTES the response
    // scrub cannot safely match them (a tiny token would eat the body), so a
    // value this short is never swapped into a request at all. The limit is
    // the scrub floor, not a storage policy - storing short secrets is fine,
    // using them through egress is not.
    if (new TextEncoder().encode(result.value).byteLength < MIN_SCRUB_VALUE_BYTES) return null;
    values.set(key, result.value);
  }
  return values;
}

function swapUrl(url: URL, pairs: Replacement[]): string | null {
  const next = replaceAll(url.toString(), pairs);
  try {
    const parsed = new URL(next);
    if (normalizeHost(parsed.hostname) !== normalizeHost(url.hostname)) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

function swapHeaderValues(headers: Headers, pairs: Replacement[]): Headers {
  const next = new Headers();
  for (const [name, value] of headers) {
    next.append(name, replaceAll(value, pairs));
  }
  return next;
}

function pairsUsed(input: string, pairs: Replacement[]): boolean {
  return pairs.some((pair) => input.includes(pair.from) && pair.to !== pair.from);
}

function headerValuesChanged(before: Headers, after: Headers, pairs: Replacement[]): boolean {
  if (pairs.length === 0) return false;
  const left = [...before.entries()].map(([, value]) => value).join("\n");
  const right = [...after.entries()].map(([, value]) => value).join("\n");
  return left !== right && pairs.some((pair) => left.includes(pair.from));
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  for (let i = 0; i < left.byteLength; i++) if (left[i] !== right[i]) return false;
  return true;
}


function buildOutbound(
  method: string,
  swappedUrl: string,
  headers: Headers,
  body: { kind: "empty" } | { kind: "buffered"; bytes: Uint8Array } | { kind: "skipped"; body: ReadableStream<Uint8Array> | null },
  swappedBody: Uint8Array | null,
  signal: AbortSignal,
): Request {
  const outboundHeaders = stripHopByHop(headers);
  // Forced identity: the scrub matches raw and common encoded forms, never a
  // compressed stream. A container-set Accept-Encoding is overridden; an
  // upstream that answers non-identity anyway is refused while secrets are
  // live (see scrubResponse).
  outboundHeaders.set("accept-encoding", "identity");
  let initBody: BodyInit | null = null;
  if (body.kind === "buffered") initBody = swappedBody ? bytesToBody(swappedBody) : null;
  else if (body.kind === "skipped") initBody = body.body;
  if (initBody === null || method === "GET" || method === "HEAD") {
    return new Request(swappedUrl, { method, headers: outboundHeaders, redirect: "manual", signal });
  }
  return new Request(swappedUrl, {
    method,
    headers: outboundHeaders,
    body: initBody,
    signal,
    redirect: "manual",
    // Required by the fetch spec for a streamed body; some runtimes ignore it.
    duplex: "half",
  } as RequestInit & { duplex: "half" });
}

type ScrubOutcome =
  | { kind: "scrubbed"; response: Response; scrubbed: boolean }
  /** Body could not be scanned and scrub pairs exist: the caller fails closed. */
  | { kind: "unscannable" };

async function scrubResponse(
  response: Response,
  pairs: Replacement[],
  maxScanBytes: number,
  streamResponses = false,
): Promise<ScrubOutcome> {
  const headers = new Headers();
  let scrubbed = false;
  for (const [name, value] of response.headers) {
    const next = replaceAll(value, pairs);
    if (next !== value) scrubbed = true;
    headers.append(name, next);
  }
  const done = (body: BodyInit | null): ScrubOutcome => ({
    kind: "scrubbed",
    response: new Response(body, { status: response.status, headers }),
    scrubbed,
  });
  const discard = async (): Promise<ScrubOutcome> => {
    // Best-effort: release the upstream body we are refusing to forward.
    if (response.body) await response.body.cancel().catch(() => {});
    return { kind: "unscannable" };
  };
  if (response.body === null) {
    return done(null);
  }
  // The scrub cannot match inside a compressed stream: refuse non-identity
  // encodings while secrets are live (we asked for identity; the upstream
  // did not obey).
  const encoding = response.headers.get("content-encoding");
  if (encoding !== null && encoding.trim().toLowerCase() !== "identity" && pairs.length > 0) {
    return discard();
  }
  if (streamResponses && response.headers.get("content-type")?.toLowerCase().startsWith("text/event-stream") && response.body) {
    headers.delete("content-length");
    let buffered = "";
    const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
    const encoder = new TextEncoder();
    const stream = response.body.pipeThrough(new TransformStream<Uint8Array,Uint8Array>({
      transform(chunk, controller) {
        buffered += decoder.decode(chunk, { stream: true });
        if (encoder.encode(buffered).byteLength > maxScanBytes) throw new Error("MCP event exceeds scan cap");
        let match: RegExpExecArray | null;
        while ((match = /\r?\n\r?\n/.exec(buffered))) {
          const end = match.index + match[0].length;
          controller.enqueue(encoder.encode(replaceAll(buffered.slice(0,end),pairs)));
          buffered = buffered.slice(end);
        }
      },
      flush(controller) { buffered += decoder.decode(); if (buffered) controller.enqueue(encoder.encode(replaceAll(buffered,pairs))); },
    }));
    return done(stream);
  }
  const declared = response.headers.get("content-length");
  if (declared !== null && Number(declared) > maxScanBytes) {
    // Over the scan limit: forwardable only when there is nothing to scrub.
    if (pairs.length > 0) return discard();
    return done(response.body);
  }
  const read = await readCapped(response.body, maxScanBytes);
  if (read.kind === "empty") {
    return done(null);
  }
  if (read.kind === "overflow") {
    if (pairs.length > 0) {
      await read.rest.cancel().catch(() => {});
      return { kind: "unscannable" };
    }
    return done(prefixAndRest(read.prefix, read.rest));
  }
  const next = replaceAllBytes(read.bytes, pairs);
  if (!sameBytes(read.bytes, next)) scrubbed = true;
  headers.delete("content-length");
  return done(bytesToBody(next));
}

function bytesToBody(bytes: Uint8Array): BodyInit {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

function isString(value: string | null): value is string {
  return value !== null;
}
