/**
 * Structured egress log. Only copies known keys. Request URLs, headers, and
 * bodies are not fields of this event, so they cannot be logged by accident.
 * There is no secret-pattern redaction anywhere in the egress core: a regex over
 * free text is not real protection, so free text (error messages, upstream
 * content) is never logged in the first place.
 */
const ALLOWED_KEYS = new Set([
  "message",
  "host",
  "method",
  "status",
  "blocked",
  "urlSwapped",
  "headerSwapped",
  "bodySwapped",
  "scrubbed",
  "bodyScan",
  "websocket",
]);

export interface EgressLogEvent {
  message: "egress";
  host: string;
  method: string;
  status: number;
  blocked: boolean;
  urlSwapped: boolean;
  headerSwapped: boolean;
  bodySwapped: boolean;
  scrubbed: boolean;
  bodyScan: "scanned" | "skipped" | "empty";
  websocket: boolean;
}

export function egressLog(event: EgressLogEvent): void {
  const safe: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(event)) {
    if (!ALLOWED_KEYS.has(key)) continue;
    if (typeof value === "string") {
      safe[key] = value.slice(0, 200);
      continue;
    }
    if (typeof value === "number" || typeof value === "boolean") safe[key] = value;
  }
  console.log(JSON.stringify(safe));
}

