export interface LivePlaceholder {
  placeholder: string;
  runId: string;
  secretName: string;
  allowedHosts: string[];
  expiresAt: number;
  /** Echoed back when resolving the secret so the platform can reject a stale mapping; null when unknown. */
  revision?: number | null;
  /** Owning session, when the row is tagged with one. */
  sessionId?: string;
}

export interface EgressSnapshot {
  /**
   * Pass-through allowlist: enforced only when configured. Ordinary traffic is allowed by default (so this is
   * normally empty) and responses are scrubbed while secrets are live, while placeholder delivery stays
   * restricted to each placeholder's own hosts.
   */
  allowedHosts: string[];
  placeholders: LivePlaceholder[];
  /** The session the intercepted container belongs to. */
  owner: { sessionId: string; userId: string; tenantId: string };
}

/** Events the egress core reports to its `record` callback. */
export type SecurityEventKind = "proxy_block" | "body_unscanned" | "redaction_hit";

export interface SecurityEvent {
  kind: SecurityEventKind;
  /** Optional free-form detail. */
  detail?: string;
  host: string;
}
