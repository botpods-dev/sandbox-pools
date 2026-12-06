/**
 * Job/epoch fencing bookkeeping (provider independent).
 *
 * Workspace semantics: a session attaches to a sandbox with an epoch allocated by
 * the platform. A newer epoch supersedes the older attachment (the replaced execution's tagged jobs are
 * killed); spawn with a context epoch that is not the attached one is `stale_epoch`; detach with the
 * attached epoch removes the attachment and kills only that (session, epoch)'s tagged jobs; a detach with
 * any other epoch is a no-op marked stale.
 */
export interface Attachment {
  sessionId: string;
  epoch: number;
}

export class FenceTable {
  /** sandbox key -> session -> epoch */
  private map = new Map<string, Map<string, number>>();

  private forKey(k: string, create = false): Map<string, number> | undefined {
    let m = this.map.get(k);
    if (!m && create) {
      m = new Map();
      this.map.set(k, m);
    }
    return m;
  }

  /** Replace everything known for a key (reconcile). */
  load(sandboxKey: string, attachments: Attachment[]): void {
    const m = new Map<string, number>();
    for (const a of attachments) m.set(a.sessionId, a.epoch);
    if (m.size) this.map.set(sandboxKey, m);
    else this.map.delete(sandboxKey);
  }

  list(sandboxKey: string): Attachment[] {
    return [...(this.forKey(sandboxKey)?.entries() ?? [])].map(([sessionId, epoch]) => ({ sessionId, epoch }));
  }

  current(sandboxKey: string, sessionId: string): number | undefined {
    return this.forKey(sandboxKey)?.get(sessionId);
  }

  /**
   * Record an attachment. Returns the superseded epoch (jobs of that epoch must be killed), `undefined`
   * when nothing was superseded, and `"stale"` when a newer epoch is already attached (ignored).
   */
  attach(sandboxKey: string, sessionId: string, epoch: number): { superseded?: number; stale?: boolean } {
    const m = this.forKey(sandboxKey, true)!;
    const cur = m.get(sessionId);
    if (cur !== undefined && cur > epoch) return { stale: true };
    m.set(sessionId, epoch);
    return cur !== undefined && cur !== epoch ? { superseded: cur } : {};
  }

  /** Detach fence. `detached` only when the epoch matches the attached one. */
  detach(sandboxKey: string, sessionId: string, epoch: number): { detached: boolean; stale: boolean } {
    const m = this.forKey(sandboxKey);
    const cur = m?.get(sessionId);
    if (cur === undefined) return { detached: false, stale: false };
    if (cur !== epoch) return { detached: false, stale: true };
    m!.delete(sessionId);
    if (m!.size === 0) this.map.delete(sandboxKey);
    return { detached: true, stale: false };
  }

  /** True when a spawn carrying this context may proceed. */
  allows(sandboxKey: string, ctx: { sessionId: string; epoch: number } | undefined): boolean {
    if (!ctx) return true;
    return this.current(sandboxKey, ctx.sessionId) === ctx.epoch;
  }

  drop(sandboxKey: string): void {
    this.map.delete(sandboxKey);
  }
}
