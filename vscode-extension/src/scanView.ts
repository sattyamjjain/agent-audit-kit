/**
 * What the workspace scan publishes, given what the language server shows.
 *
 * The scan and the server both report an open file's findings, in two diagnostic
 * collections, and VS Code lists every collection, so each would appear twice. The
 * scan's result is kept per file, and its collection leaves out the findings the
 * server accounts for on that file (the same rule id on the same line), one scan
 * entry per server entry, never more:
 *
 * - Hidden stays hidden. A finding the server reported since the scan is kept back
 *   even after the server stops reporting it, so a fix made in the buffer is not
 *   contradicted by the scan's older copy of the file.
 * - Clean means on disk. When the server publishes for an open file with no unsaved
 *   changes, it has checked what is on disk. For each key the server has reported,
 *   the stored result takes the server's current entries (copies, in the shared
 *   shape) in place of as many scan entries as the server ever accounted for, so a
 *   fixed finding leaves it and one a saved edit moved sits at its new line. Scan
 *   entries the server never accounted for stay.
 * - Partial rules. A rule the server runs on the file alone (`PARTIAL_RULES`) can be
 *   reported by `aak scan` where the server cannot see it, so its scan entries are
 *   hidden only while the server reports them now, and never leave the store.
 * - Closed. When the server clears a closed file, that file's hidden counts are
 *   dropped and the stored result shows: the last clean state, which is what is on
 *   disk, so a fix closed without saving shows the finding again.
 * - Server stopped, by `stop()` or by a crash. Every hidden count is dropped.
 *
 * Findings the server never reports, the cross-file ones a one-file check never
 * makes among them, always stay visible. The "scan finished" count comes from the
 * scan itself (`replace`), never from these updates.
 *
 * No `vscode` import: `npm test` runs it under plain Node (src/test/scanView.test.ts).
 */

/** A finding's rule id and 0-based line. */
export interface FindingKey {
  code: string;
  line: number;
}

/** Where the filtered entries go: the scan's diagnostic collection, in the extension. */
export interface ScanSink<D> {
  clear(): void;
  set(uri: string, entries: D[]): void;
}

/** A scan's counts for its message: every finding, and how many the server already shows. */
export interface ScanCounts {
  total: number;
  alreadyShown: number;
}

/** One publication of the server's diagnostics for a file, and the file's state then. */
export interface ServerPublication {
  uri: string;
  /** The document is still open (closing it makes the server clear the file). */
  open: boolean;
  /** The open document has unsaved changes, so the server checked the buffer, not the disk. */
  dirty: boolean;
}

type Counts = Map<string, number>;

function keyText(key: FindingKey): string {
  return `${key.code}\n${key.line}`;
}

/** A sink that ignores every call once disposed, so shutdown cannot write to a disposed collection. */
export function guardedSink<D>(target: ScanSink<D>): ScanSink<D> & { dispose(): void } {
  let disposed = false;
  return {
    clear() {
      if (!disposed) target.clear();
    },
    set(uri, entries) {
      if (!disposed) target.set(uri, entries);
    },
    dispose() {
      disposed = true;
    },
  };
}

/**
 * A language-client state listener that calls `onStopped` whenever the client
 * reaches `stoppedState`: on `stop()`, and when the server process dies, which
 * clears the client's diagnostics without a publication.
 */
export function whenStopped(stoppedState: unknown, onStopped: () => void): (event: { newState: unknown }) => void {
  return (event) => {
    if (event.newState === stoppedState) {
      onStopped();
    }
  };
}

export class ScanView<D> {
  private results = new Map<string, D[]>();
  /** Per file and key, the most entries the server has reported since the scan or the last clean publication. */
  private hidden = new Map<string, Counts>();

  constructor(
    private readonly sink: ScanSink<D>,
    private readonly keyOf: (entry: D) => FindingKey,
    /**
     * The server's entries on a file now, as copies in the shared diagnostic shape
     * (the store keeps them): none when it is not running.
     */
    private readonly reported: (uri: string) => readonly D[],
    /** Rule ids the server runs on the file alone (`PARTIAL_RULES`). */
    private readonly partialRules: ReadonlySet<string> = new Set(),
  ) {}

  /** A new scan's result replaces the last one; returns its counts. */
  replace(results: ReadonlyMap<string, D[]>): ScanCounts {
    this.results = new Map(results);
    this.hidden = new Map();
    this.sink.clear();
    let total = 0;
    let alreadyShown = 0;
    for (const [uri, entries] of this.results) {
      const now = this.reported(uri);
      const owned = this.ownedCounts(now);
      if (owned.size > 0) {
        this.hidden.set(uri, owned);
      }
      const shown = this.visible(uri, now);
      total += entries.length;
      alreadyShown += entries.length - shown.length;
      this.sink.set(uri, shown);
    }
    return { total, alreadyShown };
  }

  /** The server published for a file: update what is hidden and stored, then publish it again. */
  serverPublished(publication: ServerPublication): void {
    const { uri } = publication;
    let now: readonly D[] = [];
    if (!publication.open) {
      this.hidden.delete(uri);
    } else {
      now = this.reported(uri);
      const nowOwned = this.ownedCounts(now);
      const seen = this.hidden.get(uri) ?? new Map<string, number>();
      const stored = this.results.get(uri);
      if (!publication.dirty && stored) {
        this.results.set(uri, this.cleanStore(stored, now, seen, nowOwned));
        this.hidden.set(uri, nowOwned);
      } else {
        nowOwned.forEach((count, key) => seen.set(key, Math.max(seen.get(key) ?? 0, count)));
        this.hidden.set(uri, seen);
      }
    }
    if (this.results.has(uri)) {
      this.sink.set(uri, this.visible(uri, now));
    }
  }

  /** The server stopped: nothing is hidden any more. Safe to call more than once. */
  serverStopped(): void {
    this.hidden = new Map();
    for (const uri of this.results.keys()) {
      this.sink.set(uri, this.visible(uri, []));
    }
  }

  /**
   * The store after a clean publication: the server's current entries for the keys
   * it owns, then the stored entries less as many per key as the server has
   * accounted for (its earlier copies come first, so they go first).
   */
  private cleanStore(stored: D[], now: readonly D[], seen: Counts, nowOwned: Counts): D[] {
    const accounted = new Map(seen);
    nowOwned.forEach((count, key) => accounted.set(key, Math.max(accounted.get(key) ?? 0, count)));
    const kept = stored.filter((entry) => {
      const key = keyText(this.keyOf(entry));
      const budget = accounted.get(key) ?? 0;
      if (budget > 0) {
        accounted.set(key, budget - 1);
        return false;
      }
      return true;
    });
    const copies = now.filter((entry) => !this.partialRules.has(this.keyOf(entry).code));
    return [...copies, ...kept];
  }

  /** Per key, how many entries the server reports now, partial rules left out. */
  private ownedCounts(entries: readonly D[]): Counts {
    const counts: Counts = new Map();
    for (const entry of entries) {
      const key = this.keyOf(entry);
      if (!this.partialRules.has(key.code)) {
        counts.set(keyText(key), (counts.get(keyText(key)) ?? 0) + 1);
      }
    }
    return counts;
  }

  /** The stored entries less, per key, as many as the server accounts for: hidden counts, and partial rules now. */
  private visible(uri: string, now: readonly D[]): D[] {
    const budget: Counts = new Map(this.hidden.get(uri) ?? []);
    for (const entry of now) {
      const key = this.keyOf(entry);
      if (this.partialRules.has(key.code)) {
        budget.set(keyText(key), (budget.get(keyText(key)) ?? 0) + 1);
      }
    }
    if (budget.size === 0) {
      return this.results.get(uri) ?? [];
    }
    return (this.results.get(uri) ?? []).filter((entry) => {
      const key = keyText(this.keyOf(entry));
      const left = budget.get(key) ?? 0;
      if (left > 0) {
        budget.set(key, left - 1);
        return false;
      }
      return true;
    });
  }
}
