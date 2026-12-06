/**
 * Text the extension shows people: counts, rule links, why a scan stopped, and
 * the one diagnostic shape the workspace scan and SARIF import share.
 *
 * No `vscode` import, so `npm test` checks it under plain Node
 * (src/test/messages.test.ts). Every message starts "AgentAuditKit" so a screen
 * reader announces whose it is first.
 */

/** Where each rule's page lives; `agent_audit_kit.rules.links.help_uri` builds the same URL. */
export const RULE_PAGE_BASE = "https://sattyamjjain.github.io/agent-audit-kit/docs/rules/";

/** The `source` of every diagnostic the extension itself writes. */
export const DIAGNOSTIC_SOURCE = "AgentAuditKit";

/** The rule's page on the docs site, as `aak` and the language server link it. */
export function rulePage(ruleId: string): string {
  return `${RULE_PAGE_BASE}${encodeURIComponent(ruleId)}/`;
}

/** "1 finding", "2 findings", "0 findings": a count a screen reader reads as words. */
export function findingCount(count: number): string {
  return `${count} ${count === 1 ? "finding" : "findings"}`;
}

/** The parts of a child_process error the reason reads. */
export interface ExecFailure {
  code?: string | number | null;
  killed?: boolean;
  signal?: string | null;
  message?: string;
}

/**
 * Why `agent-audit-kit scan` gave no report, as the end of "the scan did not
 * finish: ...". Never Node's own message, which repeats the whole command line,
 * path and flags included; the log has that.
 */
export function scanFailureReason(error: ExecFailure | null, timeoutSeconds: number, maxBufferMegabytes: number): string {
  if (error === null) {
    return "its output was not a JSON report";
  }
  if (error.code === "ENOENT") {
    return "agent-audit-kit is not on your PATH";
  }
  if (error.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") {
    return `its output passed ${maxBufferMegabytes} megabytes`;
  }
  if (error.killed && error.signal) {
    return `it took longer than ${timeoutSeconds} seconds`;
  }
  if (typeof error.code === "number") {
    return `agent-audit-kit stopped with exit code ${error.code}; the log has its message`;
  }
  if (typeof error.code === "string" && error.code) {
    return `agent-audit-kit could not start (${error.code})`;
  }
  return "agent-audit-kit stopped; the log has its message";
}

/** VS Code's diagnostic severities the extension uses. Never Hint: VS Code leaves a Hint out of the Problems panel and F8. */
export type Level = "error" | "warning" | "information";

/** The diagnostic severity of a severity word: CRITICAL and HIGH are errors, MEDIUM a warning, the rest information. */
export function levelOf(severityWord: string): Level {
  switch (severityWord.toUpperCase()) {
    case "CRITICAL":
    case "HIGH":
    case "ERROR":
      return "error";
    case "MEDIUM":
    case "WARNING":
      return "warning";
    default:
      return "information";
  }
}

/**
 * AAK's severity word for a SARIF `security-severity` score. AAK writes 9.5, 7.5,
 * 5.0, 2.0 and 0.5 (`output/sarif.py` SEVERITY_TO_SCORE); the bands are CVSS's,
 * with anything under 1.0 read as INFO.
 */
export function severityFromScore(score: number): string {
  if (score >= 9.0) return "CRITICAL";
  if (score >= 7.0) return "HIGH";
  if (score >= 4.0) return "MEDIUM";
  if (score >= 1.0) return "LOW";
  return "INFO";
}

/** A SARIF result's severity word: from its score when it has one, else its `level` (SARIF's default is warning). */
export function sarifSeverityWord(securitySeverity: string | undefined, level: string | undefined): string {
  const score = securitySeverity === undefined ? NaN : parseFloat(securitySeverity);
  if (Number.isFinite(score)) {
    return severityFromScore(score);
  }
  return (level ?? "warning").toUpperCase();
}

/** AAK's SARIF puts the evidence after this in a result's message (`output/sarif.py`). */
const SARIF_EVIDENCE = "\n\nEvidence: ";

/**
 * A SARIF result's title and evidence: the title from its rule's
 * `shortDescription` when the run lists one, else the message's first line; the
 * evidence from the part AAK's SARIF appends to the message, else none.
 */
export function sarifTitleAndEvidence(messageText: string, ruleTitle: string | undefined): { title: string; evidence?: string } {
  const at = messageText.lastIndexOf(SARIF_EVIDENCE);
  const body = at >= 0 ? messageText.slice(0, at) : messageText;
  const evidence = at >= 0 ? messageText.slice(at + SARIF_EVIDENCE.length).trim() : "";
  const title = ruleTitle?.trim() || body.split("\n")[0].trim();
  return evidence ? { title, evidence } : { title };
}

/**
 * "AgentAuditKit: scan finished, 12 findings (3 already shown by the language
 * server)." The scan's whole count, and how many of them the Problems panel lists
 * once, under the language server, rather than twice.
 */
export function scanFinishedMessage(total: number, alreadyShown: number): string {
  const already = alreadyShown > 0 ? ` (${alreadyShown} already shown by the language server)` : "";
  return `AgentAuditKit: scan finished, ${findingCount(total)}${already}.`;
}

/** What one diagnostic shows, before it becomes a `vscode.Diagnostic` (diagnostics.ts). */
export interface DiagnosticShape {
  message: string;
  level: Level;
  code: { value: string; target?: string };
  source: string;
}

/**
 * `[RULE-ID] SEVERITY: title`, then `: evidence` when there is evidence, the
 * severity's level, and the rule id linked to its page (AAK's rules only: another
 * tool's id has no page there). The language server writes the same message and
 * source (`agent_audit_kit/ide/lsp_diag.py`), so all three paths read alike.
 */
export function diagnosticShape(ruleId: string, severityWord: string, title: string, evidence?: string): DiagnosticShape {
  return {
    message: `[${ruleId}] ${severityWord.toUpperCase()}: ${title}${evidence ? `: ${evidence}` : ""}`,
    level: levelOf(severityWord),
    code: ruleId.startsWith("AAK-") ? { value: ruleId, target: rulePage(ruleId) } : { value: ruleId },
    source: DIAGNOSTIC_SOURCE,
  };
}

/** Timer functions, injected so tests can run a debounce without waiting. */
export interface Timers<H> {
  set(callback: () => void, ms: number): H;
  clear(handle: H): void;
}

/**
 * Calls `callback` once, `waitMs` after the last `trigger()` of a burst. Settings
 * writes come in bursts (each keystroke in the Settings editor is one), and each
 * would otherwise restart the server and can show its own error.
 */
export function debounced<H>(callback: () => void, waitMs: number, timers: Timers<H>): { trigger(): void; cancel(): void } {
  let pending: H | undefined;
  return {
    trigger() {
      if (pending !== undefined) {
        timers.clear(pending);
      }
      pending = timers.set(() => {
        pending = undefined;
        callback();
      }, waitMs);
    },
    cancel() {
      if (pending !== undefined) {
        timers.clear(pending);
        pending = undefined;
      }
    },
  };
}
