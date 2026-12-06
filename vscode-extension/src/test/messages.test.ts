// Run by `npm test` (node --test) after `tsc` compiles it to out/test/.

import { test } from "node:test";
import * as assert from "node:assert/strict";
import {
  debounced,
  DIAGNOSTIC_SOURCE,
  diagnosticShape,
  findingCount,
  levelOf,
  rulePage,
  RULE_PAGE_BASE,
  sarifSeverityWord,
  sarifTitleAndEvidence,
  scanFailureReason,
  severityFromScore,
  Timers,
} from "../messages";

test("counts read as words, singular and plural", () => {
  assert.equal(findingCount(0), "0 findings");
  assert.equal(findingCount(1), "1 finding");
  assert.equal(findingCount(12), "12 findings");
});

test("a rule's page is the docs site's directory URL", () => {
  assert.equal(rulePage("AAK-MCP-001"), `${RULE_PAGE_BASE}AAK-MCP-001/`);
  assert.ok(RULE_PAGE_BASE.startsWith("https://"));
});

test("why a scan did not finish, as the end of a sentence", () => {
  assert.equal(scanFailureReason({ code: "ENOENT", message: "spawn agent-audit-kit ENOENT" }, 60, 5),
    "agent-audit-kit is not on your PATH");
  assert.equal(scanFailureReason({ killed: true, signal: "SIGTERM", message: "Command failed" }, 60, 5),
    "it took longer than 60 seconds");
  assert.equal(scanFailureReason({ code: "ERR_CHILD_PROCESS_STDIO_MAXBUFFER", killed: true, signal: "SIGTERM" }, 60, 5),
    "its output passed 5 megabytes");
  assert.equal(scanFailureReason(null, 60, 5), "its output was not a JSON report");
  assert.equal(scanFailureReason({ code: "EACCES" }, 60, 5), "agent-audit-kit could not start (EACCES)");
  assert.equal(scanFailureReason({}, 60, 5), "agent-audit-kit stopped; the log has its message");
});

test("a non-zero exit names the code, never Node's message with the command line", () => {
  const reason = scanFailureReason(
    { code: 2, message: "Command failed: agent-audit-kit scan /home/me/project --format json --severity low\nError: bad config." },
    60, 5,
  );
  assert.equal(reason, "agent-audit-kit stopped with exit code 2; the log has its message");
  assert.doesNotMatch(reason, /\/home|--format|Command failed/);
});

test("AAK's SARIF scores read back as AAK's severities", () => {
  // output/sarif.py SEVERITY_TO_SCORE
  const written: Record<string, string> = { CRITICAL: "9.5", HIGH: "7.5", MEDIUM: "5.0", LOW: "2.0", INFO: "0.5" };
  for (const [word, score] of Object.entries(written)) {
    assert.equal(sarifSeverityWord(score, "note"), word);
  }
  assert.equal(severityFromScore(7.0), "HIGH");
  assert.equal(severityFromScore(4.0), "MEDIUM");
  assert.equal(sarifSeverityWord(undefined, "error"), "ERROR");
  assert.equal(sarifSeverityWord("not a number", "note"), "NOTE");
  assert.equal(sarifSeverityWord(undefined, undefined), "WARNING", "SARIF's default level");
});

test("no SARIF score or level maps to a Hint, which Problems leaves out", () => {
  const levels = new Set<string>();
  for (let tenth = 0; tenth <= 100; tenth += 1) {
    levels.add(levelOf(sarifSeverityWord(String(tenth / 10), undefined)));
  }
  for (const level of ["error", "warning", "note", "none", undefined]) {
    levels.add(levelOf(sarifSeverityWord(undefined, level)));
  }
  assert.deepEqual([...levels].sort(), ["error", "information", "warning"]);
  assert.equal(levelOf(sarifSeverityWord("7.0", undefined)), "error");
  assert.equal(levelOf(sarifSeverityWord("4.0", undefined)), "warning");
  assert.equal(levelOf(sarifSeverityWord("2.0", undefined)), "information");
  assert.equal(levelOf(sarifSeverityWord("0.5", undefined)), "information");
});

test("the scan, SARIF and the server share one diagnostic shape", () => {
  // The scan: title and evidence from the JSON report.
  const scan = diagnosticShape("AAK-MCP-001", "high", "Remote server without auth", "url: https://example.com/mcp");
  // The language server's message for the same finding (agent_audit_kit/ide/lsp_diag.py).
  assert.equal(scan.message, "[AAK-MCP-001] HIGH: Remote server without auth: url: https://example.com/mcp");
  assert.equal(scan.level, "error");
  assert.deepEqual(scan.code, { value: "AAK-MCP-001", target: rulePage("AAK-MCP-001") });
  assert.equal(scan.source, DIAGNOSTIC_SOURCE);
  assert.equal(DIAGNOSTIC_SOURCE, "AgentAuditKit");
  // SARIF as `aak scan --format sarif` writes it: the description, then the evidence.
  const parts = sarifTitleAndEvidence(
    "A remote MCP server is configured with no authentication.\n\nEvidence: url: https://example.com/mcp",
    "Remote server without auth",
  );
  assert.deepEqual(parts, { title: "Remote server without auth", evidence: "url: https://example.com/mcp" });
  const sarif = diagnosticShape("AAK-MCP-001", sarifSeverityWord("7.5", "error"), parts.title, parts.evidence);
  assert.deepEqual(sarif, scan);
  assert.equal(diagnosticShape("AAK-MCP-001", "low", "Title").message, "[AAK-MCP-001] LOW: Title", "no evidence, no colon");
  assert.deepEqual(diagnosticShape("other-tool/rule", "WARNING", "x").code, { value: "other-tool/rule" });
});

test("another tool's SARIF keeps its message's first line as the title", () => {
  assert.deepEqual(sarifTitleAndEvidence("Unpinned action\nmore detail", undefined), { title: "Unpinned action" });
});

/** Timers that run only when the test says so. */
function fakeTimers(): Timers<number> & { advance(ms: number): void } {
  let now = 0;
  let next = 1;
  const queue = new Map<number, { at: number; callback: () => void }>();
  return {
    set(callback, ms) {
      queue.set(next, { at: now + ms, callback });
      return next++;
    },
    clear(handle) {
      queue.delete(handle);
    },
    advance(ms) {
      now += ms;
      for (const [handle, entry] of [...queue]) {
        if (entry.at <= now) {
          queue.delete(handle);
          entry.callback();
        }
      }
    },
  };
}

test("a burst of settings writes restarts the server once, after the pause", () => {
  const timers = fakeTimers();
  let restarts = 0;
  const restartSoon = debounced(() => { restarts += 1; }, 2000, timers);
  for (let keystroke = 0; keystroke < 12; keystroke += 1) {
    restartSoon.trigger();
    timers.advance(300);
  }
  assert.equal(restarts, 0, "nothing starts while the writes keep coming");
  timers.advance(2000);
  assert.equal(restarts, 1);
  timers.advance(10_000);
  assert.equal(restarts, 1);
  restartSoon.trigger();
  timers.advance(2000);
  assert.equal(restarts, 2, "a later write restarts again");
  restartSoon.trigger();
  restartSoon.cancel();
  timers.advance(5000);
  assert.equal(restarts, 2, "cancel (deactivate) drops a pending restart");
});
