// Run by `npm test` (node --test) after `tsc` compiles it to out/test/.

import { test } from "node:test";
import * as assert from "node:assert/strict";
import { FindingKey, guardedSink, ScanView, whenStopped } from "../scanView";
import { scanFinishedMessage } from "../messages";

interface Entry extends FindingKey {
  note: string;
}

const MCP = "file:///p/.mcp.json";
const SETTINGS = "file:///p/.claude/settings.json";

const NOAUTH: FindingKey = { code: "AAK-MCP-001", line: 4 };

/**
 * A ScanView over plain entries. `served` is what the server reports now, `shown`
 * what the scan's collection holds; `publish` is the client storing a file's
 * diagnostics, with the document's state.
 */
/** A rule the server runs on the file alone, as `PARTIAL_RULES` lists it. */
const PARTIAL = "AAK-PQC-KEX-001";

function view() {
  const served = new Map<string, FindingKey[]>();
  const shown = new Map<string, Entry[]>();
  const sink = {
    clear: () => shown.clear(),
    set: (uri: string, entries: Entry[]) => {
      shown.set(uri, entries);
    },
  };
  // The server's entries, copied as the extension copies the client's diagnostics.
  const copies = (uri: string): Entry[] =>
    (served.get(uri) ?? []).map((key) => ({ ...key, note: `server: ${key.code}@${key.line}` }));
  const scan = new ScanView<Entry>(sink, (entry) => entry, copies, new Set([PARTIAL]));
  const publish = (uri: string, keys: FindingKey[], state: "dirty" | "saved" | "closed") => {
    served.set(uri, keys);
    scan.serverPublished({ uri, open: state !== "closed", dirty: state === "dirty" });
  };
  const notes = (uri: string) => shown.get(uri)?.map((e) => e.note);
  return { scan, served, shown, publish, notes };
}

function scanResult(): Map<string, Entry[]> {
  return new Map<string, Entry[]>([
    [MCP, [
      { ...NOAUTH, note: "no auth" },
      { code: "AAK-MCP-001", line: 9, note: "same rule, another line" },
      { code: "AAK-MCP-ATTEST-001", line: 4, note: "another rule, the same line" },
    ]],
    [SETTINGS, [{ code: "AAK-AGENT-TRUST-003", line: 1, note: "cross-file" }]],
  ]);
}

test("what the server shows at scan time is kept back; the rest is published", () => {
  const { scan, served, notes } = view();
  served.set(MCP, [NOAUTH, { code: "AAK-MCP-002", line: 2 }]);
  assert.deepEqual(scan.replace(scanResult()), { total: 4, alreadyShown: 1 });
  assert.deepEqual(notes(MCP), ["same rule, another line", "another rule, the same line"]);
  assert.deepEqual(notes(SETTINGS), ["cross-file"]);
});

test("with no server running, everything is published", () => {
  const { scan, notes } = view();
  assert.deepEqual(scan.replace(scanResult()), { total: 4, alreadyShown: 0 });
  assert.equal(notes(MCP)?.length, 3);
});

test("a file opened after the scan loses its duplicates", () => {
  const { scan, publish, notes } = view();
  scan.replace(scanResult());
  publish(MCP, [{ code: "AAK-MCP-001", line: 9 }], "saved");
  assert.deepEqual(notes(MCP), ["no auth", "another rule, the same line"]);
});

test("a fix in the buffer stays hidden", () => {
  const { scan, served, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  scan.replace(scanResult());
  publish(MCP, [], "dirty"); // fixed in the buffer, not saved
  assert.ok(!notes(MCP)?.includes("no auth"), "the scan's older copy must not contradict the fix");
});

test("fix, save, then close: it stays gone", () => {
  const { scan, served, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  scan.replace(scanResult());
  publish(MCP, [], "dirty");
  publish(MCP, [], "saved"); // the server checked the saved file: fixed on disk
  assert.ok(!notes(MCP)?.includes("no auth"));
  publish(MCP, [], "closed");
  assert.deepEqual(notes(MCP), ["same rule, another line", "another rule, the same line"]);
});

test("fix, then close without saving: it comes back, as it is still on disk", () => {
  const { scan, served, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  scan.replace(scanResult());
  publish(MCP, [], "dirty");
  publish(MCP, [], "closed");
  assert.deepEqual(notes(MCP), ["no auth", "same rule, another line", "another rule, the same line"]);
});

test("a saved edit that moves a finding shows it at its new line once the file closes", () => {
  const { scan, served, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  scan.replace(scanResult());
  const moved: FindingKey = { code: "AAK-MCP-001", line: 6 };
  publish(MCP, [moved], "dirty"); // lines inserted above it, not saved yet
  publish(MCP, [moved], "saved"); // saved: the server has checked the disk
  assert.deepEqual(notes(MCP), ["same rule, another line", "another rule, the same line"], "open: the server shows it");
  publish(MCP, [], "closed");
  assert.deepEqual(notes(MCP), ["server: AAK-MCP-001@6", "same rule, another line", "another rule, the same line"]);
  assert.ok(!notes(MCP)?.includes("no auth"), "not at its old line");
});

test("closing without saving shows the last clean state, which is the disk", () => {
  const { scan, served, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  scan.replace(scanResult());
  publish(MCP, [{ code: "AAK-MCP-001", line: 6 }], "saved"); // moved and saved
  publish(MCP, [], "dirty"); // then fixed in the buffer only
  assert.ok(!notes(MCP)?.includes("server: AAK-MCP-001@6"), "hidden while the fix is in the buffer");
  publish(MCP, [], "closed");
  assert.ok(notes(MCP)?.includes("server: AAK-MCP-001@6"), "still on disk at line 6");
});

test("updates after the scan never change its count", () => {
  const { scan, served, publish } = view();
  served.set(MCP, [NOAUTH]);
  const counts = scan.replace(scanResult());
  publish(MCP, [{ code: "AAK-MCP-001", line: 6 }, { code: "AAK-MCP-002", line: 1 }], "saved");
  publish(MCP, [], "closed");
  assert.deepEqual(counts, { total: 4, alreadyShown: 1 });
});

test("an entry the server never reports stays visible throughout", () => {
  const { scan, served, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  served.set(SETTINGS, []);
  scan.replace(scanResult());
  publish(SETTINGS, [], "saved");
  publish(MCP, [], "saved");
  publish(SETTINGS, [], "closed");
  publish(MCP, [], "closed");
  assert.deepEqual(notes(SETTINGS), ["cross-file"]);
  assert.ok(notes(MCP)?.includes("another rule, the same line"));
});

test("the server stopping clears the hidden sets", () => {
  const { scan, served, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  scan.replace(scanResult());
  publish(MCP, [NOAUTH, { code: "AAK-MCP-001", line: 9 }], "dirty");
  assert.deepEqual(notes(MCP), ["another rule, the same line"]);
  served.clear();
  scan.serverStopped();
  assert.equal(notes(MCP)?.length, 3);
});

test("a new scan replaces the last one and forgets what was hidden", () => {
  const { scan, served, shown, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  scan.replace(scanResult());
  publish(MCP, [], "dirty");
  served.set(MCP, []);
  scan.replace(scanResult());
  assert.ok(notes(MCP)?.includes("no auth"), "a new scan that still finds it shows it");
  scan.replace(new Map([[SETTINGS, []]]));
  assert.ok(!shown.has(MCP));
  assert.deepEqual(shown.get(SETTINGS), []);
});

test("a publication for a file the scan has no result for writes nothing", () => {
  const { scan, publish, shown } = view();
  scan.replace(scanResult());
  publish("file:///p/other.json", [NOAUTH], "saved");
  assert.ok(!shown.has("file:///p/other.json"));
});

test("a disposed sink ignores every call, so shutdown cannot write to a disposed collection", () => {
  const calls: string[] = [];
  const sink = guardedSink<Entry>({ clear: () => calls.push("clear"), set: (uri) => calls.push(`set ${uri}`) });
  const scan = new ScanView<Entry>(sink, (entry) => entry, () => []);
  scan.replace(scanResult());
  const before = calls.length;
  assert.ok(before > 0);
  sink.dispose();
  scan.serverStopped();
  scan.serverPublished({ uri: MCP, open: false, dirty: false });
  scan.replace(scanResult());
  assert.equal(calls.length, before);
});

test("the finished message counts every finding and says how many the server already shows", () => {
  assert.equal(scanFinishedMessage(12, 3), "AgentAuditKit: scan finished, 12 findings (3 already shown by the language server).");
  assert.equal(scanFinishedMessage(1, 1), "AgentAuditKit: scan finished, 1 finding (1 already shown by the language server).");
  assert.equal(scanFinishedMessage(5, 0), "AgentAuditKit: scan finished, 5 findings.");
  assert.equal(scanFinishedMessage(0, 0), "AgentAuditKit: scan finished, 0 findings.");
});

test("a stop that bypasses stop() (a crash) clears the hidden sets, and twice is harmless", () => {
  const { scan, served, publish, notes } = view();
  served.set(MCP, [NOAUTH]);
  scan.replace(scanResult());
  publish(MCP, [], "dirty");
  assert.ok(!notes(MCP)?.includes("no auth"));
  const STOPPED = 1;
  const RUNNING = 2;
  const onState = whenStopped(STOPPED, () => scan.serverStopped());
  served.clear(); // the client cleared its diagnostics when the process died
  onState({ newState: RUNNING });
  assert.ok(!notes(MCP)?.includes("no auth"), "a state other than Stopped changes nothing");
  onState({ newState: STOPPED });
  assert.ok(notes(MCP)?.includes("no auth"));
  onState({ newState: STOPPED }); // stop() fires too after its own Stopped state
  assert.equal(notes(MCP)?.length, 3);
});

test("a partial rule the server stops reporting is not deleted and shows again", () => {
  const { scan, served, publish, notes } = view();
  const kex: Entry = { code: PARTIAL, line: 3, note: "scan: kex" };
  served.set(MCP, [{ code: PARTIAL, line: 3 }]);
  const counts = scan.replace(new Map([[MCP, [kex]]]));
  assert.deepEqual(counts, { total: 1, alreadyShown: 1 });
  assert.deepEqual(notes(MCP), [], "hidden while the server reports it");
  publish(MCP, [], "saved"); // the one-file check no longer sees it; the scan may
  assert.deepEqual(notes(MCP), ["scan: kex"], "shows again, never taken as fixed");
  publish(MCP, [{ code: PARTIAL, line: 3 }], "saved");
  assert.deepEqual(notes(MCP), [], "hidden again while reported, and no copy added to the store");
  publish(MCP, [], "closed");
  assert.deepEqual(notes(MCP), ["scan: kex"]);
});

test("two scan entries against one server entry leave one visible", () => {
  const { scan, served, publish, notes } = view();
  const two: Entry[] = [{ ...NOAUTH, note: "scan: first" }, { ...NOAUTH, note: "scan: second" }];
  served.set(MCP, [NOAUTH]);
  assert.deepEqual(scan.replace(new Map([[MCP, two]])), { total: 2, alreadyShown: 1 });
  assert.deepEqual(notes(MCP), ["scan: second"]);
  publish(MCP, [NOAUTH], "dirty");
  assert.deepEqual(notes(MCP), ["scan: second"]);
  publish(MCP, [NOAUTH], "saved");
  assert.equal(notes(MCP)?.length, 1, "one still unaccounted for by the server");
  publish(MCP, [NOAUTH], "saved");
  assert.equal(notes(MCP)?.length, 1, "stable over repeated clean publications");
});
