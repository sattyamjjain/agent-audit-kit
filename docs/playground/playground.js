/* AgentAuditKit playground: scan one pasted file with AgentAuditKit, in Pyodide, in this browser.

   What the page downloads, and nothing else (docs/trust/data-handling.md says the same):
   - pyodide.js from cdn.jsdelivr.net, pinned in index.html with an integrity hash;
   - on the first scan, Pyodide's runtime from the same versioned directory, its lock file (checked
     here against LOCK_INTEGRITY), and PyYAML (checked by Pyodide against the lock file's sha256);
   - wheel.json and the AgentAuditKit wheel it names, from this site, the wheel checked against the
     hash in wheel.json; examples.json when an example is asked for.
   What is pasted stays in the page: it is handed to agent_audit_kit.playground.run_snippet, which
   writes it to Pyodide's in-memory file system and scans it there.

   Everything a screen reader is told goes through announce(), into the one polite status region;
   details too long to be spoken (a URL, a traceback line) are shown under it, outside the region.

   tests/test_playground.py and scripts/playground_check.mjs check that PYODIDE_VERSION and
   LOCK_INTEGRITY agree with index.html and with the files the pinned release serves. */
"use strict";

(function () {
  const PYODIDE_VERSION = "314.0.8";
  const PYODIDE_INDEX_URL = "https://cdn.jsdelivr.net/pyodide/v" + PYODIDE_VERSION + "/full/";
  const LOCK_INTEGRITY = "sha256-XcL8EZEIvBSMdFfchudnW1yH4cr9QgucNMHq73s2wBA=";
  const MAX_SNIPPET_BYTES = 1000000;
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  // The status region is emptied, then filled this much later, so a repeated message is spoken again.
  const ANNOUNCE_DELAY_MS = 100;
  // While Python downloads, a short "still loading" line this often, so the wait is not silent.
  const HEARTBEAT_MS = 15000;

  const form = document.getElementById("scan-form");
  const filename = document.getElementById("filename");
  const snippet = document.getElementById("snippet");
  const snippetError = document.getElementById("snippet-error");
  const scanButton = document.getElementById("scan-button");
  const exampleButton = document.getElementById("example-button");
  const spinner = document.getElementById("spinner");
  const statusLine = document.getElementById("status");
  const failureDetail = document.getElementById("failure-detail");
  const results = document.getElementById("results");
  const summary = document.getElementById("summary");
  const notes = document.getElementById("notes");
  const tableWrap = document.getElementById("table-wrap");
  const caption = document.getElementById("caption-text");
  const tbody = document.querySelector("#findings tbody");
  const versionSlot = document.getElementById("aak-version");

  let runtime = null; // a Promise of the Python scan function, made once
  let examples = null; // a Promise of examples.json, fetched once
  let busy = false;
  let step = ""; // what the page is doing while busy, said again when a busy button is pressed
  let errorKind = ""; // "empty" or "size" while File contents carries a validation error
  let announceTimer = 0;
  let heartbeat = 0;

  // A failure: one short sentence to speak, and the detail to show under the status line.
  class PlaygroundError extends Error {
    constructor(sentence, detail) {
      super(sentence);
      this.sentence = sentence;
      this.detail = detail || "";
    }
  }

  function announce(message) {
    window.clearTimeout(announceTimer);
    statusLine.textContent = "";
    announceTimer = window.setTimeout(function () {
      statusLine.textContent = message;
    }, ANNOUNCE_DELAY_MS);
  }

  function silence() {
    window.clearTimeout(announceTimer);
    statusLine.textContent = "";
  }

  function enterStep(message) {
    step = message;
    announce(message);
  }

  function startHeartbeat() {
    const started = Date.now();
    stopHeartbeat();
    heartbeat = window.setInterval(function () {
      announce("Still loading, " + Math.round((Date.now() - started) / 1000) + " seconds so far.");
    }, HEARTBEAT_MS);
  }

  function stopHeartbeat() {
    window.clearInterval(heartbeat);
    heartbeat = 0;
  }

  function setBusy(on) {
    busy = on;
    spinner.hidden = !on;
    // aria-disabled, not disabled: a disabled button drops keyboard focus mid-scan.
    scanButton.setAttribute("aria-disabled", on ? "true" : "false");
    exampleButton.setAttribute("aria-disabled", on ? "true" : "false");
    if (!on) {
      step = "";
    }
  }

  function pause(ms) {
    return new Promise(function (resolve) {
      window.setTimeout(resolve, ms);
    });
  }

  // Before Python holds the main thread: two frames for the page to paint the spinner, then long
  // enough after that for the status text, set ANNOUNCE_DELAY_MS after announce(), to be read out.
  // The timer alone settles it in a hidden tab, which runs no animation frames.
  function settle() {
    return new Promise(function (resolve) {
      let done = false;
      function finish() {
        if (!done) {
          done = true;
          resolve();
        }
      }
      window.requestAnimationFrame(function () {
        window.requestAnimationFrame(function () {
          window.setTimeout(finish, 250);
        });
      });
      window.setTimeout(finish, 1000);
    });
  }

  function lastLine(error) {
    const text = error && error.message ? error.message : String(error);
    const lines = text.split("\n").map(function (line) {
      return line.trim();
    }).filter(Boolean);
    return lines.length ? lines[lines.length - 1] : text;
  }

  function byteLength(text) {
    if (text.length > MAX_SNIPPET_BYTES) {
      return text.length; // more bytes than characters, so over the limit either way
    }
    return new TextEncoder().encode(text).length;
  }

  function hostOf(url) {
    const host = new URL(url, window.location.href).host;
    return host === window.location.host ? "this site" : host;
  }

  async function fetchChecked(url, integrity, what) {
    const sentence = "Could not download " + what + " from " + hostOf(url) + ".";
    const options = integrity ? { integrity: integrity, credentials: "omit" } : { cache: "no-cache", credentials: "omit" };
    let response;
    try {
      response = await fetch(url, options);
    } catch (error) {
      // A download whose hash differs from `integrity` is refused here, as a network error is.
      throw new PlaygroundError(sentence, url + ": the download failed" + (integrity ? ", or it did not match its pinned hash." : "."));
    }
    if (!response.ok) {
      throw new PlaygroundError(sentence, url + ": HTTP " + response.status + ".");
    }
    return response;
  }

  async function loadRuntime() {
    if (typeof window.loadPyodide !== "function") {
      throw new PlaygroundError(
        "Python's loader did not arrive from cdn.jsdelivr.net.",
        PYODIDE_INDEX_URL + "pyodide.js did not load or failed its integrity check. Check that your network " +
          "allows cdn.jsdelivr.net, then reload the page."
      );
    }
    enterStep("Downloading Python, about 9 MB.");
    startHeartbeat();
    const lockResponse = await fetchChecked(PYODIDE_INDEX_URL + "pyodide-lock.json", LOCK_INTEGRITY, "Python's package list");
    const lock = await lockResponse.text();
    let pyodide;
    try {
      pyodide = await window.loadPyodide({
        indexURL: PYODIDE_INDEX_URL,
        lockFileContents: lock,
        packageBaseUrl: PYODIDE_INDEX_URL,
      });
      await pyodide.loadPackage("pyyaml", { checkIntegrity: true });
    } catch (error) {
      throw new PlaygroundError("Python could not start in this browser.", lastLine(error));
    }

    const meta = await (await fetchChecked("wheel.json", null, "the AgentAuditKit package description")).json();
    if (!meta.wheel) {
      throw new PlaygroundError(
        "This copy of the site has no AgentAuditKit package, so the playground cannot run here.",
        meta.reason || ""
      );
    }
    if (!meta.integrity) {
      throw new PlaygroundError(
        "This copy of the site gives no hash for its AgentAuditKit package, so it is not installed.",
        "wheel.json names " + meta.wheel + " with no integrity value."
      );
    }
    enterStep("Loading AgentAuditKit.");
    const wheel = await (await fetchChecked(meta.wheel, meta.integrity, "the AgentAuditKit package")).arrayBuffer();
    // The downloads are done; installing and importing it holds the main thread too, so the
    // heartbeat stops (no busy press re-announces from here) and the step is given time to be read.
    stopHeartbeat();
    await settle();
    let scan;
    try {
      const sitePackages = pyodide.runPython("import site; site.getsitepackages()[0]");
      pyodide.unpackArchive(wheel, "wheel", { extractDir: sitePackages });
      scan = pyodide.runPython(
        [
          "import json",
          "from agent_audit_kit.playground import parse_problem, run_snippet",
          "def _aak_playground_scan(filename, text):",
          "    return json.dumps({'report': run_snippet(filename, text), 'parse': parse_problem(filename, text)})",
          "_aak_playground_scan",
        ].join("\n")
      );
    } catch (error) {
      throw new PlaygroundError("AgentAuditKit could not be installed in this browser.", lastLine(error));
    }
    versionSlot.textContent = meta.version + ", from the wheel published with these docs";
    return scan;
  }

  function clearError() {
    errorKind = "";
    snippet.removeAttribute("aria-invalid");
    snippetError.hidden = true;
    snippetError.textContent = "";
  }

  function showError(kind, message) {
    errorKind = kind;
    snippet.setAttribute("aria-invalid", "true");
    snippetError.textContent = message;
    snippetError.hidden = false;
  }

  function showFailure(detail) {
    failureDetail.textContent = detail ? "Details: " + detail : "";
    failureDetail.hidden = !detail;
  }

  function plural(count, one, many) {
    return count + " " + (count === 1 ? one : many);
  }

  function severityLabel(severity) {
    return severity.charAt(0).toUpperCase() + severity.slice(1);
  }

  function countsText(findings) {
    const parts = [];
    SEVERITIES.forEach(function (severity) {
      const count = findings.filter(function (f) {
        return f.severity === severity;
      }).length;
      if (count) {
        parts.push(count + " " + severity);
      }
    });
    return parts.join(", ");
  }

  function cell(row, content, className) {
    const td = document.createElement("td");
    if (className) {
      td.className = className;
    }
    if (typeof content === "string") {
      td.textContent = content;
    } else {
      td.appendChild(content);
    }
    row.appendChild(td);
    return td;
  }

  function findingRow(finding) {
    const row = document.createElement("tr");

    const badge = document.createElement("span");
    badge.className = "sev sev-" + finding.severity;
    badge.textContent = severityLabel(finding.severity);
    cell(row, badge);

    // The rule names the row, so a screen reader moving down a column hears which finding it is in.
    const rule = document.createElement("th");
    rule.scope = "row";
    rule.className = "rule";
    if (finding.helpUri) {
      const link = document.createElement("a");
      link.href = "../rules/" + encodeURIComponent(finding.ruleId) + "/";
      link.textContent = finding.ruleId;
      rule.appendChild(link);
    } else {
      rule.textContent = finding.ruleId;
    }
    row.appendChild(rule);

    cell(row, finding.lineNumber ? String(finding.lineNumber) : "none given", "line");

    const what = document.createElement("div");
    const title = document.createElement("span");
    title.textContent = finding.title;
    what.appendChild(title);
    if (finding.evidence) {
      const evidence = document.createElement("code");
      evidence.className = "evidence";
      const label = document.createElement("span");
      label.className = "visually-hidden";
      label.textContent = "Evidence: ";
      evidence.appendChild(label);
      evidence.appendChild(document.createTextNode(finding.evidence));
      what.appendChild(evidence);
    }
    cell(row, what);
    cell(row, finding.remediation || "none given");
    return row;
  }

  // The table region takes keyboard focus only while it scrolls sideways, so a keyboard user can
  // scroll it; it keeps the focus it has until it loses it.
  function updateTableFocus() {
    if (!tableWrap.hidden && tableWrap.scrollWidth > tableWrap.clientWidth) {
      tableWrap.setAttribute("tabindex", "0");
    } else if (document.activeElement !== tableWrap) {
      tableWrap.removeAttribute("tabindex");
    }
  }

  // How many notes of the last scan change how its result is read (a parse problem, an incomplete
  // scan, no configuration read, a notice about the text); the announcement counts only these.
  let tellingNotes = 0;

  function addNote(text, changesTheReading) {
    const item = document.createElement("li");
    item.textContent = text;
    notes.appendChild(item);
    if (changesTheReading) {
      tellingNotes += 1;
    }
  }

  function feedNote(report) {
    const feeds = report.dataFeeds || {};
    const parts = [];
    [
      ["knownVulnerabilities", "advisories"],
      ["maliciousReleases", "malicious releases"],
    ].forEach(function (pair) {
      const feed = feeds[pair[0]];
      if (feed && feed.generatedAt) {
        let text = pair[1] + " built " + feed.generatedAt.slice(0, 10);
        if (feed.stale === "true") {
          text += " (" + feed.ageDays + " days old, past the age a scan calls stale)";
        }
        parts.push(text);
      }
    });
    if (parts.length) {
      addNote(
        "Feeds: the copies bundled with AgentAuditKit " + report.version + ", " + parts.join("; ") +
          ". For current feeds, run aak update and then aak scan on your machine.",
        false
      );
    }
  }

  // The summary line, which says when an empty list is not a clean result, and why.
  function summaryText(findings, name, why) {
    if (findings.length) {
      return plural(findings.length, "finding", "findings") + " in " + name + ": " + countsText(findings) + ".";
    }
    if (why.length) {
      return "No findings in " + name + ", but " + why[0] + ", so this is not a clean result.";
    }
    return "No findings at low severity or above in " + name + ".";
  }

  function render(outcome, name) {
    const report = outcome.report;
    const parse = outcome.parse;
    const s = report.summary;
    const findings = report.findings.slice().sort(function (a, b) {
      const bySeverity = SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);
      return bySeverity || (a.lineNumber || 0) - (b.lineNumber || 0) || a.ruleId.localeCompare(b.ruleId);
    });
    // Each reason an empty list would not mean a clean file, most telling first. Text that does not
    // parse is also why no configuration was read, so that is not given as a second reason.
    const why = [];
    if (parse) {
      why.push(
        parse.message.indexOf("not valid JSON") === 0
          ? "the text is not valid JSON at line " + parse.line + ", column " + parse.column
          : "the text is " + parse.message
      );
    } else if (!s.agentSurfaceFiles) {
      why.push("AgentAuditKit found no agent configuration in it");
    }
    if (!s.complete) {
      why.push("the scan is incomplete");
    }

    tbody.textContent = "";
    notes.textContent = "";
    tellingNotes = 0;
    summary.textContent = summaryText(findings, name, why);
    if (findings.length) {
      caption.textContent = "Findings in " + name + ", most severe first";
      findings.forEach(function (finding) {
        tbody.appendChild(findingRow(finding));
      });
    }
    tableWrap.hidden = !findings.length;

    if (parse) {
      addNote(
        "Line " + parse.line + ", column " + parse.column + ": the text is " + parse.message +
          ", so AgentAuditKit could not read it as " + name + ". Fix the text and scan again.",
        true
      );
    } else if (!s.agentSurfaceFiles) {
      addNote(
        "AgentAuditKit read no agent configuration in this text. " +
          "Check that the file name matches what you pasted.",
        true
      );
    }
    if (!s.complete) {
      const failures = (report.scannerFailures || []).map(function (f) {
        return f.scanner;
      });
      addNote(
        "This scan is incomplete: " + plural(s.scannerFailures, "scanner", "scanners") +
          " failed" + (failures.length ? " (" + failures.join(", ") + ")" : "") +
          ", so the rules they own were not checked. Do not read a short list as a clean file.",
        true
      );
    }
    (report.notices || []).forEach(function (notice) {
      addNote((notice.line ? "Line " + notice.line + ": " : "") + notice.message, true);
    });
    if (s.info) {
      addNote(
        plural(s.info, "informational finding is", "informational findings are") +
          " counted but not listed, as on the command line.",
        false
      );
    }
    if (s.suppressed) {
      addNote(plural(s.suppressed, "finding was", "findings were") + " suppressed by aak-ignore comments in the text.", false);
    }
    feedNote(report);
    notes.hidden = !notes.children.length;
    results.hidden = false;
    updateTableFocus();

    let message = "Scan finished. " + summary.textContent;
    why.slice(findings.length ? 0 : 1).forEach(function (reason) {
      message += " Also, " + reason + ".";
    });
    if (tellingNotes) {
      message += " See " + plural(tellingNotes, "note", "notes") + " under Results.";
    }
    announce(message);
  }

  // A press on a busy button says again what the page is doing, but only while Python downloads,
  // when the page is responsive. Any other press arrives just before Python freezes the page or was
  // queued during the freeze, and announcing then would empty the region over the message that
  // counts ("Scanning X.", "Scan finished ...", a failure), leaving it blank or stale.
  function onBusyPress() {
    if (step && heartbeat) {
      announce(step);
    }
  }

  async function onSubmit(event) {
    event.preventDefault();
    if (busy) {
      onBusyPress();
      return;
    }
    const name = filename.value;
    const text = snippet.value;
    showFailure("");
    // A validation error is carried by focus, aria-invalid and the described-by message.
    if (!text.trim()) {
      showError("empty", "Paste the contents of a file first.");
      silence();
      snippet.focus();
      return;
    }
    const size = byteLength(text);
    if (size > MAX_SNIPPET_BYTES) {
      showError(
        "size",
        "The text is " + size.toLocaleString("en") + " bytes; the playground scans at most 1,000,000 (1 MB). " +
          "For a larger file, run aak scan on your own machine."
      );
      silence();
      snippet.focus();
      return;
    }
    clearError();
    const hadResults = !results.hidden;
    setBusy(true);
    // The last scan's results describe text that may have changed since: hide them until this one is in.
    results.hidden = true;
    try {
      if (!runtime) {
        runtime = loadRuntime();
        runtime.catch(function () {
          runtime = null; // let the next press try again
        });
      }
      const scan = await runtime;
      stopHeartbeat();
      enterStep("Scanning " + name + ".");
      await settle();
      render(JSON.parse(scan(name, text)), name);
    } catch (error) {
      const failure = error instanceof PlaygroundError
        ? error
        : new PlaygroundError("AgentAuditKit stopped with an error.", lastLine(error));
      announce("The scan could not run. " + failure.sentence + (hadResults ? " Earlier results were cleared." : ""));
      showFailure(failure.detail);
    } finally {
      // No step to repeat from here on, so a press queued during the freeze leaves the result alone.
      step = "";
      stopHeartbeat();
      // A key press or click queued while Python held the main thread arrives now, while the page
      // is still busy, and is ignored rather than starting a second scan.
      await pause(50);
      setBusy(false);
    }
  }

  async function onExample() {
    if (busy) {
      onBusyPress();
      return;
    }
    const name = filename.value;
    showFailure("");
    try {
      if (!examples) {
        examples = fetchChecked("examples.json", null, "the example files").then(function (response) {
          return response.json();
        });
        examples.catch(function () {
          examples = null;
        });
      }
      const all = await examples;
      const example = all[name];
      if (typeof example !== "string") {
        announce("There is no example for " + name + "; File contents is unchanged.");
        return;
      }
      const replaced = snippet.value.trim() !== "";
      snippet.value = example;
      clearError();
      announce(
        (replaced
          ? "Replaced File contents with the example for " + name + "."
          : "Pasted the example for " + name + " into File contents.") + " Press Scan to scan it."
      );
    } catch (error) {
      const failure = error instanceof PlaygroundError
        ? error
        : new PlaygroundError("The examples could not be read.", lastLine(error));
      announce(failure.sentence);
      showFailure(failure.detail);
    }
  }

  form.addEventListener("submit", onSubmit);
  exampleButton.addEventListener("click", onExample);
  snippet.addEventListener("input", function () {
    if (errorKind === "empty" && snippet.value.trim()) {
      clearError();
    } else if (errorKind === "size" && byteLength(snippet.value) <= MAX_SNIPPET_BYTES) {
      clearError();
    }
  });
  // The table can come to overflow without the window resizing (text-only zoom, a narrower
  // column), so the scroller and the table it holds are watched themselves.
  if (typeof window.ResizeObserver === "function") {
    const watcher = new window.ResizeObserver(updateTableFocus);
    watcher.observe(tableWrap);
    watcher.observe(document.getElementById("findings"));
  } else {
    window.addEventListener("resize", updateTableFocus);
  }
  tableWrap.addEventListener("blur", updateTableFocus);
})();
