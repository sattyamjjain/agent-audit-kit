// Run docs/playground/playground.js against a fake page and a fake Pyodide, and print what its
// status region said. tests/test_playground.py runs it with Node (skipped where Node is absent).
//
// The fake scan holds the main thread the way Python does, and while it holds it, it queues the
// presses a reader makes during a freeze: a Scan and an Example press, which the page handles
// only after the scan returns, while it is still busy. A press that re-announced the current step
// then would cancel the result's announcement and leave "Scanning X." on the page.
//
// Usage: node harness.mjs PLAYGROUND_JS SCENARIO
//   SCENARIO is "queued-press" (a clean scan with presses queued during and just before the
//   freeze) or "broken-json" (the text does not parse and no configuration was read).
// Prints one JSON object: {final, duringFreeze, scans, log}.

import { readFileSync } from "node:fs";
import vm from "node:vm";

const [scriptPath, scenario] = process.argv.slice(2);
const log = [];

class FakeElement {
  constructor(id) {
    this.id = id;
    this.hidden = false;
    this.value = "";
    this.className = "";
    this.scope = "";
    this.href = "";
    this.attributes = {};
    this.children = [];
    this.listeners = {};
    this.text = "";
  }
  get textContent() {
    return this.text + this.children.map((c) => c.textContent).join("");
  }
  set textContent(value) {
    this.text = String(value);
    this.children = [];
    if (this.id === "status" && this.text) {
      log.push(this.text);
    }
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
  getAttribute(name) {
    return name in this.attributes ? this.attributes[name] : null;
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  appendChild(child) {
    this.children.push(child);
    return child;
  }
  addEventListener(type, handler) {
    this.listeners[type] = handler;
  }
  focus() {
    fakeDocument.activeElement = this;
  }
  get scrollWidth() {
    return 100;
  }
  get clientWidth() {
    return 100;
  }
}

const elements = new Map();
const fakeDocument = {
  activeElement: null,
  getElementById(id) {
    if (!elements.has(id)) {
      elements.set(id, new FakeElement(id));
    }
    return elements.get(id);
  },
  querySelector() {
    return this.getElementById("findings-tbody");
  },
  createElement(tag) {
    return new FakeElement("");
  },
  createTextNode(text) {
    return { textContent: text };
  },
};

let scans = 0;
let duringFreeze = null;
const form = fakeDocument.getElementById("scan-form");
const example = fakeDocument.getElementById("example-button");
const status = fakeDocument.getElementById("status");

function freeze(ms) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    // Python holding the main thread
  }
}

function report() {
  const broken = scenario === "broken-json";
  return JSON.stringify({
    report: {
      version: "0.0.0",
      findings: broken ? [] : [
        { ruleId: "AAK-X-001", severity: "high", title: "t", lineNumber: 1, evidence: "e", remediation: "r", helpUri: null },
      ],
      summary: { complete: true, agentSurfaceFiles: broken ? 0 : 1, info: 0, suppressed: 0, scannerFailures: 0 },
      notices: [],
      dataFeeds: { knownVulnerabilities: { generatedAt: "2026-12-06T00:00:00Z", stale: "false" } },
    },
    parse: broken ? { line: 1, column: 2, message: "not valid JSON (Expecting value)" } : null,
  });
}

function scan() {
  scans += 1;
  duringFreeze = status.textContent;
  // Presses made while the page is frozen, delivered once it returns.
  setTimeout(() => form.listeners.submit({ preventDefault() {} }), 0);
  setTimeout(() => example.listeners.click(), 0);
  freeze(300);
  return report();
}

const fakePyodide = {
  async loadPackage() {},
  unpackArchive() {},
  runPython(code) {
    if (code.includes("getsitepackages")) {
      return "/site";
    }
    // A press in the last moments before the freeze, while "Scanning X." is about to be read.
    setTimeout(() => form.listeners.submit({ preventDefault() {} }), 200);
    return scan;
  },
};

const fakeWindow = {
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  requestAnimationFrame: (callback) => setTimeout(callback, 16),
  location: { href: "https://example.test/docs/playground/", host: "example.test" },
  addEventListener() {},
  loadPyodide: async () => fakePyodide,
};

globalThis.window = fakeWindow;
globalThis.document = fakeDocument;
globalThis.fetch = async (url) => ({
  ok: true,
  status: 200,
  text: async () => "{}",
  json: async () => (String(url).endsWith("wheel.json")
    ? { wheel: "w.whl", version: "0.0.0", integrity: "sha256-x" }
    : { ".mcp.json": "{}" }),
  arrayBuffer: async () => new ArrayBuffer(1),
});

vm.runInThisContext(readFileSync(scriptPath, "utf8"), { filename: scriptPath });

fakeDocument.getElementById("filename").value = ".mcp.json";
fakeDocument.getElementById("snippet").value = scenario === "broken-json" ? "{" : "{}";
form.listeners.submit({ preventDefault() {} });

// Print once the page has gone quiet after the scan: the status unchanged for QUIET_MS, longer
// than the page's longest settle wait (1,000 ms) and its announcement delay, so any pending
// announcement, and any queued press that would overwrite the result, has landed. A fixed wait
// from the start (2,500 ms) read an empty status on a slow Windows runner, before the scan had
// finished. CAP_MS bounds a page that never goes quiet.
const QUIET_MS = 2000;
const CAP_MS = 30000;
const started = Date.now();
let seen = status.textContent;
let changedAt = Date.now();
const poll = setInterval(() => {
  const now = Date.now();
  if (status.textContent !== seen) {
    seen = status.textContent;
    changedAt = now;
  }
  if ((scans > 0 && now - changedAt >= QUIET_MS) || now - started >= CAP_MS) {
    clearInterval(poll);
    console.log(JSON.stringify({ final: status.textContent, duringFreeze, scans, log }));
  }
}, 25);
