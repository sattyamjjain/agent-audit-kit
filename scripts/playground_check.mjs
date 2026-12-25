// Run AgentAuditKit's wheel in Node's `pyodide` package, as docs/playground/ runs it in a browser.
//
// The playground runs AgentAuditKit in Pyodide, whose CPython (3.14 for Pyodide 314) the test
// matrix does not cover, and installs it from a wheel without its click dependency. A scanner
// that cannot import there, or a hash the page pins that no longer matches the release it names,
// would show only in a reader's browser. This script checks both where CI can see it
// (.github/workflows/playground.yml):
//
//   1. index.html, playground.js and scripts/network_surfaces.py pin one Pyodide version, the
//      installed package's;
//   2. the installed pyodide.js and pyodide-lock.json match the integrity values the page pins
//      (the npm package and the CDN's versioned directory serve the same bytes);
//   3. PyYAML loads from Pyodide's distribution, checked against that lock file, and the wheel
//      unpacks into site-packages;
//   4. every registered scanner imports (run_snippet loads the registry strictly), and there are
//      SCANNER_COUNT of them;
//   5. each example in docs/playground/examples.json, scanned by run_snippet, reports at least one
//      finding, from a complete scan that read only the bundled feeds; a planted .mcp.json naming
//      a remote server on cleartext http reports AAK-TRANSPORT-001, and parse_problem reports a
//      .mcp.json that stops mid-object.
//
// Usage: node scripts/playground_check.mjs WHEEL PYODIDE_PACKAGE_DIR
//   WHEEL                 agent_audit_kit-<version>-py3-none-any.whl, built from this checkout
//   PYODIDE_PACKAGE_DIR   node_modules/pyodide after `npm install pyodide@<pinned version>`
// Exit 0 when every check holds, 1 when one does not, 2 on a usage error.

import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PAGE_DIR = join(REPO, "docs", "playground");

function fail(message) {
  console.error(`playground-check: ${message}`);
  process.exit(1);
}

function pinned(text, pattern, what) {
  const match = text.match(pattern);
  if (!match) {
    fail(`could not find ${what}`);
  }
  return match.slice(1);
}

function integrityOf(file, algorithm) {
  const digest = createHash(algorithm).update(readFileSync(file)).digest("base64");
  return `${algorithm}-${digest}`;
}

const [wheelPath, packageDir] = process.argv.slice(2);
if (!wheelPath || !packageDir) {
  console.error("usage: node scripts/playground_check.mjs WHEEL PYODIDE_PACKAGE_DIR");
  process.exit(2);
}

// 1 and 2: the pins agree with each other and with the release they name.
const html = readFileSync(join(PAGE_DIR, "index.html"), "utf8");
const script = readFileSync(join(PAGE_DIR, "playground.js"), "utf8");
const surfaces = readFileSync(join(REPO, "scripts", "network_surfaces.py"), "utf8");
const [htmlVersion, loaderIntegrity] = pinned(
  html,
  /src="https:\/\/cdn\.jsdelivr\.net\/pyodide\/v([^/"]+)\/full\/pyodide\.js"\s+integrity="([^"]+)"/,
  "the pinned pyodide.js script tag in index.html",
);
const [scriptVersion] = pinned(script, /const PYODIDE_VERSION = "([^"]+)";/, "PYODIDE_VERSION in playground.js");
const [lockIntegrity] = pinned(script, /const LOCK_INTEGRITY = "([^"]+)";/, "LOCK_INTEGRITY in playground.js");
const [docsVersion] = pinned(surfaces, /PLAYGROUND_PYODIDE_VERSION = "([^"]+)"/, "PLAYGROUND_PYODIDE_VERSION");
const installed = JSON.parse(readFileSync(join(packageDir, "package.json"), "utf8")).version;
const versions = { "index.html": htmlVersion, "playground.js": scriptVersion, "network_surfaces.py": docsVersion, installed };
if (new Set(Object.values(versions)).size !== 1) {
  fail(`the Pyodide versions disagree: ${JSON.stringify(versions)}`);
}
for (const [file, want] of [
  ["pyodide.js", loaderIntegrity],
  ["pyodide-lock.json", lockIntegrity],
]) {
  const have = integrityOf(join(packageDir, file), want.split("-")[0]);
  if (have !== want) {
    fail(`${file} of Pyodide ${installed} is ${have}, but the page pins ${want}`);
  }
}
console.log(`pins: Pyodide ${installed} in all three files; pyodide.js and pyodide-lock.json match their hashes`);

// 3: load Pyodide as the page does, from the same lock file, then PyYAML and the wheel.
const indexURL = `https://cdn.jsdelivr.net/pyodide/v${installed}/full/`;
const { loadPyodide } = await import(pathToFileURL(join(packageDir, "pyodide.mjs")).href);
const pyodide = await loadPyodide({
  indexURL: packageDir.endsWith("/") ? packageDir : `${packageDir}/`,
  lockFileContents: readFileSync(join(packageDir, "pyodide-lock.json"), "utf8"),
  packageBaseUrl: indexURL,
  // Without it Pyodide caches PyYAML under a directory named after the URL, `https:/...`,
  // relative to the working directory: inside the checkout.
  packageCacheDir: mkdtempSync(join(tmpdir(), "aak-pyodide-packages-")),
});
// An error is reported by its message alone: Node's own report of an uncaught one prints the
// minified runtime line it came from, tens of kilobytes that bury the message.
function guarded(what, step) {
  try {
    return step();
  } catch (error) {
    fail(`${what} failed:\n${error && error.message ? error.message : error}`);
  }
}
await pyodide.loadPackage("pyyaml", { checkIntegrity: true });
const sitePackages = guarded("finding site-packages", () => pyodide.runPython("import site; site.getsitepackages()[0]"));
guarded("unpacking the wheel", () =>
  // A Uint8Array, as the page passes an ArrayBuffer: Pyodide does not take a Node Buffer.
  pyodide.unpackArchive(new Uint8Array(readFileSync(wheelPath)), "wheel", { extractDir: sitePackages }),
);
guarded("writing examples.json", () =>
  pyodide.FS.writeFile("/tmp/examples.json", readFileSync(join(PAGE_DIR, "examples.json"), "utf8")),
);

// 4 and 5: scan the examples and the planted file in Python.
function runPython(code) {
  return guarded("the scan", () => pyodide.runPython(code));
}
const outcome = JSON.parse(
  runPython(`
import json, sys
from agent_audit_kit import SCANNER_COUNT, __version__
from agent_audit_kit.engine import _get_registry
from agent_audit_kit.playground import PLAYGROUND_FILENAMES, parse_problem, run_snippet

problems = []
lines = []
loaded = len(_get_registry(strict_loading=True))
if loaded != SCANNER_COUNT:
    problems.append(f"{loaded} scanners loaded, SCANNER_COUNT is {SCANNER_COUNT}")
with open("/tmp/examples.json", encoding="utf-8") as handle:
    examples = json.load(handle)
if sorted(examples) != sorted(PLAYGROUND_FILENAMES):
    problems.append(f"examples.json holds {sorted(examples)}, the playground offers {sorted(PLAYGROUND_FILENAMES)}")
for name in PLAYGROUND_FILENAMES:
    report = run_snippet(name, examples.get(name, ""))
    summary = report["summary"]
    origins = sorted({feed.get("origin", "?") for feed in report.get("dataFeeds", {}).values()})
    rules = sorted({finding["ruleId"] for finding in report["findings"]})
    lines.append(f"{name}: {summary['reported']} findings, complete={summary['complete']}, feeds={origins}, {rules}")
    if not report["findings"]:
        problems.append(f"the example for {name} reported no finding")
    if not summary["complete"]:
        problems.append(f"the scan of {name} was incomplete: {report.get('scannerFailures')}")
    if origins != ["bundled"]:
        problems.append(f"the scan of {name} read feeds from {origins}, not only the bundled copies")
planted = run_snippet(".mcp.json", '{"mcpServers": {"remote": {"type": "http", "url": "http://mcp.example.invalid/mcp"}}}')
if "AAK-TRANSPORT-001" not in {finding["ruleId"] for finding in planted["findings"]}:
    problems.append("the planted .mcp.json did not report AAK-TRANSPORT-001")
if parse_problem(".mcp.json", '{"mcpServers": {') is None:
    problems.append("parse_problem did not report a .mcp.json that stops mid-object")
json.dumps({"version": __version__, "python": sys.version.split()[0], "scanners": loaded, "lines": lines, "problems": problems})
`),
);

console.log(`AgentAuditKit ${outcome.version} on Python ${outcome.python} in Pyodide ${installed}: ${outcome.scanners} scanners`);
for (const line of outcome.lines) {
  console.log(`  ${line}`);
}
if (outcome.problems.length) {
  fail(outcome.problems.join("; "));
}
console.log("playground-check: every check holds");
