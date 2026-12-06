// Run by `npm test` (node --test) after `tsc` compiles it to out/test/. It needs no
// VS Code: serverCommand.ts does not import the `vscode` module.

import { test } from "node:test";
import * as assert from "node:assert/strict";
import { readFileSync } from "fs";
import * as path from "path";
import { chooseServerCommand, documentSelector, parseVersion, Probe, SERVER_ARGS } from "../serverCommand";
import { DOCUMENT_PATTERNS } from "../surfaces.generated";

const VERSION = "0.9.0";

/** A probe that answers from a table, and records what was asked. */
function probe(answers: Record<string, string | null>): Probe & { asked: string[] } {
  const asked: string[] = [];
  const fn = (async (command: string, args: string[]) => {
    asked.push([command, ...args].join(" "));
    return command in answers ? answers[command] : null;
  }) as Probe & { asked: string[] };
  fn.asked = asked;
  return fn;
}

test("reads the version click prints", () => {
  assert.equal(parseVersion("agent-audit-kit, version 0.9.0\n"), "0.9.0");
  assert.equal(parseVersion("aak, version 1.2.3rc1"), "1.2.3rc1");
  assert.equal(parseVersion("command not found"), null);
});

test("the CLI on PATH at the extension's version is started as it is", async () => {
  const chosen = await chooseServerCommand([], VERSION, probe({ "agent-audit-kit": "agent-audit-kit, version 0.9.0" }));
  assert.ok(!("error" in chosen));
  assert.equal(chosen.command, "agent-audit-kit");
  assert.deepEqual(chosen.args, ["inspect-ide", "--serve"]);
});

test("another version on PATH gives way to uvx and the extension's release", async () => {
  const p = probe({ "agent-audit-kit": "agent-audit-kit, version 0.6.39", uvx: "uvx 0.9.9" });
  const chosen = await chooseServerCommand([], VERSION, p);
  assert.ok(!("error" in chosen));
  assert.equal(chosen.command, "uvx");
  assert.deepEqual(chosen.args, ["agent-audit-kit==0.9.0", "inspect-ide", "--serve"]);
  assert.match(chosen.reason, /0\.6\.39 on PATH/);
});

test("no CLI and uv installed: uvx runs the extension's release", async () => {
  const chosen = await chooseServerCommand([], VERSION, probe({ uvx: "uvx 0.9.9" }));
  assert.ok(!("error" in chosen));
  assert.equal(chosen.command, "uvx");
  assert.equal(chosen.args[0], "agent-audit-kit==0.9.0");
});

test("another version on PATH and no uv: that CLI, with the mismatch said", async () => {
  const chosen = await chooseServerCommand([], VERSION, probe({ "agent-audit-kit": "agent-audit-kit, version 0.6.39" }));
  assert.ok(!("error" in chosen));
  assert.equal(chosen.command, "agent-audit-kit");
  assert.match(chosen.reason, /0\.6\.39 on PATH; this extension is 0\.9\.0/);
});

test("nothing installed: a short warning, and both install commands in the log text", async () => {
  const chosen = await chooseServerCommand([], VERSION, probe({}));
  assert.ok("error" in chosen);
  assert.match(chosen.error, /^AgentAuditKit: /);
  assert.match(chosen.error, /pipx or uv/);
  assert.ok(chosen.error.split(/\s+/).length <= 25, "the warning carries buttons; its text stays short");
  assert.doesNotMatch(chosen.error, /`/, "a notification shows backticks literally");
  assert.match(chosen.detail, /pipx install agent-audit-kit/);
  assert.match(chosen.detail, /uv tool install agent-audit-kit/);
});

test("the setting wins and nothing is probed", async () => {
  const p = probe({ "agent-audit-kit": "agent-audit-kit, version 0.9.0" });
  const chosen = await chooseServerCommand(["/opt/aak/bin/aak", "inspect-ide", "--serve"], VERSION, p);
  assert.ok(!("error" in chosen));
  assert.equal(chosen.command, "/opt/aak/bin/aak");
  assert.deepEqual(chosen.args, ["inspect-ide", "--serve"]);
  assert.deepEqual(p.asked, []);
});

test("a setting holding no usable string is ignored", async () => {
  const chosen = await chooseServerCommand(["", 7, null], VERSION, probe({ uvx: "uvx 0.9.9" }));
  assert.ok(!("error" in chosen));
  assert.equal(chosen.command, "uvx");
});

test("the server arguments never carry --stdio", () => {
  assert.ok(!SERVER_ARGS.includes("--stdio"));
});

test("the document selector is the generated list, on disk files only", () => {
  const selector = documentSelector();
  assert.equal(selector.length, DOCUMENT_PATTERNS.length);
  assert.ok(selector.every((filter) => filter.scheme === "file"));
  const patterns = selector.map((filter) => filter.pattern);
  for (const agentFile of ["**/*.json", "**/*.md", "**/*.toml", "**/*.yaml", "**/.cursorrules"]) {
    assert.ok(patterns.includes(agentFile), agentFile);
  }
});

test("the manifest's version is the one the uvx pin would use", () => {
  // out/test/ -> the extension root
  const manifest = JSON.parse(readFileSync(path.join(__dirname, "..", "..", "package.json"), "utf-8"));
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
  assert.equal(manifest.contributes.configuration.properties["agent-audit-kit.languageServer.command"].scope, "machine");
});
