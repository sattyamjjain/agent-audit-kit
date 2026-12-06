/**
 * Which command starts the language server, and which files VS Code sends it.
 *
 * Kept free of the `vscode` module so `npm test` runs it under plain Node
 * (src/test/serverCommand.test.ts); lsp.ts holds the VS Code half.
 */

import { execFile } from "child_process";
import { DOCUMENT_PATTERNS } from "./surfaces.generated";

/** The arguments that make `agent-audit-kit` a language server on stdin and stdout. */
export const SERVER_ARGS: readonly string[] = ["inspect-ide", "--serve"];

/** A command the client can start, and why it was picked (for the output log). */
export interface ServerCommand {
  command: string;
  args: string[];
  reason: string;
}

/** Why no command was picked: a short warning to show, and the full text for the log. */
export interface NoServerCommand {
  error: string;
  detail: string;
}

/**
 * Runs `command args` and resolves its stdout, or null when it cannot run or
 * exits non-zero. Injected so tests can answer without a real CLI.
 */
export type Probe = (command: string, args: string[]) => Promise<string | null>;

/** The version in `agent-audit-kit --version` output ("agent-audit-kit, version 0.9.0"). */
export function parseVersion(output: string): string | null {
  const match = /\bversion\s+(\d+\.\d+\.\d+\S*)/.exec(output);
  return match ? match[1] : null;
}

/**
 * The command the client starts.
 *
 * 1. A non-empty `agent-audit-kit.languageServer.command` setting, as given.
 * 2. `agent-audit-kit inspect-ide --serve` when the CLI on PATH is this
 *    extension's version, so the server and the extension come from one release.
 * 3. `uvx agent-audit-kit==<extension version> inspect-ide --serve` when uv is
 *    installed: the matching release, downloaded from PyPI the first time.
 * 4. The CLI on PATH at another version, noted in the log.
 * 5. Otherwise an error naming the ways to install it.
 */
export async function chooseServerCommand(
  configured: readonly unknown[],
  extensionVersion: string,
  probe: Probe,
): Promise<ServerCommand | NoServerCommand> {
  const given = configured.filter((part): part is string => typeof part === "string" && part.length > 0);
  if (given.length > 0) {
    return {
      command: given[0],
      args: given.slice(1),
      reason: "the agent-audit-kit.languageServer.command setting",
    };
  }

  const versionOutput = await probe("agent-audit-kit", ["--version"]);
  const local = versionOutput === null ? null : parseVersion(versionOutput);
  if (local === extensionVersion) {
    return {
      command: "agent-audit-kit",
      args: [...SERVER_ARGS],
      reason: `agent-audit-kit ${local} on PATH, this extension's version`,
    };
  }

  if ((await probe("uvx", ["--version"])) !== null) {
    const found = versionOutput === null ? "no agent-audit-kit on PATH" : `agent-audit-kit ${local ?? "of an unknown version"} on PATH`;
    return {
      command: "uvx",
      args: [`agent-audit-kit==${extensionVersion}`, ...SERVER_ARGS],
      reason: `${found}, so uvx runs agent-audit-kit ${extensionVersion}, this extension's version (downloaded from PyPI the first time)`,
    };
  }

  if (versionOutput !== null) {
    return {
      command: "agent-audit-kit",
      args: [...SERVER_ARGS],
      reason: `agent-audit-kit ${local ?? "of an unknown version"} on PATH; this extension is ${extensionVersion} and uv is not installed, so its results may differ from this release's`,
    };
  }

  return {
    // Short, because the warning carries buttons for restarting, the setting and the log.
    error:
      "AgentAuditKit: the language server did not start. Install agent-audit-kit with pipx or uv, or set the server command.",
    detail:
      "Language server: not started, because agent-audit-kit is not on your PATH and uv is not installed. " +
      "Install it with pipx install agent-audit-kit or uv tool install agent-audit-kit, or set " +
      "agent-audit-kit.languageServer.command, then run AgentAuditKit: Restart the language server.",
  };
}

/** A VS Code document filter for every file kind the server checks, on disk only. */
export function documentSelector(): Array<{ scheme: string; pattern: string }> {
  return DOCUMENT_PATTERNS.map((pattern) => ({ scheme: "file", pattern }));
}

/** The real probe: `execFile` with no shell and a 15 s timeout. */
export const execProbe: Probe = (command, args) =>
  new Promise((resolve) => {
    execFile(command, args, { timeout: 15_000, windowsHide: true }, (error, stdout) => {
      resolve(error ? null : String(stdout));
    });
  });
