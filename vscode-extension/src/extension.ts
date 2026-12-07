import * as vscode from "vscode";
import { registerSarifCommands } from "./sarifReader";
import { AgentAuditLanguageServer } from "./lsp";
import { keyOf, makeDiagnostic } from "./diagnostics";
import { debounced, findingCount, scanFailureReason, scanFinishedMessage } from "./messages";
import { guardedSink, ScanSink, ScanView } from "./scanView";
import { PARTIAL_RULES } from "./surfaces.generated";
import { execFile } from "child_process";
import * as path from "path";

/** Shape of a single finding from `agent-audit-kit scan --format json`. */
interface AuditFinding {
  ruleId: string;
  title: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  filePath: string;
  lineNumber: number | null;
  evidence: string;
  remediation: string;
  cveReferences: string[];
  owaspMcpReferences: string[];
  owaspAgenticReferences: string[];
  adversaReferences: string[];
}

/** Top-level JSON report structure. */
interface AuditReport {
  tool: string;
  version: string;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
    filesScanned: number;
    rulesEvaluated: number;
    scanDurationMs: number;
    /** Written only when the scan hid advisory-tier findings (--include-advisory shows them). */
    advisoryHidden?: number;
  };
  findings: AuditFinding[];
  score?: number;
  grade?: string;
}

const SCAN_TIMEOUT_SECONDS = 60;
const SCAN_MAX_BUFFER_MEGABYTES = 5;
/** How long a burst of settings writes must pause before the server restarts once. */
const SETTINGS_RESTART_DELAY_MS = 2000;

/** What a workspace scan came to, for the message the scan command shows. */
type ScanOutcome =
  | { kind: "done"; findings: number; alreadyShown: number }
  | { kind: "failed"; reason: string }
  | { kind: "disabled" };

let diagnosticCollection: vscode.DiagnosticCollection;
/** The scan's whole result, published less what the language server already shows. */
let scanView: ScanView<vscode.Diagnostic>;
/** The scan's way into its collection, shut before the collection is disposed. */
let scanSink: (ScanSink<vscode.Diagnostic> & { dispose(): void }) | undefined;
let outputChannel: vscode.LogOutputChannel;
let onSaveDisposable: vscode.Disposable | undefined;
let languageServer: AgentAuditLanguageServer | undefined;

/**
 * Run the agent-audit-kit CLI and return the parsed report, or why there is none.
 */
function runScan(
  workspaceFolder: string,
  severity: string
): Promise<{ report: AuditReport } | { reason: string }> {
  return new Promise((resolve) => {
    execFile(
      "agent-audit-kit",
      ["scan", workspaceFolder, "--format", "json", "--severity", severity],
      { timeout: SCAN_TIMEOUT_SECONDS * 1000, maxBuffer: SCAN_MAX_BUFFER_MEGABYTES * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (stderr) {
          outputChannel.appendLine(`[stderr] ${stderr}`);
        }

        // The CLI exits with code 1 when findings exceed --fail-on threshold,
        // which is not an error for our purposes. We only care about the JSON.
        if (error && !stdout.trim()) {
          outputChannel.appendLine(
            `Scan failed: ${error.message}`
          );
          resolve({ reason: scanFailureReason(error, SCAN_TIMEOUT_SECONDS, SCAN_MAX_BUFFER_MEGABYTES) });
          return;
        }

        try {
          const report: AuditReport = JSON.parse(stdout);
          resolve({ report });
        } catch (parseError) {
          outputChannel.appendLine(
            `Failed to parse scan output: ${String(parseError)}`
          );
          outputChannel.appendLine(`Raw output: ${stdout.slice(0, 500)}`);
          resolve({ reason: scanFailureReason(error, SCAN_TIMEOUT_SECONDS, SCAN_MAX_BUFFER_MEGABYTES) });
        }
      }
    );
  });
}

/**
 * Convert scan findings into VS Code diagnostics grouped by file URI.
 */
function findingsToDiagnostics(
  findings: AuditFinding[],
  workspaceFolder: string
): Map<string, vscode.Diagnostic[]> {
  const diagnosticMap = new Map<string, vscode.Diagnostic[]>();

  for (const finding of findings) {
    const filePath = path.isAbsolute(finding.filePath)
      ? finding.filePath
      : path.join(workspaceFolder, finding.filePath);

    const line = finding.lineNumber ? finding.lineNumber - 1 : 0;
    const range = new vscode.Range(line, 0, line, Number.MAX_SAFE_INTEGER);

    // `[RULE-ID] SEVERITY: title: evidence`, the shape SARIF imports and the
    // language server use too: the severity in words, since CRITICAL and HIGH
    // share VS Code's Error icon.
    const diagnostic = makeDiagnostic(
      range,
      finding.ruleId,
      finding.severity,
      finding.title,
      finding.evidence
    );

    // Attach remediation as related information if available
    if (finding.remediation) {
      diagnostic.relatedInformation = [
        new vscode.DiagnosticRelatedInformation(
          new vscode.Location(vscode.Uri.file(filePath), range),
          `Remediation: ${finding.remediation}`
        ),
      ];
    }

    const uri = vscode.Uri.file(filePath).toString();
    const existing = diagnosticMap.get(uri) ?? [];
    existing.push(diagnostic);
    diagnosticMap.set(uri, existing);
  }

  return diagnosticMap;
}

/**
 * Execute a full scan and publish diagnostics.
 */
async function scanAndPublishDiagnostics(
  workspaceFolder: string
): Promise<ScanOutcome> {
  const config = vscode.workspace.getConfiguration("agent-audit-kit");
  const enabled = config.get<boolean>("enable", true);

  if (!enabled) {
    scanView.replace(new Map());
    return { kind: "disabled" };
  }

  const severity = config.get<string>("severity", "low");
  outputChannel.appendLine(
    `Scanning ${workspaceFolder} (min severity: ${severity})...`
  );

  const result = await runScan(workspaceFolder, severity);

  if ("reason" in result) {
    return { kind: "failed", reason: result.reason };
  }
  const report = result.report;

  const advisory = report.summary.advisoryHidden
    ? `; ${findingCount(report.summary.advisoryHidden)} from advisory-tier rules hidden, ` +
      "which agent-audit-kit scan --include-advisory lists"
    : "";
  outputChannel.appendLine(
    `Scan complete: ${findingCount(report.findings.length)} at ${severity} or above ` +
      `(${report.summary.total} in all${advisory}) in ${report.summary.scanDurationMs} ms`
  );

  // Replaces the previous scan's diagnostics; findings the language server already
  // shows on a file are kept back from this collection, not dropped (scanView.ts).
  const counts = scanView.replace(findingsToDiagnostics(report.findings, workspaceFolder));
  return { kind: "done", findings: counts.total, alreadyShown: counts.alreadyShown };
}

/**
 * The scan command: progress while it runs, then one message saying how it went,
 * with a button to where the results or the reason are.
 */
async function scanWorkspaceCommand(): Promise<void> {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) {
    const choice = await vscode.window.showWarningMessage(
      "AgentAuditKit: no folder is open, so there is nothing to scan. Open a folder to scan it.",
      "Open Folder"
    );
    if (choice === "Open Folder") {
      await vscode.commands.executeCommand("workbench.action.files.openFolder");
    }
    return;
  }
  // Checked before the progress starts, so a turned-off scan is not first announced as running.
  if (!vscode.workspace.getConfiguration("agent-audit-kit").get<boolean>("enable", true)) {
    await offerSettings("AgentAuditKit is turned off in settings, so the scan did not run.", "agent-audit-kit.enable");
    return;
  }
  const outcome = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "AgentAuditKit: scanning workspace" },
    () => scanAndPublishDiagnostics(folder.uri.fsPath)
  );
  if (outcome.kind === "done") {
    const choice = await vscode.window.showInformationMessage(
      scanFinishedMessage(outcome.findings, outcome.alreadyShown),
      "Open Problems"
    );
    if (choice === "Open Problems") {
      await vscode.commands.executeCommand("workbench.actions.view.problems");
    }
  } else if (outcome.kind === "failed") {
    const choice = await vscode.window.showErrorMessage(
      `AgentAuditKit: the scan did not finish: ${outcome.reason}.`,
      "Show Log"
    );
    if (choice === "Show Log") {
      outputChannel.show();
    }
  } else {
    await offerSettings("AgentAuditKit is turned off in settings, so the scan did not run.", "agent-audit-kit.enable");
  }
}

/** An information message with an Open Settings button that opens `setting`. */
async function offerSettings(message: string, setting: string): Promise<void> {
  const choice = await vscode.window.showInformationMessage(message, "Open Settings");
  if (choice === "Open Settings") {
    await vscode.commands.executeCommand("workbench.action.openSettings", setting);
  }
}

/** The restart command: restart, then say what state the server is in. */
async function restartLanguageServerCommand(): Promise<void> {
  if (!languageServer) {
    return;
  }
  const state = await languageServer.restart();
  if (state === "running") {
    void vscode.window.showInformationMessage("AgentAuditKit: language server restarted.");
  } else if (state === "disabled") {
    const setting = vscode.workspace.getConfiguration("agent-audit-kit").get<boolean>("enable", true)
      ? "agent-audit-kit.languageServer.enabled"
      : "agent-audit-kit.enable";
    await offerSettings("AgentAuditKit: the language server is turned off in settings.", setting);
  }
  // "failed": the reason is already on screen, from lsp.ts or the client.
}

/**
 * Extension entry point.
 */
export function activate(context: vscode.ExtensionContext): void {
  // A log channel, so the language client writes to the same one.
  outputChannel = vscode.window.createOutputChannel("AgentAuditKit", { log: true });
  diagnosticCollection =
    vscode.languages.createDiagnosticCollection("agent-audit-kit");

  context.subscriptions.push(outputChannel);
  context.subscriptions.push(diagnosticCollection);
  scanSink = guardedSink<vscode.Diagnostic>({
    clear: () => diagnosticCollection.clear(),
    set: (uri, entries) => diagnosticCollection.set(vscode.Uri.parse(uri), entries),
  });
  context.subscriptions.push(scanSink);
  scanView = new ScanView<vscode.Diagnostic>(
    scanSink,
    keyOf,
    (uri) => languageServer?.reported(vscode.Uri.parse(uri)) ?? [],
    new Set(PARTIAL_RULES)
  );

  // SARIF loading lives in its own module with its own diagnostic collection
  // ("agent-audit-kit-sarif"), so imported findings never overwrite the ones
  // this extension produces itself. It was written, never imported, and
  // therefore never ran until v0.3.87.
  registerSarifCommands(context);

  // Register the command to show the output channel
  const showOutputCommand = vscode.commands.registerCommand(
    "agent-audit-kit.showOutput",
    () => {
      // Focus moves to the log, so a screen reader reads it.
      outputChannel.show();
    }
  );
  context.subscriptions.push(showOutputCommand);

  // No Quick Fix: AAK edits nothing from the editor. A finding's remediation is in
  // its related information, which the Problems panel and the hover show.

  // Register manual scan command
  const scanCommand = vscode.commands.registerCommand("agent-audit-kit.scan", scanWorkspaceCommand);
  context.subscriptions.push(scanCommand);

  // Auto-scan on file save
  onSaveDisposable = vscode.workspace.onDidSaveTextDocument(
    async (document: vscode.TextDocument) => {
      const config = vscode.workspace.getConfiguration("agent-audit-kit");
      const autoScan = config.get<boolean>("autoScanOnSave", false);

      if (!autoScan) {
        return;
      }

      const supportedLanguages = ["json", "yaml", "jsonc"];
      if (!supportedLanguages.includes(document.languageId)) {
        return;
      }

      const folder = vscode.workspace.getWorkspaceFolder(document.uri);
      if (!folder) {
        return;
      }

      await scanAndPublishDiagnostics(folder.uri.fsPath);
    }
  );
  context.subscriptions.push(onSaveDisposable);

  // The language server checks each open agent file as you type, through the
  // CLI's `inspect-ide --serve`, the release matching this extension's version.
  const version = String(context.extension.packageJSON.version ?? "");
  languageServer = new AgentAuditLanguageServer(version, outputChannel);
  context.subscriptions.push(
    // Each publication updates which scan findings stay hidden (a fix in the buffer
    // keeps the scan's copy hidden), which are fixed on disk (a clean publication of
    // an open file), and which show again (the file closed, or the server stopped).
    languageServer.onDidPublish((publication) => scanView.serverPublished(publication)),
    languageServer.onDidStop(() => scanView.serverStopped())
  );
  // Each keystroke in the Settings editor is a settings write; restarting on each
  // would start (and can fail) the server once per keystroke.
  const restartSoon = debounced(() => void languageServer?.restart(), SETTINGS_RESTART_DELAY_MS, {
    set: (callback, ms) => setTimeout(callback, ms),
    clear: (handle) => clearTimeout(handle),
  });
  context.subscriptions.push(
    vscode.commands.registerCommand("agent-audit-kit.restartLanguageServer", restartLanguageServerCommand),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (
        event.affectsConfiguration("agent-audit-kit.languageServer") ||
        event.affectsConfiguration("agent-audit-kit.enable")
      ) {
        restartSoon.trigger();
      }
    }),
    { dispose: () => restartSoon.cancel() },
  );

  if (AgentAuditLanguageServer.enabled()) {
    // The server publishes each open file's findings, so the workspace scan
    // runs only when asked (the scan command, or autoScanOnSave): scanning on
    // activation too would list every open file's findings twice.
    void languageServer.start();
  } else {
    const initialFolder = vscode.workspace.workspaceFolders?.[0];
    if (initialFolder) {
      void scanAndPublishDiagnostics(initialFolder.uri.fsPath);
    }
  }

  outputChannel.appendLine("AgentAuditKit extension activated.");
}

/**
 * Extension teardown. VS Code waits for the returned promise, so the language
 * server gets its shutdown and exit messages. The server stops first: its stop
 * makes the scan publish again, which must happen before the collection goes.
 */
export async function deactivate(): Promise<void> {
  const server = languageServer;
  languageServer = undefined;
  await server?.stop();
  scanSink?.dispose();
  diagnosticCollection?.clear();
  diagnosticCollection?.dispose();
  onSaveDisposable?.dispose();
  outputChannel?.dispose();
}
