/**
 * SARIF reader — surfaces inline diagnostics + rule-doc hovers from the
 * SARIF file the AAK CLI / GitHub Action writes. Pairs with extension.ts
 * (which already runs the JSON scan on save) so users can either:
 *
 *   - Edit a config file (extension runs scan on save → diagnostics)
 *   - Open a SARIF file (this reader surfaces the same diagnostics)
 *
 * Scaffolded for v0.3.8. Full marketplace publish queues for v0.4.0.
 */

import * as vscode from "vscode";
import * as fs from "fs";
import * as path from "path";
import { makeDiagnostic } from "./diagnostics";
import { findingCount, sarifSeverityWord, sarifTitleAndEvidence } from "./messages";

interface SarifResult {
  ruleId: string;
  message: { text?: string };
  level?: "error" | "warning" | "note" | "none";
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number; startColumn?: number };
    };
  }>;
  properties?: { aak_diff_state?: string; "security-severity"?: string };
}

interface SarifRun {
  results?: SarifResult[];
  tool?: { driver?: { rules?: Array<{ id: string; shortDescription?: { text?: string }; help?: { text?: string; markdown?: string } }> } };
}

interface Sarif {
  runs?: SarifRun[];
}

const DIAG_COLLECTION_NAME = "agent-audit-kit-sarif";

export function loadSarif(sarifPath: string): Sarif {
  const text = fs.readFileSync(sarifPath, "utf-8");
  return JSON.parse(text) as Sarif;
}

/**
 * Show the results that name a file as diagnostics, shaped as the workspace scan
 * shapes its own (`makeDiagnostic`); returns how many it showed. None is a Hint,
 * so each one counted is listed in the Problems panel.
 */
export function applySarifToDiagnostics(
  sarif: Sarif,
  workspaceRoot: string,
  collection: vscode.DiagnosticCollection,
): number {
  collection.clear();
  let shown = 0;
  const byUri = new Map<string, vscode.Diagnostic[]>();
  for (const run of sarif.runs ?? []) {
    // A rule's title, from the run's rule table, for `[RULE-ID] SEVERITY: title`.
    const titles = new Map<string, string>();
    for (const rule of run.tool?.driver?.rules ?? []) {
      if (rule.id && rule.shortDescription?.text) {
        titles.set(rule.id, rule.shortDescription.text);
      }
    }
    for (const result of run.results ?? []) {
      const loc = result.locations?.[0]?.physicalLocation;
      if (!loc?.artifactLocation?.uri) continue;
      const fileUri = path.isAbsolute(loc.artifactLocation.uri)
        ? loc.artifactLocation.uri
        : path.join(workspaceRoot, loc.artifactLocation.uri);
      const startLine = (loc.region?.startLine ?? 1) - 1;
      const startCol = (loc.region?.startColumn ?? 1) - 1;
      const range = new vscode.Range(startLine, startCol, startLine, startCol + 80);
      const severity = sarifSeverityWord(result.properties?.["security-severity"], result.level);
      const { title, evidence } = sarifTitleAndEvidence(result.message?.text ?? "", titles.get(result.ruleId));
      const diag = makeDiagnostic(range, result.ruleId, severity, title, evidence);
      const list = byUri.get(fileUri) ?? [];
      list.push(diag);
      byUri.set(fileUri, list);
      shown += 1;
    }
  }
  for (const [uri, diags] of byUri) {
    collection.set(vscode.Uri.file(uri), diags);
  }
  return shown;
}

export function registerSarifCommands(context: vscode.ExtensionContext): void {
  const collection = vscode.languages.createDiagnosticCollection(DIAG_COLLECTION_NAME);
  context.subscriptions.push(collection);

  context.subscriptions.push(
    vscode.commands.registerCommand("agent-audit-kit.loadSarif", async () => {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { SARIF: ["sarif", "json"] },
      });
      if (!picked || picked.length === 0) return;
      const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? "";
      let shown: number;
      try {
        shown = applySarifToDiagnostics(loadSarif(picked[0].fsPath), root, collection);
      } catch (e) {
        void vscode.window.showErrorMessage(
          `AgentAuditKit: could not load the SARIF report: ${(e as Error).message}`,
        );
        return;
      }
      const choice = await vscode.window.showInformationMessage(
        `AgentAuditKit: loaded the SARIF report, ${findingCount(shown)} shown in Problems.`,
        "Open Problems",
      );
      if (choice === "Open Problems") {
        await vscode.commands.executeCommand("workbench.actions.view.problems");
      }
    }),
  );
}
