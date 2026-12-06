/**
 * One `vscode.Diagnostic` builder for the workspace scan and the SARIF import, so
 * the two show a finding the way the language server does: `[RULE-ID] SEVERITY:
 * title: evidence`, the rule id linked to its page, source AgentAuditKit, and never
 * a Hint (VS Code leaves a Hint out of the Problems panel).
 */

import * as vscode from "vscode";
import { diagnosticShape, Level } from "./messages";
import { FindingKey } from "./scanView";

const SEVERITY: Record<Level, vscode.DiagnosticSeverity> = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
};

export function makeDiagnostic(
  range: vscode.Range,
  ruleId: string,
  severityWord: string,
  title: string,
  evidence?: string,
): vscode.Diagnostic {
  const shape = diagnosticShape(ruleId, severityWord, title, evidence);
  const diagnostic = new vscode.Diagnostic(range, shape.message, SEVERITY[shape.level]);
  diagnostic.source = shape.source;
  diagnostic.code = shape.code.target
    ? { value: shape.code.value, target: vscode.Uri.parse(shape.code.target) }
    : shape.code.value;
  return diagnostic;
}

/** A copy of a diagnostic, for the scan's store to keep (the server writes the shared shape). */
export function copyDiagnostic(diagnostic: vscode.Diagnostic): vscode.Diagnostic {
  const copy = new vscode.Diagnostic(diagnostic.range, diagnostic.message, diagnostic.severity);
  copy.source = diagnostic.source;
  copy.code = diagnostic.code;
  copy.tags = diagnostic.tags;
  copy.relatedInformation = diagnostic.relatedInformation;
  return copy;
}

/** A diagnostic's rule id and line, to match the scan's findings against the server's. */
export function keyOf(diagnostic: vscode.Diagnostic): FindingKey {
  const code = diagnostic.code;
  const value = typeof code === "object" && code !== null ? code.value : code;
  return { code: String(value ?? ""), line: diagnostic.range.start.line };
}
