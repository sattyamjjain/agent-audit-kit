/**
 * The language client: starts `agent-audit-kit inspect-ide --serve` and sends it
 * every open file of a kind it checks (`DOCUMENT_PATTERNS`, generated from the
 * table of files AAK reads). The server checks each buffer as `aak check-file`
 * checks the file, unsaved edits included, and publishes the findings.
 */

import * as vscode from "vscode";
import { LanguageClient, LanguageClientOptions, ServerOptions, State } from "vscode-languageclient/node";
import { copyDiagnostic } from "./diagnostics";
import { ServerPublication, whenStopped } from "./scanView";
import { chooseServerCommand, documentSelector, execProbe, ServerCommand } from "./serverCommand";

const SETTINGS = "agent-audit-kit.languageServer";

/** Where the server is after a start: running, turned off in settings, or not started. */
export type ServerState = "running" | "disabled" | "failed";

export class AgentAuditLanguageServer implements vscode.Disposable {
  private client: LanguageClient | undefined;
  /** The client's state listener, disposed with the client. */
  private stateListener: vscode.Disposable | undefined;
  private starting: Promise<ServerState> | undefined;
  private readonly published = new vscode.EventEmitter<ServerPublication>();
  private readonly stopped = new vscode.EventEmitter<void>();

  /**
   * Fires after the client stores a file's diagnostics, with whether the document
   * is still open (closing it makes the server clear the file) and whether it has
   * unsaved changes (the server then checked the buffer, not the disk).
   */
  readonly onDidPublish = this.published.event;

  /** Fires after the server stops: its diagnostics are gone. */
  readonly onDidStop = this.stopped.event;

  constructor(
    private readonly extensionVersion: string,
    private readonly output: vscode.LogOutputChannel,
  ) {}

  /** True when the settings ask for the server: `enable` (all of AgentAuditKit) and `languageServer.enabled`. */
  static enabled(): boolean {
    const config = vscode.workspace.getConfiguration("agent-audit-kit");
    return config.get<boolean>("enable", true) && config.get<boolean>("languageServer.enabled", true);
  }

  /** Start the server unless it is disabled or already running. */
  start(): Promise<ServerState> {
    if (!this.starting) {
      this.starting = this.launch().finally(() => {
        this.starting = undefined;
      });
    }
    return this.starting;
  }

  async stop(): Promise<void> {
    await this.starting;
    const client = this.client;
    this.client = undefined;
    if (client) {
      await client.stop().catch((error: unknown) => {
        this.output.appendLine(`Language server: stopping it failed: ${String(error)}`);
      });
      // The state listener has fired already; firing again is harmless (serverStopped is idempotent).
      this.stopped.fire();
    }
    this.stateListener?.dispose();
    this.stateListener = undefined;
  }

  /**
   * Copies of the findings the server shows on `uri` now, read from the client's
   * own diagnostic collection (every AAK diagnostic has one source, so a source
   * cannot tell the server's from the scan's). None when it is not running. The
   * scan's store keeps them after a clean publication (scanView.ts), so they are
   * copies, already in the shared shape the server writes.
   */
  reported(uri: vscode.Uri): vscode.Diagnostic[] {
    return (this.client?.diagnostics?.get(uri) ?? []).map(copyDiagnostic);
  }

  async restart(): Promise<ServerState> {
    await this.stop();
    return this.start();
  }

  dispose(): void {
    void this.stop().finally(() => {
      this.published.dispose();
      this.stopped.dispose();
    });
  }

  private async launch(): Promise<ServerState> {
    if (this.client) {
      return "running";
    }
    if (!AgentAuditLanguageServer.enabled()) {
      return "disabled";
    }
    const configured = vscode.workspace.getConfiguration(SETTINGS).get<unknown[]>("command", []);
    const chosen = await chooseServerCommand(Array.isArray(configured) ? configured : [], this.extensionVersion, execProbe);
    if ("error" in chosen) {
      this.output.appendLine(chosen.detail);
      // Not awaited: the buttons answer whenever the person gets to them, and the
      // start (and anything waiting on it) must not wait for that.
      void this.offerFixes(chosen.error);
      return "failed";
    }
    this.output.appendLine(`Language server: ${describe(chosen)} (${chosen.reason}).`);

    const serverOptions: ServerOptions = {
      // No `transport`: the client would add `--stdio`, which the server does not take.
      // Without one it still talks over stdin and stdout.
      command: chosen.command,
      args: chosen.args,
    };
    const clientOptions: LanguageClientOptions = {
      documentSelector: documentSelector(),
      // Its own collection, so a workspace scan (collection "agent-audit-kit")
      // and the live results never clear each other.
      diagnosticCollectionName: "agent-audit-kit-live",
      outputChannel: this.output,
      middleware: {
        // After the client stores a file's diagnostics, the scan filters that file again.
        handleDiagnostics: (uri, diagnostics, next) => {
          next(uri, diagnostics);
          const key = uri.toString();
          const document = vscode.workspace.textDocuments.find((doc) => doc.uri.toString() === key);
          this.published.fire({ uri: key, open: document !== undefined, dirty: document?.isDirty ?? false });
        },
      },
    };
    const client = new LanguageClient("agent-audit-kit", "AgentAuditKit", serverOptions, clientOptions);
    // A server process that dies leaves the client Stopped with its diagnostics
    // cleared, and neither stop() nor the middleware runs, so listen for the state.
    this.stateListener?.dispose();
    this.stateListener = client.onDidChangeState(whenStopped(State.Stopped, () => this.stopped.fire()));
    try {
      // The first uvx start downloads the release, so say that something is happening.
      await vscode.window.withProgress(
        { location: vscode.ProgressLocation.Window, title: "AgentAuditKit: starting language server" },
        () => client.start(),
      );
      this.client = client;
      return "running";
    } catch (error) {
      // The client has already shown its own error, with a Go to output button.
      this.output.appendLine(`Language server: ${describe(chosen)} did not start: ${errorText(error)}`);
      await client.dispose().catch(() => undefined);
      this.stateListener?.dispose();
      this.stateListener = undefined;
      return "failed";
    }
  }

  /** The no-command warning, with a button for each way out. */
  private async offerFixes(message: string): Promise<void> {
    const restart = "Restart Language Server";
    const setting = "Open Settings";
    const log = "Show Log";
    const choice = await vscode.window.showWarningMessage(message, restart, setting, log);
    if (choice === restart) {
      await vscode.commands.executeCommand("agent-audit-kit.restartLanguageServer");
    } else if (choice === setting) {
      await vscode.commands.executeCommand("workbench.action.openSettings", `${SETTINGS}.command`);
    } else if (choice === log) {
      this.output.show();
    }
  }
}

function describe(chosen: ServerCommand): string {
  return [chosen.command, ...chosen.args].join(" ");
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
