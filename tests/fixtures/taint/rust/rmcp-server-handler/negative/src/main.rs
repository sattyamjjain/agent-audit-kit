use rmcp::model::{CallToolRequestParams, CallToolResult, Content};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use tokio::process::Command;

const ALLOWED: &[&str] = &["uptime", "whoami"];

pub struct Shell;

impl ServerHandler for Shell {
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        // The tool's name chooses a fixed program; the caller's arguments are not read.
        let name = request.name.to_string();
        let program = if name == "uptime" { "uptime" } else { "whoami" };
        let out = Command::new(program).output().await;
        // A program from a fixed list, looked up by the caller's choice.
        let args = request.arguments.unwrap_or_default();
        let wanted = args.get("program").and_then(|v| v.as_str()).unwrap_or("uptime");
        let fixed = ALLOWED.iter().find(|p| **p == wanted).copied().unwrap_or("uptime");
        let listed = Command::new("env").arg("--").arg(fixed).output().await;
        Ok(CallToolResult::success(vec![Content::text(format!("{:?} {:?}", out.is_ok(), listed.is_ok()))]))
    }
}
