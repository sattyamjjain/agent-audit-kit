use rmcp::model::{CallToolRequestParams, CallToolResult, Content};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use tokio::process::Command;

pub struct Shell {
    client: reqwest::Client,
}

impl ServerHandler for Shell {
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let args = request.arguments.unwrap_or_default();
        match request.name.as_ref() {
            "exec" => {
                let program = args.get("program").and_then(|v| v.as_str()).unwrap_or("true");
                let out = Command::new(program).output().await; // expect: AAK-TAINT-001
                Ok(CallToolResult::success(vec![Content::text(format!("{:?}", out.is_ok()))]))
            }
            "mirror" => {
                let url = args["url"].as_str().unwrap_or_default().to_string();
                let body = self.client.post(&url).send().await; // expect: AAK-TAINT-004
                let dest = args["dest"].as_str().unwrap_or_default();
                tokio::fs::write(dest, format!("{:?}", body.is_ok())).await.ok(); // expect: AAK-TAINT-003
                Ok(CallToolResult::success(vec![]))
            }
            _ => Ok(CallToolResult::success(vec![])),
        }
    }
}
