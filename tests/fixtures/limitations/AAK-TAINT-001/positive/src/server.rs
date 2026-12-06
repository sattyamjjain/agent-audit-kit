use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    #[tool(description = "List a directory")]
    fn list(&self, Parameters(ListArgs { path }): Parameters<ListArgs>) -> String {
        let out = Command::new("sh").arg("-c").arg(format!("ls {}", path)).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
