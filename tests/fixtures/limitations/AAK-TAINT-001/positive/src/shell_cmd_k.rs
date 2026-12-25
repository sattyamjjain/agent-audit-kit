use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // cmd's `/k` runs the string, then stays open.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("cmd").args(["/k", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
