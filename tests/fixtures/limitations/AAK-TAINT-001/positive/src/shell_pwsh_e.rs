use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // PowerShell's `-e` is `-EncodedCommand`.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("pwsh").args(["-NoProfile", "-e", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
