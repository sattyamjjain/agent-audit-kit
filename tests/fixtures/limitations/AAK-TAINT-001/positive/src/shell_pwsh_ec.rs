use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // PowerShell's `-ec` is `-EncodedCommand`.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("powershell.exe").args(["-ec", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
