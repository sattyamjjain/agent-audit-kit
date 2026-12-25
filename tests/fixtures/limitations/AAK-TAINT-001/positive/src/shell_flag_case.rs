use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // cmd's and PowerShell's flags in any case.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("cmd.exe").args(["/K", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
