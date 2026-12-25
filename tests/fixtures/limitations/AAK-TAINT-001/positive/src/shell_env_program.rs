use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // A program env runs that is not a shell: every non-literal after a `-c` is read.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("/usr/bin/env").args(["python3", "-c", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
