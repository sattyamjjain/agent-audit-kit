use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // `env` named bare, through its NAME=value operands, to the shell it runs.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("env").args(["LC_ALL=C", "bash", "-c", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
