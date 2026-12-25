use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // `-lc` is `-l` and `-c` in one cluster.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("bash").args(["-lc", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
