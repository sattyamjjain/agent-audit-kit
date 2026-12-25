use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // A literal script that may run its `$1`: the operands after it are read.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("sh").args(["-c", r#"eval "$1""#, "sh", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
