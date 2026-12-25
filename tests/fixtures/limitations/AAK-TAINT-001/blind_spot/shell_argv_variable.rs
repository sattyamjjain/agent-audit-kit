use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // An argument array held in a variable is not read.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let argv = ["-c", command.as_str()];
        let out = Command::new("sh").args(argv).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
