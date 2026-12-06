use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    #[tool(description = "Run a shell command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        self.prepare(&command)
    }

    fn prepare(&self, line: &str) -> String {
        self.execute(line)
    }

    // Two calls away from the handler: not followed.
    fn execute(&self, script: &str) -> String {
        let out = Command::new("sh").arg("-c").arg(script).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
