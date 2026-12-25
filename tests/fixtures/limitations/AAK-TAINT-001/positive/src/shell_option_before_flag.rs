use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // A non-literal before the `-c` is read as an option.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let flags = String::from("-e");
        let out = Command::new("sh").arg(&flags).arg("-c").arg(&command).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
