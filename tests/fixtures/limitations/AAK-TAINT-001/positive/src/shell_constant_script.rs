use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // A script held in a constant is not read, so what follows it is, as the script may run it.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        const SCRIPT: &str = "git log -1 \"$0\"";
        let out = Command::new("sh").arg("-c").arg(SCRIPT).arg(&command).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
