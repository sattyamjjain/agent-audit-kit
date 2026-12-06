use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    #[tool(description = "Run a shell command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("sh").arg("-c").arg(&command).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[tool(description = "List a directory")]
    fn list(&self, Parameters(ListArgs { path }): Parameters<ListArgs>) -> String {
        let line = format!("ls {}", path);
        let out = Command::new("sh").arg("-c").arg(line).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
