use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // A shell named by any path, read by the name it ends in.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("/usr/local/bin/zsh").arg("-c").arg(&command).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
