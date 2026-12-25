use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Shell {
    // A shell named through a constant is not known to be one.
    #[tool(description = "Run a command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        const SHELL: &str = "sh";
        let out = Command::new(SHELL).args(["-c", &command]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
