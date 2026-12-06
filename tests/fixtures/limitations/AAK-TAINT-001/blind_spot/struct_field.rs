use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;
use std::sync::Mutex;

pub struct Shell {
    last: Mutex<String>,
}

#[tool_router]
impl Shell {
    // The command is kept in a field and run by another tool: not followed.
    #[tool(description = "Remember a command")]
    fn remember(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        *self.last.lock().unwrap() = command;
        "saved".to_string()
    }

    #[tool(description = "Run the remembered command")]
    fn replay(&self) -> String {
        let line = self.last.lock().unwrap().clone();
        let out = Command::new("sh").arg("-c").arg(&line).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
