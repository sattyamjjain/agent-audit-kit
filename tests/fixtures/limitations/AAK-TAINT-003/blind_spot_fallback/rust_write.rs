use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::fs;
use std::path::Path;

#[tool_router]
impl Notes {
    // Without the grammar no Rust file is read for this rule.
    #[tool(description = "Write a note")]
    fn write(&self, Parameters(NoteArgs { name, body }): Parameters<NoteArgs>) -> String {
        let target = Path::new("/srv/notes").join(&name);
        fs::write(&target, body).map(|_| "ok".to_string()).unwrap_or_default()
    }
}
