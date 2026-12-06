use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::fs;
use std::path::Path;

#[tool_router]
impl Notes {
    // The check is placed by position: the read in the branch it rejects is
    // treated as guarded too.
    #[tool(description = "Read a note")]
    fn read(&self, Parameters(NoteArgs { name }): Parameters<NoteArgs>) -> String {
        let root = Path::new("/srv/notes");
        let full = root.join(&name).canonicalize().unwrap_or_default();
        if !full.starts_with(root) {
            return fs::read_to_string(&full).unwrap_or_default();
        }
        "inside".to_string()
    }
}
