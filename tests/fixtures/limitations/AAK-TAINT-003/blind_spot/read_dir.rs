use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::fs;

#[tool_router]
impl Notes {
    // Listing a directory the caller names discloses what is in it: not reported.
    #[tool(description = "List a directory")]
    fn list(&self, Parameters(ListArgs { dir }): Parameters<ListArgs>) -> String {
        let names: Vec<String> = fs::read_dir(&dir)
            .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        names.join("\n")
    }
}
