use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};

#[tool_router]
impl Notes {
    #[tool(description = "Find a note by title")]
    async fn find_note(&self, Parameters(FindArgs { title }): Parameters<FindArgs>) -> String {
        let rows = query!(&format!("SELECT body FROM notes WHERE title = '{}'", title))
            .fetch_all(&self.pool)
            .await;
        format!("{:?}", rows)
    }
}
