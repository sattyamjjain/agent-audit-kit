use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};

#[tool_router]
impl Notes {
    #[tool(description = "Find a note by title")]
    async fn find_note(&self, Parameters(FindArgs { title }): Parameters<FindArgs>) -> String {
        let rows = sqlx::query(&format!("SELECT body FROM notes WHERE title = '{}'", title))
            .fetch_all(&self.pool)
            .await;
        format!("{:?}", rows)
    }

    #[tool(description = "Delete a note by title")]
    fn delete_note(&self, Parameters(DeleteArgs { title }): Parameters<DeleteArgs>) -> String {
        let conn = self.conn.lock().unwrap();
        let removed = conn.execute(&format!("DELETE FROM notes WHERE title = '{}'", title), []);
        format!("{:?}", removed)
    }
}
