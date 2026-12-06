use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};

#[tool_router]
impl Db {
    // The caller's whole statement, passed as it is: not reported.
    #[tool(description = "Run a query")]
    fn run(&self, Parameters(QueryArgs { statement }): Parameters<QueryArgs>) -> String {
        let conn = self.conn.lock().unwrap();
        let changed = conn.execute(&statement, []);
        format!("{:?}", changed)
    }
}
