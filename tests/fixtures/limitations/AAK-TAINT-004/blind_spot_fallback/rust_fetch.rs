use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};

#[tool_router]
impl Fetcher {
    // Without the grammar no Rust file is read for this rule.
    #[tool(description = "Fetch a URL")]
    async fn fetch(&self, Parameters(FetchArgs { url }): Parameters<FetchArgs>) -> String {
        match reqwest::get(&url).await {
            Ok(resp) => resp.status().to_string(),
            Err(err) => err.to_string(),
        }
    }
}
