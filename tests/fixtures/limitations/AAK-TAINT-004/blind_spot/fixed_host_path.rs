use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};

pub struct Fetcher {
    client: reqwest::Client,
}

#[tool_router]
impl Fetcher {
    // The host is fixed, but the path is the caller's (`../admin/reset`): not reported.
    #[tool(description = "Fetch an item")]
    async fn item(&self, Parameters(ItemArgs { path }): Parameters<ItemArgs>) -> String {
        let url = format!("https://api.example.com/v1/{}", path);
        match self.client.get(&url).send().await {
            Ok(resp) => resp.status().to_string(),
            Err(err) => err.to_string(),
        }
    }
}
