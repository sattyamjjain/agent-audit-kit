use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};

#[tool_router]
impl Fetcher {
    // Another HTTP crate: not read.
    #[tool(description = "Fetch a URL")]
    fn fetch(&self, Parameters(FetchArgs { url }): Parameters<FetchArgs>) -> String {
        match ureq::get(&url).call() {
            Ok(resp) => resp.status().to_string(),
            Err(err) => err.to_string(),
        }
    }
}
