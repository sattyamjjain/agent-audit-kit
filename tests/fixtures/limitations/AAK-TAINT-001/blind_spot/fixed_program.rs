use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::process::Command;

#[tool_router]
impl Repo {
    // The caller chooses one of git's arguments, not the program or a script:
    // an option-shaped revision (`--output=...`) is still git's to interpret.
    #[tool(description = "Show a revision")]
    fn show(&self, Parameters(ShowArgs { rev }): Parameters<ShowArgs>) -> String {
        let out = Command::new("git").arg("show").arg(&rev).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
