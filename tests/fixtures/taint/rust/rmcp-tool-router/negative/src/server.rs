use std::fs;
use std::path::PathBuf;
use std::process::Command;

use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use serde::Deserialize;

#[derive(Deserialize, schemars::JsonSchema)]
pub struct RefArgs {
    pub reference: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct FileArgs {
    pub name: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct IdArgs {
    pub id: String,
}

pub struct Ops {
    root: PathBuf,
    client: reqwest::Client,
    pool: sqlx::SqlitePool,
}

#[tool_router]
impl Ops {
    // A fixed program, the argument after `--`.
    #[tool(description = "Show a git ref")]
    fn show(&self, Parameters(RefArgs { reference }): Parameters<RefArgs>) -> String {
        let out = Command::new("git").args(["show", "--stat", "--"]).arg(&reference).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    // A canonical path checked against the root before it is read.
    #[tool(description = "Read a file under the root")]
    fn read(&self, Parameters(FileArgs { name }): Parameters<FileArgs>) -> String {
        let full = match self.root.join(&name).canonicalize() {
            Ok(path) => path,
            Err(err) => return err.to_string(),
        };
        if !full.starts_with(&self.root) {
            return "outside the root".to_string();
        }
        fs::read_to_string(&full).unwrap_or_default()
    }

    // Only the file name is kept.
    #[tool(description = "Delete a file under the root")]
    fn delete(&self, Parameters(FileArgs { name }): Parameters<FileArgs>) -> String {
        let base = PathBuf::from(&name).file_name().map(|n| n.to_owned()).unwrap_or_default();
        fs::remove_file(self.root.join(base)).map(|_| "ok".to_string()).unwrap_or_default()
    }

    // A fixed host: the argument only chooses the path.
    #[tool(description = "Fetch an item")]
    async fn item(&self, Parameters(IdArgs { id }): Parameters<IdArgs>) -> String {
        let url = format!("https://api.example.com/v1/items/{}", id);
        match self.client.get(&url).send().await {
            Ok(resp) => resp.status().to_string(),
            Err(err) => err.to_string(),
        }
    }

    // A bound parameter: the driver sends the id as a value.
    #[tool(description = "Load an item")]
    async fn load(&self, Parameters(IdArgs { id }): Parameters<IdArgs>) -> String {
        let row = sqlx::query("SELECT body FROM items WHERE id = ?")
            .bind(&id)
            .fetch_optional(&self.pool)
            .await;
        format!("{:?}", row.is_ok())
    }

    // A number parsed from the argument.
    #[tool(description = "Wait a few seconds")]
    fn wait(&self, Parameters(IdArgs { id }): Parameters<IdArgs>) -> String {
        let seconds = id.parse::<u64>().unwrap_or(1);
        let line = format!("sleep {}", seconds);
        let status = Command::new("sh").arg("-c").arg(&line).status();
        format!("{:?}", status.is_ok())
    }
}
