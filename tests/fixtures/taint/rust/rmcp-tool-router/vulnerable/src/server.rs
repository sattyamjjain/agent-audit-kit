use std::fs;
use std::path::Path;
use std::process::Command;

use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use serde::Deserialize;

#[derive(Deserialize, schemars::JsonSchema)]
pub struct RunArgs {
    pub command: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct FileArgs {
    pub name: String,
    pub body: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct FetchArgs {
    pub url: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct FindArgs {
    pub title: String,
}

pub struct Ops {
    root: String,
    client: reqwest::Client,
    conn: std::sync::Mutex<rusqlite::Connection>,
}

#[tool_router]
impl Ops {
    /// Runs a shell command.
    #[tool(description = "Run a shell command")]
    fn run(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        let out = Command::new("sh").arg("-c").arg(&command).output().unwrap(); // expect: AAK-TAINT-001
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[tool(description = "List a directory")]
    fn list(&self, Parameters(args): Parameters<FileArgs>) -> String {
        let out = Command::new("sh") // expect: AAK-TAINT-001
            .arg("-c")
            .arg(format!("ls {}", args.name)) // fallback: AAK-TAINT-001
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[tool(name = "write_note", description = "Write a note")]
    fn write(&self, Parameters(FileArgs { name, body }): Parameters<FileArgs>) -> String {
        let target = Path::new(&self.root).join(&name);
        match fs::write(&target, body) { // expect: AAK-TAINT-003
            Ok(()) => "ok".to_string(),
            Err(err) => err.to_string(),
        }
    }

    #[tool(description = "Fetch a URL")]
    async fn fetch(&self, Parameters(FetchArgs { url }): Parameters<FetchArgs>) -> String {
        match self.client.get(&url).send().await { // expect: AAK-TAINT-004
            Ok(resp) => resp.status().to_string(),
            Err(err) => err.to_string(),
        }
    }

    #[tool(description = "Find a note by title")]
    fn find(&self, Parameters(FindArgs { title }): Parameters<FindArgs>) -> String {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT body FROM notes WHERE title = '{}'", title);
        let removed = conn.execute(&sql, []); // expect: AAK-TAINT-005
        format!("{:?}", removed)
    }

    #[tool(description = "Kill a process group")]
    fn kill(&self, Parameters(RunArgs { command }): Parameters<RunArgs>) -> String {
        self.shell(&command)
    }

    fn shell(&self, line: &str) -> String {
        let script = std::ffi::CString::new(line).unwrap();
        let status = unsafe { libc::system(script.as_ptr()) }; // expect: AAK-TAINT-001
        status.to_string()
    }
}
