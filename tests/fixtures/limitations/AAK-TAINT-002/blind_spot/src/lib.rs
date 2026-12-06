use pyo3::prelude::*;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::ffi::CString;

#[tool_router]
impl Calculator {
    #[tool(description = "Evaluate a Python expression")]
    fn calculate(&self, Parameters(CalcArgs { expression }): Parameters<CalcArgs>) -> String {
        Python::with_gil(|py| {
            let code = CString::new(expression).unwrap();
            match py.eval(&code, None, None) {
                Ok(value) => value.to_string(),
                Err(err) => err.to_string(),
            }
        })
    }

    #[tool(description = "Report the server's process id")]
    fn pid(&self) -> String {
        let pid = unsafe { libc::getpid() };
        pid.to_string()
    }
}
