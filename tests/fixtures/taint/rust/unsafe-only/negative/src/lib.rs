//! An rmcp server whose tools use `unsafe` for FFI and raw pointers. No tool
//! argument reaches a command, a path, a URL or a query, so neither the
//! data-flow arm nor the pattern arm reports anything here.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use serde::Deserialize;

#[derive(Deserialize, schemars::JsonSchema)]
pub struct BytesArgs {
    pub data: Vec<u8>,
    pub index: usize,
}

pub struct Native {
    buffer: *mut u8,
}

unsafe impl Send for Native {}
unsafe impl Sync for Native {}

pub unsafe fn raw_byte(ptr: *const u8, index: usize) -> u8 {
    unsafe { *ptr.add(index) }
}

#[tool_router]
impl Native {
    #[tool(description = "Report the server's process id")]
    fn pid(&self) -> String {
        let pid = unsafe { libc::getpid() };
        pid.to_string()
    }

    #[tool(description = "Read one byte of the caller's data")]
    fn byte_at(&self, Parameters(BytesArgs { data, index }): Parameters<BytesArgs>) -> String {
        if index >= data.len() {
            return "out of range".to_string();
        }
        let value = unsafe { raw_byte(data.as_ptr(), index) };
        value.to_string()
    }

    #[tool(description = "Clear the native buffer")]
    fn clear(&self) -> String {
        unsafe {
            std::ptr::write_bytes(self.buffer, 0, 16);
        }
        "cleared".to_string()
    }
}
