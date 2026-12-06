use std::process::{Command, Output};

/// Runs the program a caller named, with its arguments.
pub fn run_program(program: &str, args: &str) -> std::io::Result<Output> {
    Command::new(format!("/usr/local/bin/{}", program)).arg(args).output()
}
