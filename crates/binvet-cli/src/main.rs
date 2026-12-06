//! Command-line entrypoint for `binvet`.

use std::io::{self, Write};

#[allow(clippy::exit)]
fn main() {
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();
    let code = binvet_cli::execute_from_iter(std::env::args_os(), &mut out, &mut err);
    let _ = out.flush();
    let _ = err.flush();
    std::process::exit(code);
}
