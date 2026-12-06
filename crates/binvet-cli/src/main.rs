//! Command-line entrypoint for `binvet`.

#[allow(clippy::exit)]
fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    0
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn workspace_scaffold_runs_cleanly() {
        assert_eq!(run(), 0);
    }
}
