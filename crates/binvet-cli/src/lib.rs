//! Library interface for `binvet-cli` enabling in-process and subprocess integration tests.

pub mod cli;
pub mod format;
pub mod runner;

pub use format::{render_gate_markdown, render_gate_report, render_inspect_report, OutputFormat};
pub use runner::{execute_from_iter, expand_input_paths};
