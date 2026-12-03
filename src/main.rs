//! `constant` CLI binary entrypoint (library surface lives in `src/lib.rs`).

fn main() -> anyhow::Result<()> {
    constant::run_cli()
}
