//! `malgra-core`: Malgra Core's command line (see `malgra_core::cli` for the commands).

#[tokio::main]
async fn main() {
    malgra_core::cli::run().await
}
