//! Firewall Manager - A modern firewall management application
//!
//! Built with relm4 + libadwaita for a native GNOME experience

mod backend;
mod models;
mod ui;

use backend::{detect_backend, AppState};
use relm4::RelmApp;
use std::sync::Arc;
use tracing_subscriber::{fmt, EnvFilter};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Check if we are running as root for non-mock backends
    let is_root = unsafe { nix::libc::getuid() == 0 };
    
    // Initialize logging
    fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("firewall_manager=info".parse()?))
        .init();

    tracing::info!("Starting Firewall Manager (root: {})", is_root);

    // Detect and create backend
    let backend_type = detect_backend().await;
    tracing::info!("Using backend: {:?}", backend_type);

    let backend = backend_type.create();
    let info = backend.info().await;
    tracing::info!("Backend info: {:?}", info);

    // Create app state
    let state = Arc::new(AppState::new(backend));

    // Launch UI
    let app = RelmApp::new("com.github.aditya.firewall-manager");
    app.run::<ui::App>(state);

    Ok(())
}
