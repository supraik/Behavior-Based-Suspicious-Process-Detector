use anyhow::Result;
use tracing::{info, error};
use tracing_subscriber;

mod config;

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize logging
    tracing_subscriber::fmt()
        .with_target(false)
        .with_thread_ids(true)
        .with_level(true)
        .init();

    info!("BPDS Agent starting...");
    
    // Load configuration
    let config = match config::Config::load("config.toml") {
        Ok(cfg) => {
            info!("Configuration loaded successfully");
            cfg
        }
        Err(e) => {
            error!("Failed to load configuration: {}", e);
            info!("Using default configuration");
            config::Config::default()
        }
    };

    info!("Agent ID: {}", config.agent.endpoint_id);
    info!("Log level: {}", config.agent.log_level);
    
    // TODO: Initialize ETW collectors
    // TODO: Initialize Kafka producer
    // TODO: Start event processing pipeline
    
    info!("BPDS Agent initialized successfully");
    info!("Press Ctrl+C to stop...");
    
    // Keep running
    tokio::signal::ctrl_c().await?;
    
    info!("Shutting down BPDS Agent...");
    Ok(())
}
