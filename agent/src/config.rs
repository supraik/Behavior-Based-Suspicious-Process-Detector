use serde::{Deserialize, Serialize};
use anyhow::Result;
use std::fs;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub agent: AgentConfig,
    pub kafka: KafkaConfig,
    pub etw: EtwConfig,
    pub monitoring: MonitoringConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AgentConfig {
    pub endpoint_id: String,
    pub log_level: String,
    pub log_path: String,
    pub collection_interval_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KafkaConfig {
    pub brokers: Vec<String>,
    pub topic: String,
    pub use_tls: bool,
    pub compression: String,
    pub batch_size: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EtwConfig {
    pub enabled_providers: Vec<String>,
    pub filter_system_processes: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MonitoringConfig {
    pub metrics_enabled: bool,
    pub metrics_port: u16,
    pub health_check_port: u16,
}

impl Config {
    /// Load configuration from a TOML file
    pub fn load(path: &str) -> Result<Self> {
        let contents = fs::read_to_string(path)?;
        let config: Config = toml::from_str(&contents)?;
        Ok(config)
    }

    /// Save configuration to a TOML file
    pub fn save(&self, path: &str) -> Result<()> {
        let toml_string = toml::to_string_pretty(self)?;
        fs::write(path, toml_string)?;
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            agent: AgentConfig {
                endpoint_id: "auto".to_string(),
                log_level: "info".to_string(),
                log_path: "C:\\ProgramData\\BPDS\\logs\\agent.log".to_string(),
                collection_interval_ms: 1000,
            },
            kafka: KafkaConfig {
                brokers: vec!["localhost:9092".to_string()],
                topic: "process-events".to_string(),
                use_tls: false,
                compression: "zstd".to_string(),
                batch_size: 1000,
            },
            etw: EtwConfig {
                enabled_providers: vec![
                    "Microsoft-Windows-Kernel-Process".to_string(),
                ],
                filter_system_processes: true,
            },
            monitoring: MonitoringConfig {
                metrics_enabled: true,
                metrics_port: 9090,
                health_check_port: 8080,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.agent.log_level, "info");
        assert_eq!(config.kafka.topic, "process-events");
    }
}
