use crate::detector::DetectorConfig;
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectorFileConfig {
    pub port_scan_ports: Option<usize>,
    pub port_scan_window: Option<f64>,
    pub syn_spike_count: Option<usize>,
    pub syn_spike_window: Option<f64>,
    pub dns_burst_count: Option<usize>,
    pub dns_burst_window: Option<f64>,
    pub cooldown: Option<f64>,
    pub adaptive: Option<bool>,
    pub adaptive_k: Option<f64>,
    pub adaptive_warmup_samples: Option<usize>,
    pub adaptive_alpha: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DetectorOverrides {
    pub port_scan_ports: Option<usize>,
    pub port_scan_window: Option<f64>,
    pub syn_spike_count: Option<usize>,
    pub syn_spike_window: Option<f64>,
    pub dns_burst_count: Option<usize>,
    pub dns_burst_window: Option<f64>,
    pub cooldown: Option<f64>,
    pub adaptive: Option<bool>,
    pub adaptive_k: Option<f64>,
    pub adaptive_warmup_samples: Option<usize>,
    pub adaptive_alpha: Option<f64>,
}

pub fn load_file(path: &Path) -> Result<DetectorFileConfig, String> {
    let raw = fs::read_to_string(path)
        .map_err(|error| format!("cannot read config '{}': {}", path.display(), error))?;
    toml::from_str::<DetectorFileConfig>(&raw)
        .map_err(|error| format!("invalid config '{}': {}", path.display(), error))
}

pub fn resolve_detector_config(
    config_path: Option<&Path>,
    overrides: DetectorOverrides,
) -> Result<DetectorConfig, String> {
    let file = match config_path {
        Some(path) => load_file(path)?,
        None => DetectorFileConfig::default(),
    };
    merge_config(file, overrides)
}

pub fn merge_config(
    file: DetectorFileConfig,
    overrides: DetectorOverrides,
) -> Result<DetectorConfig, String> {
    let defaults = DetectorConfig::default();
    let config = DetectorConfig {
        port_scan_ports: overrides
            .port_scan_ports
            .or(file.port_scan_ports)
            .unwrap_or(defaults.port_scan_ports),
        port_scan_window: overrides
            .port_scan_window
            .or(file.port_scan_window)
            .unwrap_or(defaults.port_scan_window),
        syn_spike_count: overrides
            .syn_spike_count
            .or(file.syn_spike_count)
            .unwrap_or(defaults.syn_spike_count),
        syn_spike_window: overrides
            .syn_spike_window
            .or(file.syn_spike_window)
            .unwrap_or(defaults.syn_spike_window),
        dns_burst_count: overrides
            .dns_burst_count
            .or(file.dns_burst_count)
            .unwrap_or(defaults.dns_burst_count),
        dns_burst_window: overrides
            .dns_burst_window
            .or(file.dns_burst_window)
            .unwrap_or(defaults.dns_burst_window),
        cooldown: overrides
            .cooldown
            .or(file.cooldown)
            .unwrap_or(defaults.cooldown),
        adaptive: overrides
            .adaptive
            .or(file.adaptive)
            .unwrap_or(defaults.adaptive),
        adaptive_k: overrides
            .adaptive_k
            .or(file.adaptive_k)
            .unwrap_or(defaults.adaptive_k),
        adaptive_warmup_samples: overrides
            .adaptive_warmup_samples
            .or(file.adaptive_warmup_samples)
            .unwrap_or(defaults.adaptive_warmup_samples),
        adaptive_alpha: overrides
            .adaptive_alpha
            .or(file.adaptive_alpha)
            .unwrap_or(defaults.adaptive_alpha),
    };
    config.validate()?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_flag_over_file_over_default() {
        let file: DetectorFileConfig = toml::from_str(
            r#"
port_scan_ports = 10
port_scan_window = 3.0
cooldown = 4.0
adaptive = true
"#,
        )
        .unwrap();
        let overrides = DetectorOverrides {
            port_scan_ports: Some(25),
            cooldown: Some(1.5),
            ..Default::default()
        };

        let resolved = merge_config(file, overrides).unwrap();
        assert_eq!(resolved.port_scan_ports, 25);
        assert_eq!(resolved.port_scan_window, 3.0);
        assert_eq!(resolved.cooldown, 1.5);
        assert!(resolved.adaptive);
        assert_eq!(resolved.syn_spike_count, 50);
    }

    #[test]
    fn rejects_unknown_toml_keys_and_invalid_values() {
        let bad_toml = toml::from_str::<DetectorFileConfig>("unknown_key = 123");
        assert!(bad_toml.is_err());

        let zero_ports = DetectorOverrides {
            port_scan_ports: Some(0),
            ..Default::default()
        };
        assert!(merge_config(DetectorFileConfig::default(), zero_ports).is_err());

        let neg_window = DetectorOverrides {
            syn_spike_window: Some(-1.0),
            ..Default::default()
        };
        assert!(merge_config(DetectorFileConfig::default(), neg_window).is_err());

        let bad_alpha = DetectorOverrides {
            adaptive_alpha: Some(1.5),
            ..Default::default()
        };
        assert!(merge_config(DetectorFileConfig::default(), bad_alpha).is_err());
    }
}
