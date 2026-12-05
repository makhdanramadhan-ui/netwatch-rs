use crate::parser::{PacketEvent, Protocol};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum AnomalyKind {
    PortScan,
    SynSpike,
    DnsBurst,
    FragmentOverlap,
}

impl AnomalyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AnomalyKind::PortScan => "Port Scan",
            AnomalyKind::SynSpike => "SYN Spike",
            AnomalyKind::DnsBurst => "DNS Burst",
            AnomalyKind::FragmentOverlap => "Fragment Overlap",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Severity {
    Warn,
    Crit,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Warn => "WARN",
            Severity::Crit => "CRIT",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Alert {
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub severity: Severity,
    pub kind: AnomalyKind,
    pub source_ip: IpAddr,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DetectorConfig {
    pub port_scan_ports: usize,
    pub port_scan_window: f64,
    pub syn_spike_count: usize,
    pub syn_spike_window: f64,
    pub dns_burst_count: usize,
    pub dns_burst_window: f64,
    pub cooldown: f64,
    pub adaptive: bool,
    pub adaptive_k: f64,
    pub adaptive_warmup_samples: usize,
    pub adaptive_alpha: f64,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            port_scan_ports: 15,
            port_scan_window: 5.0,
            syn_spike_count: 50,
            syn_spike_window: 1.0,
            dns_burst_count: 50,
            dns_burst_window: 10.0,
            cooldown: 10.0,
            adaptive: false,
            adaptive_k: 3.0,
            adaptive_warmup_samples: 5,
            adaptive_alpha: 0.2,
        }
    }
}

impl DetectorConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.port_scan_ports == 0 {
            return Err("port_scan_ports must be at least 1".to_string());
        }
        if self.syn_spike_count == 0 {
            return Err("syn_spike_count must be at least 1".to_string());
        }
        if self.dns_burst_count == 0 {
            return Err("dns_burst_count must be at least 1".to_string());
        }
        if !self.port_scan_window.is_finite() || self.port_scan_window <= 0.0 {
            return Err("port_scan_window must be > 0".to_string());
        }
        if !self.syn_spike_window.is_finite() || self.syn_spike_window <= 0.0 {
            return Err("syn_spike_window must be > 0".to_string());
        }
        if !self.dns_burst_window.is_finite() || self.dns_burst_window <= 0.0 {
            return Err("dns_burst_window must be > 0".to_string());
        }
        if !self.cooldown.is_finite() || self.cooldown < 0.0 {
            return Err("cooldown must be >= 0".to_string());
        }
        if !self.adaptive_k.is_finite() || self.adaptive_k < 0.0 {
            return Err("adaptive_k must be >= 0".to_string());
        }
        if self.adaptive_warmup_samples == 0 {
            return Err("adaptive_warmup_samples must be at least 1".to_string());
        }
        if !self.adaptive_alpha.is_finite()
            || self.adaptive_alpha <= 0.0
            || self.adaptive_alpha > 1.0
        {
            return Err("adaptive_alpha must be in (0, 1]".to_string());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    client: IpAddr,
    server: IpAddr,
    client_port: u16,
    server_port: u16,
}

impl FlowKey {
    fn new(client: IpAddr, server: IpAddr, client_port: u16, server_port: u16) -> Self {
        Self {
            client,
            server,
            client_port,
            server_port,
        }
    }

    fn reverse(self) -> Self {
        Self::new(self.server, self.client, self.server_port, self.client_port)
    }
}

#[derive(Clone, Copy)]
struct Observation {
    time: f64,
    source: IpAddr,
    destination_port: Option<u16>,
    protocol: Protocol,
    is_dns_query: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct EwmaBaseline {
    mean: f64,
    variance: f64,
    samples: usize,
    last_sample_time: f64,
}

#[derive(Default)]
pub struct AnomalyEngine {
    config: DetectorConfig,
    observations: VecDeque<Observation>,
    pending_syns: HashMap<FlowKey, VecDeque<f64>>,
    last_alert: HashMap<(AnomalyKind, IpAddr), f64>,
    baselines: HashMap<(AnomalyKind, IpAddr), EwmaBaseline>,
    observed_count: u64,
}

impl AnomalyEngine {
    pub fn new(config: DetectorConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    pub fn observe(&mut self, event: &PacketEvent) -> Vec<Alert> {
        let time = event.time_secs();
        let flags = event.tcp_flags.unwrap_or_default();
        let is_syn = flags.syn && !flags.ack;
        let is_ack = flags.ack && !flags.syn;
        let max_window = self
            .config
            .port_scan_window
            .max(self.config.syn_spike_window)
            .max(self.config.dns_burst_window);

        self.prune(time, max_window);
        self.observations.push_back(Observation {
            time,
            source: event.src_ip,
            destination_port: event.dst_port,
            protocol: event.protocol,
            is_dns_query: event.dns_query.is_some(),
        });

        if let (Some(src_port), Some(dst_port)) = (event.src_port, event.dst_port) {
            let key = FlowKey::new(event.src_ip, event.dst_ip, src_port, dst_port);
            if is_syn {
                self.pending_syns.entry(key).or_default().push_back(time);
            } else if is_ack {
                let key = key.reverse();
                if let Some(pending) = self.pending_syns.get_mut(&key) {
                    pending.pop_front();
                    if pending.is_empty() {
                        self.pending_syns.remove(&key);
                    }
                }
            }
        }

        self.observed_count += 1;
        if self.observed_count.is_multiple_of(256) {
            self.pending_syns.retain(|_, times| !times.is_empty());
            self.last_alert
                .retain(|_, last| time - *last <= self.config.cooldown);
        }

        let mut alerts = Vec::new();
        if let Some(alert) = self.check_port_scan(time) {
            alerts.push(alert);
        }
        if let Some(alert) = self.check_syn_spike(time) {
            alerts.push(alert);
        }
        if let Some(alert) = self.check_dns_burst(time) {
            alerts.push(alert);
        }
        alerts
    }

    fn check_port_scan(&mut self, time: f64) -> Option<Alert> {
        let mut ports: HashMap<IpAddr, HashSet<u16>> = HashMap::new();
        for observation in &self.observations {
            if time - observation.time > self.config.port_scan_window {
                continue;
            }
            if observation.protocol != Protocol::Tcp {
                continue;
            }
            if let Some(port) = observation.destination_port {
                ports.entry(observation.source).or_default().insert(port);
            }
        }

        let (source, unique) = ports.into_iter().max_by_key(|(_, ports)| ports.len())?;
        let count = unique.len();
        let detail = self.evaluate_rule(
            AnomalyKind::PortScan,
            source,
            time,
            count,
            self.config.port_scan_ports,
            self.config.port_scan_window,
            "distinct ports",
        )?;

        Some(Alert {
            timestamp_ms: (time * 1000.0) as u64,
            timestamp: None,
            severity: Severity::Warn,
            kind: AnomalyKind::PortScan,
            source_ip: source,
            detail,
        })
    }

    fn check_syn_spike(&mut self, time: f64) -> Option<Alert> {
        let mut counts: HashMap<IpAddr, usize> = HashMap::new();
        for (flow, times) in &self.pending_syns {
            let recent = times
                .iter()
                .filter(|syn_time| time - **syn_time <= self.config.syn_spike_window)
                .count();
            if recent > 0 {
                *counts.entry(flow.client).or_insert(0) += recent;
            }
        }

        let (source, count) = counts.into_iter().max_by_key(|(_, count)| *count)?;
        let detail = self.evaluate_rule(
            AnomalyKind::SynSpike,
            source,
            time,
            count,
            self.config.syn_spike_count,
            self.config.syn_spike_window,
            "unacknowledged SYN",
        )?;

        Some(Alert {
            timestamp_ms: (time * 1000.0) as u64,
            timestamp: None,
            severity: Severity::Crit,
            kind: AnomalyKind::SynSpike,
            source_ip: source,
            detail,
        })
    }

    fn check_dns_burst(&mut self, time: f64) -> Option<Alert> {
        let mut counts: HashMap<IpAddr, usize> = HashMap::new();
        for observation in &self.observations {
            if observation.is_dns_query && time - observation.time <= self.config.dns_burst_window {
                *counts.entry(observation.source).or_insert(0) += 1;
            }
        }

        let (source, count) = counts.into_iter().max_by_key(|(_, count)| *count)?;
        let detail = self.evaluate_rule(
            AnomalyKind::DnsBurst,
            source,
            time,
            count,
            self.config.dns_burst_count,
            self.config.dns_burst_window,
            "queries",
        )?;

        Some(Alert {
            timestamp_ms: (time * 1000.0) as u64,
            timestamp: None,
            severity: Severity::Warn,
            kind: AnomalyKind::DnsBurst,
            source_ip: source,
            detail,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_rule(
        &mut self,
        kind: AnomalyKind,
        source: IpAddr,
        time: f64,
        observed: usize,
        static_floor: usize,
        window: f64,
        unit: &str,
    ) -> Option<String> {
        if !self.config.adaptive {
            if observed <= static_floor || !self.allow(kind, source, time) {
                return None;
            }
            return Some(format!("{} {} in {:.1}s", observed, unit, window));
        }

        let (mean, sigma, samples) = {
            let entry = self.baselines.entry((kind, source)).or_default();
            if entry.samples == 0 {
                entry.mean = observed as f64;
                entry.variance = 0.0;
                entry.samples = 1;
                entry.last_sample_time = time;
                (entry.mean, 0.0, entry.samples)
            } else if time - entry.last_sample_time >= window {
                let prev_mean = entry.mean;
                let prev_sigma = entry.variance.sqrt();
                let prev_samples = entry.samples;
                let x = observed as f64;
                let diff = x - entry.mean;
                let incr = self.config.adaptive_alpha * diff;
                entry.mean += incr;
                entry.variance =
                    (1.0 - self.config.adaptive_alpha) * (entry.variance + diff * incr);
                entry.samples += 1;
                entry.last_sample_time = time;
                (prev_mean, prev_sigma, prev_samples)
            } else {
                (entry.mean, entry.variance.sqrt(), entry.samples)
            }
        };

        if samples < self.config.adaptive_warmup_samples {
            return None;
        }

        let adaptive_threshold = mean + self.config.adaptive_k * sigma;
        if (observed as f64) <= adaptive_threshold || observed <= static_floor {
            return None;
        }
        if !self.allow(kind, source, time) {
            return None;
        }

        Some(format!(
            "[ADAPTIVE] {} {} in {:.1}s (observed {}, baseline {:.1}+/-{:.1})",
            observed, unit, window, observed, mean, sigma
        ))
    }

    fn allow(&mut self, kind: AnomalyKind, source: IpAddr, time: f64) -> bool {
        let key = (kind, source);
        if let Some(last) = self.last_alert.get(&key) {
            if time - *last < self.config.cooldown {
                return false;
            }
        }
        self.last_alert.insert(key, time);
        true
    }

    fn prune(&mut self, time: f64, window: f64) {
        while self
            .observations
            .front()
            .is_some_and(|observation| time - observation.time > window)
        {
            self.observations.pop_front();
        }
        for times in self.pending_syns.values_mut() {
            while times
                .front()
                .is_some_and(|syn_time| time - *syn_time > window)
            {
                times.pop_front();
            }
        }
    }
}
