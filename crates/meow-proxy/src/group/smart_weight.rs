//! Statistical weight for the `smart` group — ported from
//! liuran001/vernesong mihomo `component/smart/weight.go` (GPL-3.0).
//! The arithmetic mirrors the Go source statement for statement so a
//! node history scores the same here as under mihomo.

/// Minimum weight for a node to count as "allowed" for a target
/// (Go `smart.AllowedWeight`).
pub const ALLOWED_WEIGHT: f64 = 0.4;
/// Samples (success+failure) below which no weight is produced
/// (Go `smart.DefaultMinSampleCount`).
pub const DEFAULT_MIN_SAMPLE_COUNT: i64 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SceneKind {
    Web,
    Interactive,
    Streaming,
    Transfer,
}

#[derive(Clone, Copy)]
struct SceneParams {
    success_rate_weight: f64,
    connect_time_weight: f64,
    latency_weight: f64,
    traffic_weight: f64,
    duration_weight: f64,
    quality_weight: f64,
    loss_weight: f64,
    min_decay_factor: f64,
}

const PRESET_SCENE_PARAMS: [SceneParams; 4] = [
    // Web
    SceneParams {
        success_rate_weight: 0.5,
        connect_time_weight: 0.1,
        latency_weight: 0.4,
        traffic_weight: 0.8,
        duration_weight: 0.6,
        quality_weight: 1.0,
        loss_weight: 0.3,
        min_decay_factor: 0.2,
    },
    // Interactive
    SceneParams {
        success_rate_weight: 0.6,
        connect_time_weight: 0.1,
        latency_weight: 0.3,
        traffic_weight: 1.2,
        duration_weight: 1.0,
        quality_weight: 1.3,
        loss_weight: 0.5,
        min_decay_factor: 0.3,
    },
    // Streaming
    SceneParams {
        success_rate_weight: 0.5,
        connect_time_weight: 0.2,
        latency_weight: 0.3,
        traffic_weight: 1.5,
        duration_weight: 0.8,
        quality_weight: 1.2,
        loss_weight: 0.8,
        min_decay_factor: 0.2,
    },
    // Transfer
    SceneParams {
        success_rate_weight: 0.5,
        connect_time_weight: 0.2,
        latency_weight: 0.3,
        traffic_weight: 1.8,
        duration_weight: 0.7,
        quality_weight: 0.9,
        loss_weight: 1.0,
        min_decay_factor: 0.1,
    },
];

/// One connection-end sample plus the node's accumulated history for the
/// target (Go `smart.ModelInput`).
#[derive(Clone, Debug, Default)]
pub struct ModelInput {
    pub success: i64,
    pub failure: i64,
    pub connect_time: i64, // ms
    pub latency: i64,      // ms

    pub upload_total: f64,              // this connection, MB
    pub history_upload_total: f64,      // accumulated, MB
    pub max_upload_rate: f64,           // this connection, KB/s
    pub history_max_upload_rate: f64,   // KB/s
    pub download_total: f64,            // MB
    pub history_download_total: f64,    // MB
    pub max_download_rate: f64,         // KB/s
    pub history_max_download_rate: f64, // KB/s

    pub connection_duration: f64,         // minutes
    pub history_connection_duration: f64, // minutes
    pub last_used: i64,                   // unix seconds

    pub is_udp: bool,
    pub is_tcp: bool,
    pub connection_failed: bool,
    pub loss_rate: f64,
    pub cumul_loss_rate: f64,
    pub ema_loss_rate: f64,

    pub dest_ip_asn: String,
    pub host: String,
    pub dest_ip: String,
    pub dest_port: u16,
    pub dest_geo_ip: Vec<String>,

    pub exit_region: String,
    pub exit_asn: String,

    pub group_name: String,
    pub node_name: String,
}

/// Go `smart.GetTimeDecayWithCache`: hourly-bucketed age decay with a
/// floor. `now` is unix seconds.
pub fn time_decay(last_used_time: i64, now: i64, min_decay: f64) -> f64 {
    let fuzzy_last_used_time = (last_used_time / 3600) * 3600;
    let hours_since = (now - fuzzy_last_used_time) as f64 / 3600.0;
    let decay = if hours_since <= 24.0 {
        1.0
    } else if hours_since <= 72.0 {
        1.0 - (hours_since - 24.0) / 48.0 * 0.2
    } else if hours_since <= 168.0 {
        0.8 - (hours_since - 72.0) / 96.0 * 0.3
    } else if hours_since <= 720.0 {
        0.5 - (hours_since - 168.0) / 552.0 * 0.2
    } else {
        0.1
    };
    decay.max(min_decay)
}

/// Go `smart.CalculateWeight`. Returns `(weight, model_predicted)`;
/// the statistical path always reports `false` for the second value,
/// and `(0.0, false)` below the minimum sample count.
pub fn calculate_weight(input: &ModelInput, priority_factor: f64, now: i64) -> (f64, bool) {
    let success = input.success;
    let failure = input.failure;
    let mut connect_time = input.connect_time;
    let mut latency = input.latency;
    let is_udp = input.is_udp;
    let upload_mb = input.upload_total;
    let history_upload_total = input.history_upload_total;
    let download_mb = input.download_total;
    let history_download_total = input.history_download_total;
    let max_upload_rate_kb = input.max_upload_rate;
    let history_max_upload_rate = input.history_max_upload_rate;
    let max_download_rate_kb = input.max_download_rate;
    let history_max_download_rate = input.history_max_download_rate;
    let duration_minutes = input.connection_duration;
    let history_connection_duration = input.history_connection_duration;
    let last_connect_timestamp = input.last_used;

    let total = success + failure;
    if total < DEFAULT_MIN_SAMPLE_COUNT {
        return (0.0, false);
    }

    let scene = identify_connection_scene(
        is_udp,
        latency,
        upload_mb,
        download_mb,
        max_upload_rate_kb,
        max_download_rate_kb,
        duration_minutes,
    );
    let mut params = PRESET_SCENE_PARAMS[scene as usize];

    let mut time_factor = 1.0;
    if last_connect_timestamp > 0 {
        time_factor = time_decay(last_connect_timestamp, now, params.min_decay_factor);
    }

    let mut decayed_success = success as f64 * time_factor;
    let mut decayed_failure = failure as f64 * time_factor;
    let mut decayed_total = decayed_success + decayed_failure;

    if decayed_total < 1.0 {
        decayed_success = 0.5f64.max(decayed_success);
        decayed_failure = 0.5f64.max(decayed_failure);
        decayed_total = decayed_success + decayed_failure;
    }

    if connect_time == 0 {
        connect_time = if input.connection_failed { 2000 } else { 1 };
    }
    if latency == 0 {
        latency = if input.connection_failed { 2000 } else { 1 };
    }

    let success_rate = decayed_success / decayed_total;
    let connect_score = ((-(connect_time as f64) / 1500.0).exp() * time_factor).clamp(0.3, 0.8);
    let latency_score = ((-(latency as f64) / 1500.0).exp() * time_factor).clamp(0.3, 0.8);

    if is_udp {
        params.latency_weight = 0.5f64.min(params.latency_weight * 1.2);
        params.success_rate_weight = 0.6f64.min(params.success_rate_weight * 1.1);
        params.connect_time_weight = 1.0 - params.success_rate_weight - params.latency_weight;
    }

    let is_short_connection = duration_minutes <= 1.0;
    let is_long_connection = duration_minutes > 10.0;

    let base_weight = success_rate * params.success_rate_weight
        + connect_score * params.connect_time_weight
        + latency_score * params.latency_weight;

    let mut traffic_factor = 0.0;
    if upload_mb > 0.0 || download_mb > 0.0 {
        let upload_factor = calculate_traffic_factor(
            upload_mb,
            max_upload_rate_kb,
            duration_minutes,
            history_max_upload_rate,
            history_upload_total,
            history_connection_duration,
            is_short_connection,
        );
        let download_factor = calculate_traffic_factor(
            download_mb,
            max_download_rate_kb,
            duration_minutes,
            history_max_download_rate,
            history_download_total,
            history_connection_duration,
            is_short_connection,
        );

        let (upload_weight, download_weight) = if scene == SceneKind::Streaming {
            (0.2, 0.8)
        } else if scene == SceneKind::Transfer && upload_mb > download_mb * 2.0 {
            (0.7, 0.3)
        } else {
            (0.4, 0.6)
        };

        traffic_factor = upload_factor * upload_weight + download_factor * download_weight;
    }

    let mut duration_factor = 0.1;
    if duration_minutes > 0.0 {
        duration_factor = if is_short_connection {
            0.3f64.min(0.1 + duration_minutes.ln_1p() * 0.08)
        } else if is_long_connection {
            0.5f64.min(0.2 + duration_minutes.ln_1p() * 0.1)
        } else {
            0.4f64.min(0.15 + duration_minutes.ln_1p() * 0.09)
        };
    }

    let mut quality_bonus = 0.0;
    if latency > 0 && latency < 100 {
        quality_bonus += 0.1;
    }
    if connect_time > 0 && connect_time < 10 {
        quality_bonus += 0.1;
    }
    if (scene == SceneKind::Streaming || scene == SceneKind::Transfer) && download_mb > 20.0 {
        quality_bonus += 0.1;
    }
    if scene == SceneKind::Interactive && latency > 0 && latency < 100 && success_rate > 0.9 {
        quality_bonus += 0.1;
    }
    quality_bonus = 0.3f64.min(quality_bonus);

    // currentPenalty: judged window loss, sensitive but floor gated
    // cumulPenalty:   cumulative loss, stable but never decays
    // emaPenalty:     EMA loss, decays and reflects the recent trend
    // improvementFactor: EMA < cumulative means the quality is recovering
    let mut loss_factor = 0.0;
    if input.loss_rate > 0.0 || input.cumul_loss_rate > 0.0 {
        let current_penalty = if input.loss_rate > 0.0 {
            1.0 - (-input.loss_rate * 10.0).exp()
        } else {
            0.0
        };
        let cumul_penalty = if input.cumul_loss_rate > 0.0 {
            1.0 - (-input.cumul_loss_rate * 50.0).exp()
        } else {
            0.0
        };
        let ema_penalty = if input.ema_loss_rate > 0.0 {
            1.0 - (-input.ema_loss_rate * 50.0).exp()
        } else {
            0.0
        };

        // trustCumul in [0,1]: the higher the cumulative loss, the more it is trusted
        let trust_cumul = 1.0f64.min(cumul_penalty * 5.0);

        let mut improvement_factor = 1.0;
        if cumul_penalty > 0.0 && ema_penalty > 0.0 && ema_penalty < cumul_penalty {
            improvement_factor = ema_penalty / cumul_penalty;
        }

        loss_factor = trust_cumul * current_penalty.max(cumul_penalty) * improvement_factor
            + (1.0 - trust_cumul) * current_penalty * 0.3;
    }

    (
        base_weight
            * (1.0
                + traffic_factor * params.traffic_weight
                + duration_factor * params.duration_weight
                + quality_bonus * params.quality_weight
                - loss_factor * params.loss_weight)
            * priority_factor,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn identify_connection_scene(
    is_udp: bool,
    latency: i64,
    upload_mb: f64,
    download_mb: f64,
    max_upload_rate_kb: f64,
    max_download_rate_kb: f64,
    duration_minutes: f64,
) -> SceneKind {
    let total_rate = (upload_mb + download_mb) / duration_minutes;

    if (is_udp
        && latency < 150
        && duration_minutes > 3.0
        && upload_mb > 0.2
        && download_mb > 0.2
        && max_upload_rate_kb > 200.0
        && max_download_rate_kb > 200.0
        && total_rate > 0.1
        && total_rate < 10.0)
        || (!is_udp
            && latency < 250
            && duration_minutes > 3.0
            && upload_mb > 0.1
            && download_mb > 0.1
            && upload_mb < 150.0
            && download_mb < 150.0
            && (upload_mb / download_mb > 0.2)
            && (upload_mb / download_mb < 5.0)
            && max_upload_rate_kb > 150.0
            && max_download_rate_kb > 150.0
            && total_rate > 0.05
            && total_rate < 15.0)
    {
        return SceneKind::Interactive;
    }

    if (upload_mb > 100.0 || download_mb > 100.0 || max_upload_rate_kb > 5000.0)
        && duration_minutes > 0.5
        && total_rate > 5.0
    {
        return SceneKind::Transfer;
    }

    if duration_minutes > 1.0 {
        let download_throughput = download_mb / duration_minutes;
        if (download_mb > 60.0
            && download_mb / upload_mb > 3.0
            && max_download_rate_kb > 2000.0
            && max_download_rate_kb / max_upload_rate_kb > 4.0
            && download_throughput > 5.0)
            || (download_mb > 15.0
                && download_mb / upload_mb > 3.0
                && max_download_rate_kb > 1000.0
                && max_download_rate_kb / max_upload_rate_kb > 3.0
                && download_throughput > 2.0)
        {
            return SceneKind::Streaming;
        }
    }

    SceneKind::Web
}

fn calculate_traffic_factor(
    traffic_mb: f64,
    max_rate_kb: f64,
    duration_minutes: f64,
    history_max_rate_kb: f64,
    history_total_mb: f64,
    history_conn_duration: f64,
    is_short: bool,
) -> f64 {
    if traffic_mb <= 0.0 || duration_minutes <= 0.0 {
        return 0.0;
    }

    let base_factor = if traffic_mb < 0.005 {
        // <5KB
        0.10 + 0.05 * (traffic_mb / 0.001).log10()
    } else if traffic_mb < 0.01 {
        0.18 + 0.08 * (traffic_mb / 0.005).log10()
    } else if traffic_mb < 0.05 {
        0.35 + 0.10 * (traffic_mb / 0.01).log10()
    } else if traffic_mb < 0.1 {
        0.53 + 0.15 * (traffic_mb / 0.05).log10()
    } else if traffic_mb < 0.5 {
        0.72 + 0.18 * (traffic_mb / 0.1).log10()
    } else if traffic_mb < 1.0 {
        0.98 + 0.15 * (traffic_mb / 0.5).log10()
    } else if traffic_mb < 5.0 {
        1.18 + 0.10 * traffic_mb.log10()
    } else if traffic_mb < 20.0 {
        1.32 + 0.08 * (traffic_mb / 5.0).log10()
    } else if traffic_mb < 100.0 {
        1.45 + 0.06 * (traffic_mb / 20.0).log10()
    } else if traffic_mb < 500.0 {
        1.56 + 0.05 * (traffic_mb / 100.0).log10()
    } else if traffic_mb < 3000.0 {
        1.66 + 0.04 * (traffic_mb / 500.0).log10()
    } else {
        1.74 + 0.02 * (traffic_mb / 3000.0).log10()
    };

    let rate_bonus = if max_rate_kb < 20.0 {
        1.0 + 0.05 * (max_rate_kb / 20.0)
    } else if max_rate_kb < 100.0 {
        1.05 + 0.05 * ((max_rate_kb - 20.0) / 80.0)
    } else if max_rate_kb < 500.0 {
        1.10 + 0.05 * ((max_rate_kb - 100.0) / 400.0)
    } else if max_rate_kb < 2000.0 {
        1.15 + 0.05 * ((max_rate_kb - 500.0) / 1500.0)
    } else if max_rate_kb < 5000.0 {
        1.20 + 0.04 * ((max_rate_kb - 2000.0) / 3000.0)
    } else if max_rate_kb < 20000.0 {
        1.24 + 0.04 * ((max_rate_kb - 5000.0) / 15000.0)
    } else if max_rate_kb < 100000.0 {
        (1.28 + 0.03 * (max_rate_kb / 20000.0).log10()).min(1.32)
    } else {
        (1.32 + 0.02 * (max_rate_kb / 100000.0).log10()).min(1.36)
    };

    let throughput_kbs = (traffic_mb * 1024.0) / (duration_minutes * 60.0).max(1.0);

    let mut accel_bonus = 1.0;
    if throughput_kbs > 0.0 {
        let ratio = max_rate_kb / throughput_kbs;
        if ratio > 2.0 {
            accel_bonus = 1.0 + 0.12f64.min(0.02 * (ratio - 2.0));
        }
    }

    let mut history_penalty = 1.0;
    if history_max_rate_kb > 0.0 {
        let r = max_rate_kb / history_max_rate_kb;
        if r < 0.5 {
            history_penalty = 0.6 + (1.0 - 0.6) * r;
        } else if r < 0.9 {
            history_penalty = 0.85 + 0.15 * r;
        } else if r > 1.2 {
            history_penalty = 1.0 + 0.05f64.min(0.02 * (r - 1.2));
        }
    }

    let mut combined_rate = rate_bonus * accel_bonus * history_penalty;

    if history_max_rate_kb > 0.0 {
        let history_ratio = max_rate_kb / history_max_rate_kb;
        let mut history_avg_kbs = 0.0;
        if history_total_mb > 0.0 && history_conn_duration > 0.0 {
            history_avg_kbs = (history_total_mb * 1024.0) / (history_conn_duration * 60.0).max(1.0);
        }

        let low_throughput = if history_avg_kbs > 0.0 {
            throughput_kbs < 0.3 * history_avg_kbs
        } else {
            throughput_kbs < 10.0
        };

        if history_ratio < 0.1 && low_throughput {
            let mut evidence = 0.0;
            if history_conn_duration > 0.0 && duration_minutes > 0.0 {
                let ratio = history_conn_duration / duration_minutes;
                evidence = 1.0f64.min(0.0f64.max((ratio - 1.0) / 4.0));
            }
            let penalty = 1.0 - 0.5 * evidence;
            combined_rate *= penalty;
        }
    }

    if combined_rate > 1.25 {
        combined_rate = 1.25;
    }

    let throughput = traffic_mb / duration_minutes.max(1.0);
    let mut connection_factor;
    if is_short {
        connection_factor = 1.0 + 0.06 * 1.0f64.min(throughput / 25.0);
    } else {
        connection_factor = 1.0;
        if throughput > 5.0 {
            connection_factor += 0.05 * 1.0f64.min((throughput - 5.0) / 80.0);
        }
    }

    let factor = base_factor * combined_rate * connection_factor;
    1.25f64.min(factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input() -> ModelInput {
        ModelInput {
            success: 10,
            failure: 1,
            connect_time: 120,
            latency: 80,
            upload_total: 0.5,
            history_upload_total: 50.0,
            max_upload_rate: 800.0,
            history_max_upload_rate: 1000.0,
            download_total: 5.0,
            history_download_total: 400.0,
            max_download_rate: 3000.0,
            history_max_download_rate: 4000.0,
            connection_duration: 2.0,
            history_connection_duration: 3.0,
            last_used: 1_700_000_000,
            is_tcp: true,
            ..Default::default()
        }
    }

    #[test]
    fn below_min_samples_no_weight() {
        let mut input = base_input();
        input.success = 1;
        input.failure = 0;
        assert_eq!(calculate_weight(&input, 1.0, 1_700_000_000), (0.0, false));
    }

    #[test]
    fn web_scene_weight_matches_go_formula() {
        // Expected value computed by transcribing weight.go into Python
        // (independent re-derivation, same constants).
        let (w, predicted) = calculate_weight(&base_input(), 1.0, 1_700_000_000);
        assert!(!predicted);
        assert!((w - EXPECTED_WEB).abs() < 1e-9, "w={w}");
    }

    #[test]
    fn priority_factor_multiplies() {
        let (w1, _) = calculate_weight(&base_input(), 1.0, 1_700_000_000);
        let (w2, _) = calculate_weight(&base_input(), 2.0, 1_700_000_000);
        assert!((w2 - 2.0 * w1).abs() < 1e-12);
    }

    #[test]
    fn time_decay_buckets() {
        let now = 1_700_000_000;
        assert_eq!(time_decay(now, now, 0.2), 1.0);
        assert!((time_decay(now - 72 * 3600, now, 0.2) - 0.8).abs() < 0.01);
        assert_eq!(time_decay(now - 1000 * 3600, now, 0.2), 0.2);
        assert_eq!(time_decay(now - 1000 * 3600, now, 0.1), 0.1);
    }

    const EXPECTED_WEB: f64 = 1.9153141452479943;
}
