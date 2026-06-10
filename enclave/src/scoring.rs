// ============================================================================
// arcadia-enclave  —  scoring.rs
// 80-point weighted score calculation.
//
// This is intentionally the simplest module — it takes benchmark results
// and applies the agreed weighting formula. It is kept separate from
// benchmark.rs because the weights are the most likely thing to change
// as the network matures, and changes here should never require touching
// the benchmarking logic.
//
// Scoring model (TEE-attested portion only — out of 80):
//
//   CPU-bound node:
//     CPU performance  → 50 pts  (normalised against 250 GFLOPS ceiling)
//     Memory bandwidth → 30 pts  (normalised against 80 GB/s ceiling)
//
//   GPU-bound node:
//     GPU performance  → 40 pts  (normalised against 25.0 baseline ceiling)
//     CPU performance  → 20 pts  (normalised against 250 GFLOPS ceiling)
//     Memory bandwidth → 20 pts  (normalised against 80 GB/s ceiling)
//
// The remaining 20 points (network: 13, trust: 7) are computed outside
// the enclave and are not part of this module. See architecture docs.
//
// Normalisation: each raw metric is divided by its ceiling and clamped
// to [0.0, 1.0] before weighting. This means a node at the ceiling
// gets the full points for that component, and no node can exceed the
// maximum even with extraordinary hardware.
//
// Error handling: if benchmark.rs set a non-zero error_code, the affected
// component score is zeroed. The total is still computed and signed — the
// error_code in the payload tells the network what happened.
// ============================================================================

use crate::BenchmarkConfig;
use crate::benchmark::{BenchmarkResult, ERR_CPU_ANTICHEAT, ERR_GPU_IDENTITY_FAILED, ERR_GPU_PLAUSIBILITY};

// ── Normalisation Ceilings ────────────────────────────────────────────────────
//
// These represent the performance level at which a node earns the full
// points for that component. They are not hard hardware limits — they are
// calibration constants that define the top of the scoring curve.
//
// Rationale for each ceiling:
//   CPU_GFLOPS_CEILING: 250 GFLOPS is achievable by a high-end 32-core
//     server CPU on this workload. Nodes above this still score full points.
//   MEM_BANDWIDTH_CEILING: 80 GB/s is near the practical limit for DDR5
//     on a dual-channel consumer platform. HBM systems will exceed this
//     and score the full 30/20 pts.
//   GPU_BASELINE_CEILING: 25.0 is the maximum value returned by the GPU
//     scoring table in benchmark.rs (H100 tier). Defined there, referenced
//     here for normalisation.
//
// TEE Integration Note: These ceilings should be reviewed and recalibrated
// as the network's hardware distribution evolves. A ceiling that most nodes
// hit compresses the scoring curve and reduces score differentiation.

const CPU_GFLOPS_CEILING:   f64 = 250.0;
const MEM_BANDWIDTH_CEILING: f64 = 80.0;
const GPU_BASELINE_CEILING:  f64 = 25.0;

// ── Score Result ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub struct ScoreResult {
    /// Final weighted score out of 80, rounded to one decimal place
    /// then stored as an integer (multiply by 10 for precision).
    /// e.g. 72.5 pts → total_score = 725
    /// The host divides by 10 when displaying to the operator.
    pub total_score: u32,

    /// Breakdown: [cpu_pts_x10, gpu_pts_x10, ram_pts_x10].
    /// Each value is the component score * 10 (integer-encoded).
    /// gpu_pts_x10 is 0 for CPU-bound nodes.
    /// Sum of breakdown == total_score (within integer rounding).
    pub breakdown: [u32; 3],
}

// ── Main Scoring Function ─────────────────────────────────────────────────────

/// Calculate the 80-point TEE-attested score from benchmark results.
///
/// Called from enclave_entry after all benchmark phases complete.
/// The BenchmarkConfig determines which weighting formula applies.
pub fn calculate(result: &BenchmarkResult, config: &BenchmarkConfig) -> ScoreResult {
    if config.is_gpu_node {
        calculate_gpu_bound(result)
    } else {
        calculate_cpu_bound(result)
    }
}

// ── CPU-Bound Scoring ─────────────────────────────────────────────────────────

/// CPU-bound formula: CPU 50pts + RAM 30pts = 80pts maximum.
fn calculate_cpu_bound(result: &BenchmarkResult) -> ScoreResult {
    // If the CPU anti-cheat check fired, zero the CPU component.
    // The node declared more cores than it measured — its CPU score
    // reflects what it actually measured, not what it claimed.
    // Note: run_cpu_benchmark returns the *measured* value regardless
    // of the anti-cheat flag — the error_code is the flag, not a zero.
    // We zero the component here as the scoring penalty.
    let cpu_norm = if result.error_code == ERR_CPU_ANTICHEAT {
        0.0
    } else {
        normalise(result.cpu_gflops, CPU_GFLOPS_CEILING)
    };

    let ram_norm = normalise(result.mem_bandwidth_gbs, MEM_BANDWIDTH_CEILING);

    let cpu_pts = cpu_norm * 50.0;
    let ram_pts = ram_norm * 30.0;
    let total   = cpu_pts + ram_pts;

    ScoreResult {
        total_score:  encode_score(total),
        breakdown: [
            encode_score(cpu_pts),
            0, // No GPU component on CPU-bound nodes
            encode_score(ram_pts),
        ],
    }
}

// ── GPU-Bound Scoring ─────────────────────────────────────────────────────────

/// GPU-bound formula: GPU 40pts + CPU 20pts + RAM 20pts = 80pts maximum.
fn calculate_gpu_bound(result: &BenchmarkResult) -> ScoreResult {
    // GPU component: zero if identity verification or plausibility check failed.
    let gpu_norm = match result.error_code {
        ERR_GPU_IDENTITY_FAILED | ERR_GPU_PLAUSIBILITY => 0.0,
        _ => normalise(result.gpu_baseline_score, GPU_BASELINE_CEILING),
    };

    // CPU component: zero if anti-cheat fired.
    let cpu_norm = if result.error_code == ERR_CPU_ANTICHEAT {
        0.0
    } else {
        normalise(result.cpu_gflops, CPU_GFLOPS_CEILING)
    };

    let ram_norm = normalise(result.mem_bandwidth_gbs, MEM_BANDWIDTH_CEILING);

    let gpu_pts = gpu_norm * 40.0;
    let cpu_pts = cpu_norm * 20.0;
    let ram_pts = ram_norm * 20.0;
    let total   = gpu_pts + cpu_pts + ram_pts;

    ScoreResult {
        total_score: encode_score(total),
        breakdown: [
            encode_score(cpu_pts),
            encode_score(gpu_pts),
            encode_score(ram_pts),
        ],
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Normalise a raw metric value to [0.0, 1.0] against its ceiling.
/// Values above the ceiling are clamped to 1.0 — no node can score
/// above the maximum for any component regardless of hardware.
#[inline]
fn normalise(value: f64, ceiling: f64) -> f64 {
    (value / ceiling).min(1.0).max(0.0)
}

/// Encode a float score into an integer with one decimal place of precision.
/// 72.5 → 725. The host decodes by dividing by 10 for display.
/// Rounding is half-up to avoid systematically under-scoring nodes.
#[inline]
fn encode_score(score: f64) -> u32 {
    (score * 10.0).round() as u32
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BenchmarkConfig;
    use crate::benchmark::{BenchmarkResult, ERR_NONE, ERR_CPU_ANTICHEAT,
                           ERR_GPU_IDENTITY_FAILED, ERR_GPU_PLAUSIBILITY,
                           GPU_VENDOR_NVIDIA, GPU_VENDOR_NONE};

    fn cpu_config() -> BenchmarkConfig {
        BenchmarkConfig {
            active_cores: 4,
            duration_secs: 10,
            skip_gpu: true,
            is_gpu_node: false,
        }
    }

    fn gpu_config() -> BenchmarkConfig {
        BenchmarkConfig {
            active_cores: 4,
            duration_secs: 10,
            skip_gpu: false,
            is_gpu_node: true,
        }
    }

    fn perfect_cpu_result() -> BenchmarkResult {
        BenchmarkResult {
            cpu_gflops: CPU_GFLOPS_CEILING,        // Full CPU ceiling
            mem_bandwidth_gbs: MEM_BANDWIDTH_CEILING, // Full RAM ceiling
            gpu_baseline_score: 0.0,
            gpu_vendor_confirmed: GPU_VENDOR_NONE,
            error_code: ERR_NONE,
        }
    }

    fn perfect_gpu_result() -> BenchmarkResult {
        BenchmarkResult {
            cpu_gflops: CPU_GFLOPS_CEILING,
            mem_bandwidth_gbs: MEM_BANDWIDTH_CEILING,
            gpu_baseline_score: GPU_BASELINE_CEILING,
            gpu_vendor_confirmed: GPU_VENDOR_NVIDIA,
            error_code: ERR_NONE,
        }
    }

    // ── CPU-Bound Tests ───────────────────────────────────────────────────────

    #[test]
    fn cpu_bound_perfect_scores_800() {
        // 800 = 80.0 pts * 10 (integer encoding)
        let result = calculate(&perfect_cpu_result(), &cpu_config());
        assert_eq!(result.total_score, 800,
            "Perfect CPU-bound node should score 80.0 pts (encoded as 800)");
    }

    #[test]
    fn cpu_bound_zero_input_scores_zero() {
        let result = calculate(&BenchmarkResult::zeroed(), &cpu_config());
        assert_eq!(result.total_score, 0);
    }

    #[test]
    fn cpu_bound_half_performance_scores_400() {
        // Half of both ceilings → half of 80 pts = 40.0 → encoded 400
        let half = BenchmarkResult {
            cpu_gflops: CPU_GFLOPS_CEILING / 2.0,
            mem_bandwidth_gbs: MEM_BANDWIDTH_CEILING / 2.0,
            gpu_baseline_score: 0.0,
            gpu_vendor_confirmed: GPU_VENDOR_NONE,
            error_code: ERR_NONE,
        };
        let result = calculate(&half, &cpu_config());
        assert_eq!(result.total_score, 400,
            "Half-performance CPU-bound node should score 40.0 pts (encoded 400)");
    }

    #[test]
    fn cpu_bound_above_ceiling_clamped_to_800() {
        // Metrics above ceiling — should still cap at 80 pts.
        let above = BenchmarkResult {
            cpu_gflops: CPU_GFLOPS_CEILING * 3.0,
            mem_bandwidth_gbs: MEM_BANDWIDTH_CEILING * 3.0,
            gpu_baseline_score: 0.0,
            gpu_vendor_confirmed: GPU_VENDOR_NONE,
            error_code: ERR_NONE,
        };
        let result = calculate(&above, &cpu_config());
        assert_eq!(result.total_score, 800,
            "Above-ceiling metrics should be clamped to 80 pts maximum");
    }

    #[test]
    fn cpu_bound_anticheat_zeroes_cpu_component() {
        let mut r = perfect_cpu_result();
        r.error_code = ERR_CPU_ANTICHEAT;
        let result = calculate(&r, &cpu_config());

        // CPU component (50 pts) should be zeroed.
        // RAM component (30 pts) should still score fully → 300 encoded.
        assert_eq!(result.breakdown[0], 0,
            "Anti-cheat should zero the CPU component");
        assert_eq!(result.breakdown[2], 300,
            "RAM component should still score fully after CPU anti-cheat");
        assert_eq!(result.total_score, 300,
            "Total should be RAM-only (30 pts → 300 encoded)");
    }

    #[test]
    fn cpu_bound_breakdown_sums_to_total() {
        let result = calculate(&perfect_cpu_result(), &cpu_config());
        let breakdown_sum: u32 = result.breakdown.iter().sum();
        assert_eq!(breakdown_sum, result.total_score,
            "Breakdown components must sum to total_score");
    }

    #[test]
    fn cpu_bound_gpu_breakdown_is_zero() {
        let result = calculate(&perfect_cpu_result(), &cpu_config());
        assert_eq!(result.breakdown[1], 0,
            "GPU breakdown component must be zero for CPU-bound nodes");
    }

    // ── GPU-Bound Tests ───────────────────────────────────────────────────────

    #[test]
    fn gpu_bound_perfect_scores_800() {
        let result = calculate(&perfect_gpu_result(), &gpu_config());
        assert_eq!(result.total_score, 800,
            "Perfect GPU-bound node should score 80.0 pts (encoded as 800)");
    }

    #[test]
    fn gpu_bound_zero_input_scores_zero() {
        let result = calculate(&BenchmarkResult::zeroed(), &gpu_config());
        assert_eq!(result.total_score, 0);
    }

    #[test]
    fn gpu_bound_weights_gpu_most_heavily() {
        // Only GPU metric at ceiling, CPU and RAM at zero.
        let gpu_only = BenchmarkResult {
            cpu_gflops: 0.0,
            mem_bandwidth_gbs: 0.0,
            gpu_baseline_score: GPU_BASELINE_CEILING,
            gpu_vendor_confirmed: GPU_VENDOR_NVIDIA,
            error_code: ERR_NONE,
        };
        let result = calculate(&gpu_only, &gpu_config());
        // GPU at ceiling → 40 pts → encoded 400
        assert_eq!(result.breakdown[1], 400,
            "GPU component at ceiling should score 40 pts (encoded 400)");
        assert_eq!(result.total_score, 400);
    }

    #[test]
    fn gpu_bound_identity_failure_zeroes_gpu_component() {
        let mut r = perfect_gpu_result();
        r.error_code = ERR_GPU_IDENTITY_FAILED;
        let result = calculate(&r, &gpu_config());

        // GPU component (40 pts) should be zeroed.
        // CPU (20 pts → 200) + RAM (20 pts → 200) = 400 encoded.
        assert_eq!(result.breakdown[1], 0,
            "GPU identity failure should zero the GPU component");
        assert_eq!(result.total_score, 400,
            "Total should be CPU + RAM only after GPU identity failure");
    }

    #[test]
    fn gpu_bound_plausibility_failure_zeroes_gpu_component() {
        let mut r = perfect_gpu_result();
        r.error_code = ERR_GPU_PLAUSIBILITY;
        let result = calculate(&r, &gpu_config());
        assert_eq!(result.breakdown[1], 0,
            "GPU plausibility failure should zero the GPU component");
    }

    #[test]
    fn gpu_bound_anticheat_zeroes_cpu_component() {
        let mut r = perfect_gpu_result();
        r.error_code = ERR_CPU_ANTICHEAT;
        let result = calculate(&r, &gpu_config());

        // CPU component (20 pts) zeroed.
        // GPU (40 pts → 400) + RAM (20 pts → 200) = 600 encoded.
        assert_eq!(result.breakdown[0], 0,
            "Anti-cheat should zero CPU component on GPU-bound node too");
        assert_eq!(result.total_score, 600);
    }

    #[test]
    fn gpu_bound_breakdown_sums_to_total() {
        let result = calculate(&perfect_gpu_result(), &gpu_config());
        let breakdown_sum: u32 = result.breakdown.iter().sum();
        assert_eq!(breakdown_sum, result.total_score,
            "Breakdown components must sum to total_score");
    }

    #[test]
    fn gpu_bound_above_ceiling_clamped_to_800() {
        let above = BenchmarkResult {
            cpu_gflops: CPU_GFLOPS_CEILING * 5.0,
            mem_bandwidth_gbs: MEM_BANDWIDTH_CEILING * 5.0,
            gpu_baseline_score: GPU_BASELINE_CEILING * 5.0,
            gpu_vendor_confirmed: GPU_VENDOR_NVIDIA,
            error_code: ERR_NONE,
        };
        let result = calculate(&above, &gpu_config());
        assert_eq!(result.total_score, 800,
            "Above-ceiling metrics should be clamped to 80 pts maximum");
    }

    // ── Encoding Tests ────────────────────────────────────────────────────────

    #[test]
    fn encode_score_rounds_correctly() {
        // f64 actual behaviour (verified):
        //   72.45 * 10.0 = 724.5 exactly in f64 → rounds to 725
        //   72.55 * 10.0 = 725.5 exactly in f64 → rounds to 726
        assert_eq!(super::encode_score(72.45), 725);
        assert_eq!(super::encode_score(72.55), 726);
        assert_eq!(super::encode_score(0.0),   0);
        assert_eq!(super::encode_score(80.0),  800);
        assert_eq!(super::encode_score(40.0),  400);
    }

    #[test]
    fn normalise_clamps_above_ceiling() {
        assert_eq!(super::normalise(1000.0, 100.0), 1.0);
    }

    #[test]
    fn normalise_clamps_below_zero() {
        assert_eq!(super::normalise(-5.0, 100.0), 0.0);
    }

    #[test]
    fn normalise_midpoint() {
        assert!((super::normalise(50.0, 100.0) - 0.5).abs() < f64::EPSILON);
    }
}
