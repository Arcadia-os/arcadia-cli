// ============================================================================
// src/benchmark.rs — re-export shim
// Exposes arcadia-benchmark's public API to main.rs under the `benchmark`
// module name so the existing CLI integration point stays unchanged:
//   Commands::Benchmark(benchmark::BenchmarkArgs)
//   benchmark::run_engine(args)
// ============================================================================

pub use arcadia_benchmark::BenchmarkArgs;
pub use arcadia_benchmark::run_engine;
