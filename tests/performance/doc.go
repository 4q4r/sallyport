//go:build performance

// Package performance is the W13 whole-flow performance harness for Sallyport.
//
// Every file in this package is compiled only under the "performance" build
// tag, so the default test suite is untouched. The harness runs the real
// sallyport binary exactly as an MCP client would (stdio transport), against
// isolated loopback fixtures created under the test's temporary directory:
//
//   - ssh_fixture.go starts an in-process SSH server that executes the
//     requested shell command for real through /bin/sh, so marker parsing,
//     dual-stream spooling, page cursors and backpressure are exercised end to
//     end rather than emulated.
//   - flow_test.go and workload_test.go drive complete flows and record
//     evidence; benchmark_test.go holds the serial benchmark suite.
//   - store_bench_test.go benchmarks the output.Store page path in-process
//     because it is an exported seam.
//
// RDP flows need a Windows RDP endpoint. This host is a Linux laptop and the
// owner's remote machines are out of scope, so RDP whole-flow measurements are
// reported as an environmental gap; the RDP codec benchmarks that already live
// in the product test tree are run unmodified.
package performance
