// Package integration hosts the W12 acceptance harness. The acceptance
// suites build the real executable and exercise it as a separate process over
// stdio, loopback Streamable HTTP/SSE and disposable files. They are compiled
// only with the acceptance tag and are run explicitly by
// scripts/verify/acceptance.sh; the ordinary ./... gate keeps this package
// buildable but does not execute them.
package integration
