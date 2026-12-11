// Package ssh implements the IF-1 persistent SSH facade for the unified
// product. It owns bounded connection records, one persistent shell per
// connection with exactly one lifetime pump per stdout/stderr stream, a
// bounded FIFO command queue, first-seen TOFU host trust, async job receipts
// and explicit retained-ID resume.
//
// The package depends only on the shared contract values, the SSH argument
// decoder and the Go SSH client library. Secrets, storage, policy, DNS and
// transport are consumer-owned ports supplied by the composition root; this
// package never imports the concrete output/input stores, the configuration
// parser, the access policy or an MCP SDK.
//
// Every effectful public result is admitted through the caller's effect gate.
// A verified SSH command is application-owned: its manager-owned context is
// independent from the launch request, and it is persisted in the job record
// until an explicit cancellation, run deadline or process shutdown stops it.
package ssh
