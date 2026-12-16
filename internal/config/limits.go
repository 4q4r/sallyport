package config

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// maxListItemsMax mirrors access.maxPageLimit. The access layer clamps every
// list page to a fixed 1000-item ceiling, so configuration must not accept a
// larger value that would silently disagree with the effective page limit.
const maxListItemsMax = int32(1000)

func buildLimits(raw *rawConfig) (contract.Limits, error) {
	var limits contract.Limits
	var err error

	limits.Timeouts.RequestRead, err = positiveSeconds("server.timeouts.request_read_seconds", raw.Server.Timeouts.RequestReadSeconds)
	if err != nil {
		return limits, err
	}
	limits.Timeouts.Request, err = positiveSeconds("server.timeouts.request_seconds", raw.Server.Timeouts.RequestSeconds)
	if err != nil {
		return limits, err
	}
	limits.Timeouts.QueueWait, err = positiveSeconds("server.timeouts.queue_wait_seconds", raw.Server.Timeouts.QueueWaitSeconds)
	if err != nil {
		return limits, err
	}
	limits.Timeouts.ShutdownGrace, err = positiveSeconds("server.timeouts.shutdown_grace_seconds", raw.Server.Timeouts.ShutdownGraceSeconds)
	if err != nil {
		return limits, err
	}

	limits.Output.MaxResponseBytes, err = positiveBytes("output.max_response_bytes", raw.Output.MaxResponseBytes)
	if err != nil {
		return limits, err
	}
	limits.Output.PageBytesDefault, err = positiveBytes("output.page_bytes_default", raw.Output.PageBytesDefault)
	if err != nil {
		return limits, err
	}
	limits.Output.PageBytesMax, err = positiveBytes("output.page_bytes_max", raw.Output.PageBytesMax)
	if err != nil {
		return limits, err
	}
	limits.Output.MaxUnreadBytes, err = positiveBytes("output.max_unread_bytes", raw.Output.MaxUnreadBytes)
	if err != nil {
		return limits, err
	}
	limits.Output.MaxUnreadBytesPerResult, err = positiveBytes("output.max_unread_bytes_per_result", raw.Output.MaxUnreadBytesPerResult)
	if err != nil {
		return limits, err
	}
	limits.Output.InitialBytesPerStream, err = positiveBytes("output.initial_bytes_per_stream", raw.Output.InitialBytesPerStream)
	if err != nil {
		return limits, err
	}
	limits.Output.MaxResults, err = positiveUint32("output.max_results", raw.Output.MaxResults)
	if err != nil {
		return limits, err
	}
	limits.Output.MaxBlocks, err = positiveUint32("output.max_blocks", raw.Output.MaxBlocks)
	if err != nil {
		return limits, err
	}
	limits.Output.ResultIdleTTL, err = positiveSeconds("output.result_idle_ttl_seconds", raw.Output.ResultIdleTTLSeconds)
	if err != nil {
		return limits, err
	}

	limits.Input.ChunkBytes, err = positiveBytes("input.chunk_bytes", raw.Input.ChunkBytes)
	if err != nil {
		return limits, err
	}
	limits.Input.MaxUploadBytes, err = positiveBytes("input.max_upload_bytes", raw.Input.MaxUploadBytes)
	if err != nil {
		return limits, err
	}
	limits.Input.MaxStagingBytes, err = positiveBytes("input.max_staging_bytes", raw.Input.MaxStagingBytes)
	if err != nil {
		return limits, err
	}
	limits.Input.MaxUploads, err = positiveUint32("input.max_uploads", raw.Input.MaxUploads)
	if err != nil {
		return limits, err
	}
	limits.Input.UploadIdleTTL, err = positiveSeconds("input.upload_idle_ttl_seconds", raw.Input.UploadIdleTTLSeconds)
	if err != nil {
		return limits, err
	}

	limits.SSH.MaxConnections, err = positiveUint32("ssh.max_connections", raw.SSH.MaxConnections)
	if err != nil {
		return limits, err
	}
	limits.SSH.MaxJobs, err = positiveUint32("ssh.max_jobs", raw.SSH.MaxJobs)
	if err != nil {
		return limits, err
	}
	limits.SSH.MaxJobsPerConnection, err = positiveUint32("ssh.max_jobs_per_connection", raw.SSH.MaxJobsPerConnection)
	if err != nil {
		return limits, err
	}
	limits.SSH.MaxQueuedPerConnection, err = positiveUint32("ssh.max_queued_per_connection", raw.SSH.MaxQueuedPerConnection)
	if err != nil {
		return limits, err
	}
	limits.SSH.ConnectTimeout, err = positiveSeconds("ssh.connect_timeout_seconds", raw.SSH.ConnectTimeoutSeconds)
	if err != nil {
		return limits, err
	}
	limits.SSH.CommandTimeout, err = positiveSeconds("ssh.command_timeout_seconds", raw.SSH.CommandTimeoutSeconds)
	if err != nil {
		return limits, err
	}
	limits.SSH.CommandTimeoutMax, err = positiveSeconds("ssh.command_timeout_max_seconds", raw.SSH.CommandTimeoutMax)
	if err != nil {
		return limits, err
	}
	limits.SSH.Retry, err = buildRetry("ssh.reconnect", raw.SSH.Reconnect)
	if err != nil {
		return limits, err
	}

	limits.RDP.MaxConnections, err = positiveUint32("rdp.limits.max_connections", raw.RDP.Limits.MaxConnections)
	if err != nil {
		return limits, err
	}
	limits.RDP.MaxOperations, err = positiveUint32("rdp.limits.max_operations", raw.RDP.Limits.MaxOperations)
	if err != nil {
		return limits, err
	}
	limits.RDP.MaxPendingTasks, err = positiveUint32("rdp.limits.max_pending_tasks", raw.RDP.Limits.MaxPendingTasks)
	if err != nil {
		return limits, err
	}
	limits.RDP.MaxTaskRecords, err = positiveUint32("rdp.limits.max_task_records", raw.RDP.Limits.MaxTaskRecords)
	if err != nil {
		return limits, err
	}
	limits.RDP.MaxTaskHistory, err = positiveUint32("rdp.limits.max_task_history", raw.RDP.Limits.MaxTaskHistory)
	if err != nil {
		return limits, err
	}
	limits.RDP.MaxTransfers, err = positiveUint32("rdp.transfers.max_active", raw.RDP.Transfers.MaxActive)
	if err != nil {
		return limits, err
	}
	limits.RDP.WindowChunks, err = positiveUint32("rdp.transfers.window_chunks", raw.RDP.Transfers.WindowChunks)
	if err != nil {
		return limits, err
	}
	limits.RDP.ChunkBytes, err = positiveBytes("rdp.transfers.chunk_bytes", raw.RDP.Transfers.ChunkBytes)
	if err != nil {
		return limits, err
	}
	limits.RDP.InlineResultBytes, err = positiveBytes("rdp.inline_result_bytes", raw.RDP.InlineResultBytes)
	if err != nil {
		return limits, err
	}
	limits.RDP.ConnectTimeout, err = positiveSeconds("rdp.connect_timeout_seconds", raw.RDP.ConnectTimeoutSec)
	if err != nil {
		return limits, err
	}
	limits.RDP.ShellTimeout, err = positiveSeconds("rdp.shell_timeout_seconds", raw.RDP.ShellTimeoutSec)
	if err != nil {
		return limits, err
	}
	limits.RDP.ShellTimeoutMax, err = positiveSeconds("rdp.shell_timeout_max_seconds", raw.RDP.ShellTimeoutMax)
	if err != nil {
		return limits, err
	}
	limits.RDP.ToolTimeout, err = positiveSeconds("rdp.tool_timeout_seconds", raw.RDP.ToolTimeoutSec)
	if err != nil {
		return limits, err
	}
	limits.RDP.ToolTimeoutMax, err = positiveSeconds("rdp.tool_timeout_max_seconds", raw.RDP.ToolTimeoutMax)
	if err != nil {
		return limits, err
	}
	limits.RDP.MaxElements, err = positiveInt32("rdp.limits.max_elements", raw.RDP.Limits.MaxElements)
	if err != nil {
		return limits, err
	}
	limits.RDP.MaxImageWidth, err = positiveInt32("rdp.limits.max_image_width", raw.RDP.Limits.MaxImageWidth)
	if err != nil {
		return limits, err
	}
	limits.RDP.MaxImagePixels, err = positiveBytes("rdp.limits.max_image_pixels", raw.RDP.Limits.MaxImagePixels)
	if err != nil {
		return limits, err
	}
	limits.RDP.Retry, err = buildRetry("rdp.reconnect", raw.RDP.Reconnect)
	if err != nil {
		return limits, err
	}

	limits.ListItemsMax, err = positiveInt32("server.limits.list_items_max", raw.Server.Limits.ListItemsMax)
	if err != nil {
		return limits, err
	}
	if limits.ListItemsMax > maxListItemsMax {
		return limits, fmt.Errorf("server.limits.list_items_max: %d exceeds the fixed access page ceiling %d", limits.ListItemsMax, maxListItemsMax)
	}
	if raw.Server.Stdio.MaxRequestBytes <= 0 {
		return limits, errors.New("server.stdio.max_request_bytes: must be positive")
	}
	limits.MaxArgumentBytes = minInt64(maxConfigArgumentBytes, raw.Server.HTTP.MaxRequestBodyBytes, raw.Server.Stdio.MaxRequestBytes)
	if err := validateLimits(limits, raw.Server.HTTP.MaxRequestBodyBytes); err != nil {
		return contract.Limits{}, err
	}
	return limits, nil
}

func validateLimits(l contract.Limits, httpBodyBytes int64) error {
	for _, item := range []struct {
		name string
		v    int64
	}{
		{"server.http.max_request_body_bytes", httpBodyBytes},
		{"output.max_response_bytes", l.Output.MaxResponseBytes},
		{"output.page_bytes_default", l.Output.PageBytesDefault},
		{"output.page_bytes_max", l.Output.PageBytesMax},
		{"output.max_unread_bytes", l.Output.MaxUnreadBytes},
		{"output.max_unread_bytes_per_result", l.Output.MaxUnreadBytesPerResult},
		{"output.initial_bytes_per_stream", l.Output.InitialBytesPerStream},
		{"input.chunk_bytes", l.Input.ChunkBytes},
		{"input.max_upload_bytes", l.Input.MaxUploadBytes},
		{"input.max_staging_bytes", l.Input.MaxStagingBytes},
		{"rdp.transfers.chunk_bytes", l.RDP.ChunkBytes},
		{"rdp.inline_result_bytes", l.RDP.InlineResultBytes},
		{"rdp.limits.max_image_pixels", l.RDP.MaxImagePixels},
		{"max_argument_bytes", l.MaxArgumentBytes},
	} {
		if item.v <= 0 {
			return fmt.Errorf("%s: must be positive", item.name)
		}
	}
	return validateLimitRelations(l)
}

// validateLimitRelations enforces every cross-field invariant that must hold
// for one complete limit set. Global validation and profile narrowing both
// call this function, so a profile can never pass a per-field narrow check
// while breaking a derived cap such as max_jobs_per_connection <= max_jobs.
func validateLimitRelations(l contract.Limits) error {
	if l.Output.PageBytesDefault > l.Output.PageBytesMax {
		return errors.New("output.page_bytes_default must not exceed output.page_bytes_max")
	}
	if l.Output.MaxUnreadBytesPerResult > l.Output.MaxUnreadBytes {
		return errors.New("output.max_unread_bytes_per_result must not exceed output.max_unread_bytes")
	}
	if l.Output.InitialBytesPerStream > l.Output.MaxUnreadBytesPerResult {
		return errors.New("output.initial_bytes_per_stream must not exceed output.max_unread_bytes_per_result")
	}
	if l.Input.MaxUploadBytes > l.Input.MaxStagingBytes {
		return errors.New("input.max_upload_bytes must not exceed input.max_staging_bytes")
	}
	if l.Input.ChunkBytes > l.Input.MaxUploadBytes {
		return errors.New("input.chunk_bytes must not exceed input.max_upload_bytes")
	}
	if l.SSH.MaxJobsPerConnection > l.SSH.MaxJobs {
		return errors.New("ssh.max_jobs_per_connection must not exceed ssh.max_jobs")
	}
	if l.SSH.MaxQueuedPerConnection > l.SSH.MaxJobsPerConnection {
		return errors.New("ssh.max_queued_per_connection must not exceed ssh.max_jobs_per_connection")
	}
	if l.RDP.MaxPendingTasks > l.RDP.MaxTaskRecords {
		return errors.New("rdp.limits.max_pending_tasks must not exceed rdp.limits.max_task_records")
	}
	if l.RDP.MaxTaskHistory > l.RDP.MaxTaskRecords {
		return errors.New("rdp.limits.max_task_history must not exceed rdp.limits.max_task_records")
	}
	if l.RDP.ChunkBytes > maxRDPFrameBytes {
		return fmt.Errorf("rdp.transfers.chunk_bytes: %d exceeds the %d-byte RDP frame ceiling", l.RDP.ChunkBytes, maxRDPFrameBytes)
	}
	encodedPage, err := base64Len(l.Output.PageBytesMax)
	if err != nil {
		return fmt.Errorf("output.page_bytes_max: %w", err)
	}
	if !fitsEnvelopeCopies(encodedPage, emittedPayloadCopies, l.Output.MaxResponseBytes) {
		return fmt.Errorf("output.page_bytes_max: %d encoded copies of the worst-case page (%d bytes each) plus envelope reserve exceed output.max_response_bytes (%d)", emittedPayloadCopies, encodedPage, l.Output.MaxResponseBytes)
	}
	// internal/rdp's inlineBound compares this limit against the payload the
	// agent encodes with encoding/json/v2 (whose InlineBlock.Data is base64
	// and which leaves '<', '>', '&' and U+2028/U+2029 raw), so the configured
	// value is already the encoded per-copy allowance and no second base64
	// conversion applies. The success response serializes the structured copy
	// and the duplicated JSON text through Go's HTML-escaping v1 encoder: each
	// raw '<', '>', '&' becomes six bytes (\u003c) in the structured copy plus
	// seven bytes (\\u003c) in the re-escaped duplicated text, and an image
	// block's MIME is emitted a third time as mcp.ImageContent.MIMEType (six
	// more bytes), nineteen bytes per wire byte, while quotes/backslashes cost
	// at most four times and U+2028/U+2029 6.33 times. Nineteen is the worst
	// legal expansion.
	if !fitsEnvelopeCopies(l.RDP.InlineResultBytes, inlineEmittedCopies, l.Output.MaxResponseBytes) {
		return fmt.Errorf("rdp.inline_result_bytes: worst-case response expansion of %d copies (structured result, duplicated JSON text, and the image MIME copy for image blocks) of the encoded inline result allowance (%d bytes each) plus envelope reserve exceeds output.max_response_bytes (%d)", inlineEmittedCopies, l.RDP.InlineResultBytes, l.Output.MaxResponseBytes)
	}
	encodedChunk, err := base64Len(l.Input.ChunkBytes)
	if err != nil {
		return fmt.Errorf("input.chunk_bytes: %w", err)
	}
	if !fitsEnvelope(encodedChunk, l.MaxArgumentBytes) {
		return fmt.Errorf("input.chunk_bytes: encoded chunk (%d bytes) plus envelope reserve exceeds the direct argument ceiling (%d)", encodedChunk, l.MaxArgumentBytes)
	}
	if l.SSH.CommandTimeout > l.SSH.CommandTimeoutMax {
		return errors.New("ssh.command_timeout_seconds must not exceed ssh.command_timeout_max_seconds")
	}
	if l.RDP.ShellTimeout > l.RDP.ShellTimeoutMax {
		return errors.New("rdp.shell_timeout_seconds must not exceed rdp.shell_timeout_max_seconds")
	}
	if l.RDP.ToolTimeout > l.RDP.ToolTimeoutMax {
		return errors.New("rdp.tool_timeout_seconds must not exceed rdp.tool_timeout_max_seconds")
	}
	// Synchronous RDP acceptance must fit the advertised worst-case run.
	run := maxDuration(l.RDP.ShellTimeoutMax, l.RDP.ToolTimeoutMax)
	required, ok := addDurations(l.Timeouts.QueueWait, l.RDP.ConnectTimeout, run, l.Timeouts.ShutdownGrace)
	if !ok {
		return errors.New("server.timeouts: queue wait, RDP establishment, maximum run and shutdown grace exceed the representable duration range")
	}
	if l.Timeouts.Request < required {
		return fmt.Errorf("server.timeouts.request_seconds (%s) cannot accommodate queue wait (%s), RDP establishment (%s), maximum run (%s) and shutdown grace (%s); at least %s is required", l.Timeouts.Request, l.Timeouts.QueueWait, l.RDP.ConnectTimeout, run, l.Timeouts.ShutdownGrace, required)
	}
	return nil
}

// fitsEnvelope reports whether value plus the envelope reserve is
// representable and stays within limit. A wrap-around sum must never pass.
func fitsEnvelope(value, limit int64) bool {
	sum, ok := checkedAdd(value, envelopeReserveBytes)
	return ok && sum <= limit
}

// fitsEnvelopeCopies reports whether copies encoded payloads of value plus the
// envelope reserve are representable and stay within limit. Every outbound
// payload is emitted twice (structured content and duplicated JSON text), so a
// single-copy sum would accept a configuration the adapter must then refuse.
func fitsEnvelopeCopies(value, copies, limit int64) bool {
	if copies < 1 {
		return false
	}
	total := int64(0)
	for range copies {
		sum, ok := checkedAdd(total, value)
		if !ok {
			return false
		}
		total = sum
	}
	sum, ok := checkedAdd(total, envelopeReserveBytes)
	return ok && sum <= limit
}

// checkedAdd returns a+b only when the sum fits in int64. Every caller adds
// non-negative limit values, so overflow proves the configuration is
// infeasible rather than merely large.
func checkedAdd(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

// addDurations sums non-negative durations with overflow detection.
func addDurations(values ...time.Duration) (time.Duration, bool) {
	var total time.Duration
	for _, value := range values {
		sum, ok := checkedAdd(int64(total), int64(value))
		if !ok {
			return 0, false
		}
		total = time.Duration(sum)
	}
	return total, true
}

func buildRetry(name string, raw rawReconnect) (contract.RetryPolicy, error) {
	retries, err := uint32Value(name+".retries", raw.Retries)
	if err != nil {
		return contract.RetryPolicy{}, err
	}
	initial, err := milliseconds(name+".initial_delay_ms", raw.InitialDelayMS)
	if err != nil {
		return contract.RetryPolicy{}, err
	}
	maximum, err := milliseconds(name+".max_delay_ms", raw.MaxDelayMS)
	if err != nil {
		return contract.RetryPolicy{}, err
	}
	if maximum < initial {
		return contract.RetryPolicy{}, fmt.Errorf("%s.max_delay_ms must be at least initial_delay_ms", name)
	}
	return contract.RetryPolicy{Retries: retries, InitialDelay: initial, MaxDelay: maximum}, nil
}

// --- scalar conversion helpers -------------------------------------------

func positiveSeconds(name string, v int64) (time.Duration, error) {
	if v <= 0 {
		return 0, fmt.Errorf("%s: must be positive", name)
	}
	if v > math.MaxInt64/int64(time.Second) {
		return 0, fmt.Errorf("%s: out of range", name)
	}
	return time.Duration(v) * time.Second, nil
}

func milliseconds(name string, v int64) (time.Duration, error) {
	if v < 0 {
		return 0, fmt.Errorf("%s: must not be negative", name)
	}
	if v > math.MaxInt64/int64(time.Millisecond) {
		return 0, fmt.Errorf("%s: out of range", name)
	}
	return time.Duration(v) * time.Millisecond, nil
}

func positiveBytes(name string, v int64) (int64, error) {
	if v <= 0 {
		return 0, fmt.Errorf("%s: must be positive", name)
	}
	return v, nil
}

func positiveUint32(name string, v int64) (uint32, error) {
	if v <= 0 {
		return 0, fmt.Errorf("%s: must be positive", name)
	}
	return uint32Value(name, v)
}

func uint32Value(name string, v int64) (uint32, error) {
	if v < 0 {
		return 0, fmt.Errorf("%s: must not be negative", name)
	}
	if v > math.MaxUint32 {
		return 0, fmt.Errorf("%s: out of range", name)
	}
	return uint32(v), nil
}

func positiveInt32(name string, v int64) (int32, error) {
	if v <= 0 {
		return 0, fmt.Errorf("%s: must be positive", name)
	}
	if v > math.MaxInt32 {
		return 0, fmt.Errorf("%s: out of range", name)
	}
	return int32(v), nil
}

func base64Len(n int64) (int64, error) {
	if n <= 0 {
		return 0, errors.New("must be positive")
	}
	if n > math.MaxInt64/4 {
		return 0, errors.New("out of range")
	}
	return 4 * ((n + 2) / 3), nil
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func minInt64(values ...int64) int64 {
	out := values[0]
	for _, v := range values[1:] {
		if v < out {
			out = v
		}
	}
	return out
}
