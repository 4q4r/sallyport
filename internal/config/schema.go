package config

// rawConfig mirrors the one unified TOML schema. Decoding starts from
// defaultRaw so absent fields keep their documented default while an explicit
// zero overwrites the default and is rejected by validation.
type rawConfig struct {
	Server      rawServer                `toml:"server"`
	Output      rawOutput                `toml:"output"`
	Input       rawInput                 `toml:"input"`
	SSH         rawSSH                   `toml:"ssh"`
	RDP         rawRDP                   `toml:"rdp"`
	Logging     rawLogging               `toml:"logging"`
	Targets     map[string]rawTarget     `toml:"targets"`
	Credentials map[string]rawCredential `toml:"credentials"`
	Access      rawAccess                `toml:"access"`
}

type rawServer struct {
	HTTP     rawHTTP         `toml:"http"`
	Stdio    rawStdio        `toml:"stdio"`
	Timeouts rawTimeouts     `toml:"timeouts"`
	Limits   rawServerLimits `toml:"limits"`
}

type rawHTTP struct {
	Address             string   `toml:"address"`
	NetworkEnabled      bool     `toml:"network_enabled"`
	AllowedHosts        []string `toml:"allowed_hosts"`
	AllowedOrigins      []string `toml:"allowed_origins"`
	ClientIPAllowlist   []string `toml:"client_ip_allowlist"`
	MaxRequestBodyBytes int64    `toml:"max_request_body_bytes"`
	CertificateFile     string   `toml:"certificate_file"`
	KeyFile             string   `toml:"key_file"`
	OAuth               rawOAuth `toml:"oauth"`
}

type rawOAuth struct {
	Enabled           bool                  `toml:"enabled"`
	Issuer            string                `toml:"issuer"`
	Audience          string                `toml:"audience"`
	RequiredScopes    []string              `toml:"required_scopes"`
	MetadataPath      string                `toml:"metadata_path"`
	JWKSURL           string                `toml:"jwks_url"`
	PrincipalMappings []rawPrincipalMapping `toml:"principal_mappings"`
}

type rawPrincipalMapping struct {
	Issuer    string `toml:"issuer"`
	Subject   string `toml:"subject"`
	Principal string `toml:"principal"`
}

type rawStdio struct {
	MaxRequestBytes int64 `toml:"max_request_bytes"`
}

type rawTimeouts struct {
	RequestReadSeconds   int64 `toml:"request_read_seconds"`
	RequestSeconds       int64 `toml:"request_seconds"`
	QueueWaitSeconds     int64 `toml:"queue_wait_seconds"`
	ShutdownGraceSeconds int64 `toml:"shutdown_grace_seconds"`
}

type rawServerLimits struct {
	ListItemsMax int64 `toml:"list_items_max"`
}

type rawOutput struct {
	MaxResponseBytes        int64  `toml:"max_response_bytes"`
	PageBytesDefault        int64  `toml:"page_bytes_default"`
	PageBytesMax            int64  `toml:"page_bytes_max"`
	MaxUnreadBytes          int64  `toml:"max_unread_bytes"`
	MaxUnreadBytesPerResult int64  `toml:"max_unread_bytes_per_result"`
	InitialBytesPerStream   int64  `toml:"initial_bytes_per_stream"`
	MaxResults              int64  `toml:"max_results"`
	MaxBlocks               int64  `toml:"max_blocks"`
	ResultIdleTTLSeconds    int64  `toml:"result_idle_ttl_seconds"`
	SpoolDirectory          string `toml:"spool_directory"`
}

type rawInput struct {
	ChunkBytes           int64  `toml:"chunk_bytes"`
	MaxUploadBytes       int64  `toml:"max_upload_bytes"`
	MaxStagingBytes      int64  `toml:"max_staging_bytes"`
	MaxUploads           int64  `toml:"max_uploads"`
	UploadIdleTTLSeconds int64  `toml:"upload_idle_ttl_seconds"`
	StagingDirectory     string `toml:"staging_directory"`
}

type rawSSH struct {
	AllowedHosts           []string     `toml:"allowed_hosts"`
	AllowedResolvedIPs     []string     `toml:"allowed_resolved_ips"`
	AllowRawTargets        bool         `toml:"allow_raw_targets"`
	KnownHostsFile         string       `toml:"known_hosts_file"`
	PendingTrustFile       string       `toml:"pending_trust_file"`
	MaxConnections         int64        `toml:"max_connections"`
	MaxJobs                int64        `toml:"max_jobs"`
	MaxJobsPerConnection   int64        `toml:"max_jobs_per_connection"`
	MaxQueuedPerConnection int64        `toml:"max_queued_per_connection"`
	ConnectTimeoutSeconds  int64        `toml:"connect_timeout_seconds"`
	CommandTimeoutSeconds  int64        `toml:"command_timeout_seconds"`
	CommandTimeoutMax      int64        `toml:"command_timeout_max_seconds"`
	Reconnect              rawReconnect `toml:"reconnect"`
}

type rawRDP struct {
	InlineResultBytes int64        `toml:"inline_result_bytes"`
	ConnectTimeoutSec int64        `toml:"connect_timeout_seconds"`
	ShellTimeoutSec   int64        `toml:"shell_timeout_seconds"`
	ShellTimeoutMax   int64        `toml:"shell_timeout_max_seconds"`
	ToolTimeoutSec    int64        `toml:"tool_timeout_seconds"`
	ToolTimeoutMax    int64        `toml:"tool_timeout_max_seconds"`
	Transfers         rawTransfers `toml:"transfers"`
	Limits            rawRDPLimits `toml:"limits"`
	Reconnect         rawReconnect `toml:"reconnect"`
	Tools             rawRDPTools  `toml:"tools"`
}

type rawTransfers struct {
	MaxActive    int64 `toml:"max_active"`
	WindowChunks int64 `toml:"window_chunks"`
	ChunkBytes   int64 `toml:"chunk_bytes"`
}

type rawRDPLimits struct {
	MaxConnections  int64 `toml:"max_connections"`
	MaxOperations   int64 `toml:"max_operations"`
	MaxPendingTasks int64 `toml:"max_pending_tasks"`
	MaxTaskRecords  int64 `toml:"max_task_records"`
	MaxTaskHistory  int64 `toml:"max_task_history"`
	MaxElements     int64 `toml:"max_elements"`
	MaxImageWidth   int64 `toml:"max_image_width"`
	MaxImagePixels  int64 `toml:"max_image_pixels"`
}

type rawReconnect struct {
	Retries        int64 `toml:"retries"`
	InitialDelayMS int64 `toml:"initial_delay_ms"`
	MaxDelayMS     int64 `toml:"max_delay_ms"`
}

type rawRDPTools struct {
	Tier2Enabled bool     `toml:"tier2_enabled"`
	Tier3Enabled bool     `toml:"tier3_enabled"`
	Enabled      []string `toml:"enabled"`
	Disabled     []string `toml:"disabled"`
}

type rawLogging struct {
	Level        string `toml:"level"`
	Destination  string `toml:"destination"`
	FilePath     string `toml:"file_path"`
	MaxFileBytes int64  `toml:"max_file_bytes"`
	MaxFiles     int64  `toml:"max_files"`
}

type rawTarget struct {
	Protocol           string          `toml:"protocol"`
	Mode               string          `toml:"mode"`
	Host               string          `toml:"host"`
	Port               *int64          `toml:"port"`
	Username           string          `toml:"username"`
	Domain             string          `toml:"domain"`
	CredentialRef      string          `toml:"credential_ref"`
	Label              string          `toml:"label"`
	AllowedResolvedIPs []string        `toml:"allowed_resolved_ips"`
	AllowedPaths       []string        `toml:"allowed_paths"`
	Tools              []string        `toml:"tools"`
	Session            rawSession      `toml:"session"`
	Agent              rawAgent        `toml:"agent"`
	Trust              rawTrust        `toml:"trust"`
	Limits             rawTargetLimits `toml:"limits"`
}

type rawSession struct {
	Width  int64 `toml:"width"`
	Height int64 `toml:"height"`
}

type rawAgent struct {
	Binary   string `toml:"binary"`
	Disabled bool   `toml:"disabled"`
}

type rawTrust struct {
	KnownHostsFile    string `toml:"known_hosts_file"`
	PendingTrustFile  string `toml:"pending_trust_file"`
	CertificateSHA256 string `toml:"certificate_sha256"`
}

// rawTargetLimits uses pointers so an explicit zero is distinguishable from an
// absent narrowing field.
type rawTargetLimits struct {
	PageBytesDefault        *int64 `toml:"page_bytes_default"`
	PageBytesMax            *int64 `toml:"page_bytes_max"`
	MaxUnreadBytesPerResult *int64 `toml:"max_unread_bytes_per_result"`
	MaxResults              *int64 `toml:"max_results"`
	ListItemsMax            *int64 `toml:"list_items_max"`
	MaxUploadBytes          *int64 `toml:"max_upload_bytes"`
	MaxStagingBytes         *int64 `toml:"max_staging_bytes"`

	MaxConnections         *int64 `toml:"max_connections"`
	MaxJobs                *int64 `toml:"max_jobs"`
	MaxJobsPerConnection   *int64 `toml:"max_jobs_per_connection"`
	MaxQueuedPerConnection *int64 `toml:"max_queued_per_connection"`
	MaxOperations          *int64 `toml:"max_operations"`
	MaxPendingTasks        *int64 `toml:"max_pending_tasks"`
	MaxTaskRecords         *int64 `toml:"max_task_records"`
	MaxTaskHistory         *int64 `toml:"max_task_history"`

	InlineResultBytes *int64 `toml:"inline_result_bytes"`
	MaxElements       *int64 `toml:"max_elements"`
	MaxImageWidth     *int64 `toml:"max_image_width"`
	MaxImagePixels    *int64 `toml:"max_image_pixels"`

	ConnectTimeoutSeconds *int64 `toml:"connect_timeout_seconds"`
	CommandTimeoutSeconds *int64 `toml:"command_timeout_seconds"`
	CommandTimeoutMax     *int64 `toml:"command_timeout_max_seconds"`
	ShellTimeoutSeconds   *int64 `toml:"shell_timeout_seconds"`
	ShellTimeoutMax       *int64 `toml:"shell_timeout_max_seconds"`
	ToolTimeoutSeconds    *int64 `toml:"tool_timeout_seconds"`
	ToolTimeoutMax        *int64 `toml:"tool_timeout_max_seconds"`
}

type rawCredential struct {
	Kind           string `toml:"kind"`
	PasswordFile   string `toml:"password_file"`
	KeyFile        string `toml:"key_file"`
	PassphraseFile string `toml:"passphrase_file"`
	AgentEndpoint  string `toml:"agent_endpoint"`
}

type rawAccess struct {
	Grants []rawGrant `toml:"grants"`
}

type rawGrant struct {
	Principal   string   `toml:"principal"`
	Targets     []string `toml:"targets"`
	Tools       []string `toml:"tools"`
	Credentials []string `toml:"credentials"`
	RawSSH      bool     `toml:"raw_ssh"`
}

// rawLegacy was removed with the unified schema: legacy values are read from a
// value-preserving document view for migration guidance only and never enter a
// typed runtime structure.

func defaultRaw() rawConfig {
	return rawConfig{
		Server: rawServer{
			HTTP: rawHTTP{
				Address:             "127.0.0.1:8090",
				MaxRequestBodyBytes: 4 << 20,
			},
			Stdio: rawStdio{MaxRequestBytes: 4 << 20},
			Timeouts: rawTimeouts{
				RequestReadSeconds:   30,
				RequestSeconds:       660,
				QueueWaitSeconds:     30,
				ShutdownGraceSeconds: 10,
			},
			Limits: rawServerLimits{ListItemsMax: 1000},
		},
		Output: rawOutput{
			MaxResponseBytes:        3_145_728,
			PageBytesDefault:        1_048_576,
			PageBytesMax:            1_048_576,
			MaxUnreadBytes:          64 << 20,
			MaxUnreadBytesPerResult: 8 << 20,
			InitialBytesPerStream:   65_536,
			MaxResults:              384,
			MaxBlocks:               128,
			ResultIdleTTLSeconds:    600,
		},
		Input: rawInput{
			ChunkBytes:           65_536,
			MaxUploadBytes:       256 << 20,
			MaxStagingBytes:      1 << 30,
			MaxUploads:           16,
			UploadIdleTTLSeconds: 600,
		},
		SSH: rawSSH{
			MaxConnections:         16,
			MaxJobs:                256,
			MaxJobsPerConnection:   50,
			MaxQueuedPerConnection: 32,
			ConnectTimeoutSeconds:  10,
			CommandTimeoutSeconds:  30,
			CommandTimeoutMax:      600,
			Reconnect:              rawReconnect{Retries: 2, InitialDelayMS: 250, MaxDelayMS: 4000},
		},
		RDP: rawRDP{
			InlineResultBytes: 32_768,
			ConnectTimeoutSec: 20,
			ShellTimeoutSec:   30,
			ShellTimeoutMax:   600,
			ToolTimeoutSec:    180,
			ToolTimeoutMax:    600,
			Transfers:         rawTransfers{MaxActive: 16, WindowChunks: 1, ChunkBytes: 65_536},
			Limits: rawRDPLimits{
				MaxConnections:  8,
				MaxOperations:   128,
				MaxPendingTasks: 32,
				MaxTaskRecords:  256,
				MaxTaskHistory:  100,
				MaxElements:     500,
				MaxImageWidth:   16_384,
				MaxImagePixels:  16_777_216,
			},
			Reconnect: rawReconnect{Retries: 2, InitialDelayMS: 250, MaxDelayMS: 4000},
			Tools:     rawRDPTools{Tier2Enabled: true},
		},
		Logging: rawLogging{
			Level:        "info",
			Destination:  "stderr",
			MaxFileBytes: 10_485_760,
			MaxFiles:     3,
		},
	}
}
