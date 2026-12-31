// Package contract defines the IF-1 values shared by application components.
// It has no dependency on transports, configuration parsers or backends.
package contract

import (
	"net/netip"
	"time"
)

type PrincipalID string
type TargetID string
type TargetRef string
type CredentialRef string
type ConnectionID string
type LocalTargetRef string
type JobID string
type OperationID string
type TaskID string
type ResultRef string
type UploadID string
type TransferID string
type Generation string
type Cursor string
type ToolName string
type ErrorCode string

type Owner struct {
	Principal        PrincipalID `json:"principal"`
	ServerGeneration Generation  `json:"server_generation"`
}
type Binding struct {
	Owner           Owner          `json:"-"`
	TargetID        TargetID       `json:"-"`
	TargetRef       TargetRef      `json:"-"`
	ConnectionID    ConnectionID   `json:"-"`
	LocalTargetRef  LocalTargetRef `json:"-"`
	AgentGeneration Generation     `json:"-"`
	Target          Target         `json:"-"`
}
type PublicBinding struct {
	TargetID         TargetID       `json:"target_id"`
	TargetRef        TargetRef      `json:"target_ref"`
	ConnectionID     ConnectionID   `json:"connection_id"`
	LocalTargetRef   LocalTargetRef `json:"local_target_ref"`
	ServerGeneration Generation     `json:"server_generation"`
	AgentGeneration  Generation     `json:"agent_generation"`
}
type ReceiptKind string
type EffectGate func(ReceiptKind, any) error
type Call struct {
	Owner        Owner      `json:"-"`
	BeforeEffect EffectGate `json:"-"`
}
type Fault struct {
	Code      ErrorCode `json:"code"`
	Message   string    `json:"message"`
	Field     string    `json:"field,omitempty"`
	Reference string    `json:"reference,omitempty"`
	Recovery  string    `json:"recovery,omitempty"`
	Ack       *PageAck  `json:"ack,omitempty"`
}
type Clock interface {
	Now() time.Time
	NewTimer(time.Duration) Timer
}
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}
type NewID func() (string, error)

type Protocol string
type TargetMode string
type ProcessMode string
type Transport string
type RetryPolicy struct {
	Retries      uint32
	InitialDelay time.Duration
	MaxDelay     time.Duration
}
type Timeouts struct {
	RequestRead   time.Duration
	Request       time.Duration
	QueueWait     time.Duration
	ShutdownGrace time.Duration
}
type OutputLimits struct {
	MaxResponseBytes        int64
	PageBytesDefault        int64
	PageBytesMax            int64
	MaxUnreadBytes          int64
	MaxUnreadBytesPerResult int64
	InitialBytesPerStream   int64
	MaxResults              uint32
	MaxBlocks               uint32
	ResultIdleTTL           time.Duration
}
type InputLimits struct {
	ChunkBytes      int64
	MaxUploadBytes  int64
	MaxStagingBytes int64
	MaxUploads      uint32
	UploadIdleTTL   time.Duration
}
type SSHLimits struct {
	MaxConnections         uint32
	MaxJobs                uint32
	MaxJobsPerConnection   uint32
	MaxQueuedPerConnection uint32
	ConnectTimeout         time.Duration
	CommandTimeout         time.Duration
	CommandTimeoutMax      time.Duration
	Retry                  RetryPolicy
}
type RDPLimits struct {
	MaxConnections    uint32
	MaxOperations     uint32
	MaxPendingTasks   uint32
	MaxTaskRecords    uint32
	MaxTaskHistory    uint32
	MaxTransfers      uint32
	WindowChunks      uint32
	ChunkBytes        int64
	InlineResultBytes int64
	ConnectTimeout    time.Duration
	ShellTimeout      time.Duration
	ShellTimeoutMax   time.Duration
	ToolTimeout       time.Duration
	ToolTimeoutMax    time.Duration
	MaxElements       int32
	MaxImageWidth     int32
	MaxImagePixels    int64
	Retry             RetryPolicy
}
type Limits struct {
	Timeouts         Timeouts
	Output           OutputLimits
	Input            InputLimits
	SSH              SSHLimits
	RDP              RDPLimits
	ListItemsMax     int32
	MaxArgumentBytes int64
}
type SessionOptions struct{ Width, Height int32 }
type AgentOptions struct {
	Binary   string
	Disabled bool
}
type TrustPolicy struct {
	KnownHostsFile    string
	PendingTrustFile  string
	CertificateSHA256 string
}
type Target struct {
	ID                 TargetID
	Ref                TargetRef
	Protocol           Protocol
	Mode               TargetMode
	Host               string
	Port               uint16
	Username           string
	Domain             string
	CredentialRef      CredentialRef
	Label              string
	AllowedResolvedIPs []netip.Addr
	AllowAnyResolvedIP bool
	AllowedPaths       []string
	Tools              []ToolName
	Limits             Limits
	Session            SessionOptions
	Agent              AgentOptions
	Trust              TrustPolicy
}
type RawSSH struct {
	Host          string
	Port          uint16
	Username      string
	CredentialRef CredentialRef
}
type TargetSelection struct {
	TargetID TargetID
	Raw      *RawSSH
}
type Endpoint struct {
	ConnectionID   ConnectionID
	LocalTargetRef LocalTargetRef
}
type CredentialSource struct {
	Ref            CredentialRef
	Kind           string
	PasswordFile   string
	KeyFile        string
	PassphraseFile string
	AgentEndpoint  string
}
type Grant struct {
	Principal   PrincipalID
	Targets     []TargetID
	Tools       []ToolName
	Credentials []CredentialRef
	RawSSH      bool
}
type AccessPolicy struct {
	LocalPrincipal        PrincipalID
	AllowRawSSH           bool
	AllowedSSHHosts       []string
	AllowedSSHResolvedIPs []netip.Addr
	AllowAnySSHResolvedIP bool
	SSHKnownHostsFile     string
	SSHPendingTrustFile   string
	Targets               []Target
	Credentials           []CredentialSource
	Grants                []Grant
}

type State string
type Integrity string
type Stream string
type BlockKind string
type BlockSpec struct {
	Index     uint32    `json:"index"`
	Kind      BlockKind `json:"kind"`
	Stream    Stream    `json:"stream"`
	MIME      string    `json:"mime"`
	SizeKnown bool      `json:"size_known"`
	SizeBytes int64     `json:"size_bytes"`
}
type BlockSeal struct {
	Index     uint32   `json:"index"`
	SizeBytes int64    `json:"size_bytes"`
	SHA256    [32]byte `json:"sha256"`
}
type Completion struct {
	State          State       `json:"state"`
	Integrity      Integrity   `json:"integrity"`
	Blocks         []BlockSeal `json:"blocks"`
	ManifestSHA256 [32]byte    `json:"manifest_sha256"`
	Fault          *Fault      `json:"fault,omitempty"`
}
type InlineBlock struct {
	Kind BlockKind `json:"kind"`
	Text string    `json:"text,omitempty"`
	Data []byte    `json:"data,omitempty"`
	MIME string    `json:"mime"`
}
type StreamInfo struct {
	Block          BlockSpec `json:"block"`
	AcceptedBytes  int64     `json:"accepted_bytes"`
	AvailableBytes int64     `json:"available_bytes"`
	InitialCursor  Cursor    `json:"initial_cursor"`
}
type ResultInfo struct {
	Ref          ResultRef     `json:"ref"`
	Binding      PublicBinding `json:"binding"`
	State        State         `json:"state"`
	Integrity    Integrity     `json:"integrity"`
	Streams      []StreamInfo  `json:"streams"`
	ExpiresAt    *time.Time    `json:"expires_at,omitempty"`
	CleanupError *Fault        `json:"cleanup_error,omitempty"`
}
type PageRequest struct {
	Ref       ResultRef
	Cursor    Cursor
	PageBytes *int64
}
type PageAck struct {
	Cursor         Cursor `json:"cursor"`
	ReclaimedBytes int64  `json:"reclaimed_bytes"`
	Advanced       bool   `json:"advanced"`
}
type Page struct {
	Ref        ResultRef `json:"ref"`
	Cursor     Cursor    `json:"cursor"`
	PageBytes  int64     `json:"page_bytes"`
	Data       []byte    `json:"data"`
	Offset     int64     `json:"offset"`
	Block      BlockSpec `json:"block"`
	NextCursor Cursor    `json:"next_cursor"`
	EOF        bool      `json:"eof"`
	Integrity  Integrity `json:"integrity"`
	Ack        PageAck   `json:"ack"`
}
type ConnectionInfo struct {
	ID             ConnectionID  `json:"id"`
	Binding        PublicBinding `json:"binding"`
	State          State         `json:"state"`
	BlockedReason  string        `json:"blocked_reason"`
	StateLost      bool          `json:"state_lost"`
	RetryExhausted bool          `json:"retry_exhausted"`
	CreatedAt      time.Time     `json:"created_at"`
}
type JobInfo struct {
	ID            JobID         `json:"id"`
	ConnectionID  ConnectionID  `json:"connection_id"`
	Binding       PublicBinding `json:"binding"`
	State         State         `json:"state"`
	BlockedReason string        `json:"blocked_reason"`
	StateLost     bool          `json:"state_lost"`
	RunTimeout    time.Duration `json:"-"`
	CreatedAt     time.Time     `json:"created_at"`
	StartedAt     *time.Time    `json:"started_at,omitempty"`
	CompletedAt   *time.Time    `json:"completed_at,omitempty"`
	Output        ResultInfo    `json:"output"`
	ExitCode      *int32        `json:"exit_code,omitempty"`
	Signal        *int32        `json:"signal,omitempty"`
	Fault         *Fault        `json:"fault,omitempty"`
}
type ResumeReceipt struct {
	ConnectionID ConnectionID `json:"connection_id"`
	JobIDs       []JobID      `json:"job_ids"`
	State        State        `json:"state"`
}
type OperationInfo struct {
	ID               OperationID   `json:"id"`
	Binding          PublicBinding `json:"binding"`
	State            State         `json:"state"`
	TaskID           TaskID        `json:"task_id,omitempty"`
	Result           ResultInfo    `json:"result"`
	CreatedAt        time.Time     `json:"created_at"`
	RunDeadline      *time.Time    `json:"run_deadline,omitempty"`
	AbsoluteDeadline time.Time     `json:"absolute_deadline"`
	Fault            *Fault        `json:"fault,omitempty"`
}
type TaskInfo struct {
	ID          TaskID        `json:"id"`
	Binding     PublicBinding `json:"binding"`
	OperationID OperationID   `json:"operation_id"`
	ResultRef   ResultRef     `json:"result_ref,omitempty"`
	Tool        ToolName      `json:"tool"`
	Category    string        `json:"category"`
	State       State         `json:"state"`
	Integrity   Integrity     `json:"integrity"`
	CreatedAt   time.Time     `json:"created_at"`
	StartedAt   *time.Time    `json:"started_at,omitempty"`
	CompletedAt *time.Time    `json:"completed_at,omitempty"`
	Fault       *Fault        `json:"fault,omitempty"`
}
type LocalTargetInfo struct {
	Ref          LocalTargetRef `json:"ref"`
	Binding      PublicBinding  `json:"binding"`
	Capabilities []ToolName     `json:"capabilities"`
}
type ListQuery struct {
	Cursor Cursor
	Limit  int32
}
type TargetInfo struct {
	ID           TargetID   `json:"id"`
	Label        string     `json:"label"`
	Protocol     Protocol   `json:"protocol"`
	Mode         TargetMode `json:"mode"`
	Capabilities []ToolName `json:"capabilities"`
}
type TargetPage struct {
	Items      []TargetInfo `json:"items"`
	NextCursor Cursor       `json:"next_cursor"`
	Limit      int32        `json:"limit"`
}
type ConnectionPage struct {
	Items      []ConnectionInfo `json:"items"`
	NextCursor Cursor           `json:"next_cursor"`
	Limit      int32            `json:"limit"`
}
type JobPage struct {
	Items      []JobInfo `json:"items"`
	NextCursor Cursor    `json:"next_cursor"`
	Limit      int32     `json:"limit"`
}
type OperationPage struct {
	Items      []OperationInfo `json:"items"`
	NextCursor Cursor          `json:"next_cursor"`
	Limit      int32           `json:"limit"`
}
type TaskPage struct {
	Items      []TaskInfo `json:"items"`
	NextCursor Cursor     `json:"next_cursor"`
	Limit      int32      `json:"limit"`
}
type CancelReceipt struct {
	Reference string `json:"reference"`
	State     State  `json:"state"`
	StateLost bool   `json:"state_lost"`
	Fault     *Fault `json:"fault,omitempty"`
}
type RDPReply struct {
	Inline    []InlineBlock  `json:"inline,omitempty"`
	Task      *TaskInfo      `json:"task,omitempty"`
	Operation *OperationInfo `json:"operation,omitempty"`
}
type TaskQuery struct {
	TaskID   TaskID
	Endpoint Endpoint
	List     ListQuery
}

type SecretMaterial struct {
	Kind          string `json:"-"`
	Password      []byte `json:"-"`
	PrivateKey    []byte `json:"-"`
	Passphrase    []byte `json:"-"`
	AgentEndpoint string `json:"-"`
}
type CommitOutcome string
type UploadPurpose string
type StageRole string
type UploadBegin struct {
	Binding   Binding
	Purpose   UploadPurpose
	Role      StageRole
	Path      string
	SizeBytes int64
	SHA256    [32]byte
}
type UploadChunk struct {
	ID     UploadID
	Offset int64
	Data   []byte
}
type UploadInfo struct {
	ID            UploadID      `json:"id"`
	Binding       PublicBinding `json:"binding"`
	Purpose       UploadPurpose `json:"purpose"`
	SizeBytes     int64         `json:"size_bytes"`
	AcceptedBytes int64         `json:"accepted_bytes"`
	NextOffset    int64         `json:"next_offset"`
	ChunkBytes    int64         `json:"chunk_bytes"`
	State         State         `json:"state"`
	Outcome       CommitOutcome `json:"outcome"`
	ExpiresAt     time.Time     `json:"expires_at"`
	Fault         *Fault        `json:"fault,omitempty"`
}
type ChunkReceipt struct {
	Upload    UploadInfo `json:"upload"`
	Offset    int64      `json:"offset"`
	Length    int64      `json:"length"`
	Duplicate bool       `json:"duplicate"`
}
type CommandClaim struct {
	UploadID  UploadID
	Binding   Binding
	SizeBytes int64
}
