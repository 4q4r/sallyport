// Package toolargs owns the strict IF-1 argument boundary. The public wire
// objects are flat; Point, Region and Optional are internal typed groupings.
package toolargs

import "github.com/4q4r/sallyport/internal/contract"

type ExecuteOptions struct {
	TimeoutSeconds *int32
	UseLoginShell  bool
	EnablePTY      bool
	PTYCols        int32
	PTYRows        int32
}
type SSHExecute struct {
	ConnectionID contract.ConnectionID
	Command      *string
	UploadID     *contract.UploadID
	Options      ExecuteOptions
}
type Optional[T any] struct {
	Present bool
	Value   T
}
type RDPArguments interface{ rdpArguments() }
type Point struct{ X, Y int32 }
type Region struct{ Left, Top, Right, Bottom int32 }
type EmptyArgs struct{}
type SnapshotArgs struct {
	UseVision                  Optional[bool]
	Quality, MaxWidth, Monitor Optional[int32]
	Region                     Optional[Region]
}
type AnnotatedSnapshotArgs struct{ MaxElements, Quality, MaxWidth Optional[int32] }
type ClickArgs struct {
	Point          Optional[Point]
	Element        Optional[int32]
	Button, Action Optional[string]
}
type TypeArgs struct {
	Text              string
	Point             Optional[Point]
	Clear, PressEnter Optional[bool]
}
type ScrollArgs struct {
	Amount     int32
	Point      Optional[Point]
	Horizontal Optional[bool]
}
type MoveArgs struct {
	Point    Point
	Drag     Optional[bool]
	Start    Optional[Point]
	Duration Optional[float64]
}
type ShortcutArgs struct{ Keys string }
type WaitArgs struct{ Seconds Optional[float64] }
type FocusWindowArgs struct {
	Title  Optional[string]
	Handle Optional[uint64]
}
type AppArgs struct {
	Action        Optional[string]
	Name, Args    Optional[string]
	Handle        Optional[uint64]
	Width, Height Optional[int32]
}
type ShellArgs struct {
	Command string
	CWD     Optional[string]
}
type TextArgs struct{ Text string }
type ListProcessesArgs struct {
	Filter, SortBy Optional[string]
	Limit          Optional[int32]
}
type KillProcessArgs struct {
	PID  Optional[int32]
	Name Optional[string]
}
type ReconnectArgs struct{ Force Optional[bool] }
type NotificationArgs struct{ Title, Message Optional[string] }
type PlaySoundArgs struct{ Path, URL Optional[string] }
type URLArgs struct{ URL string }
type FileReadArgs struct {
	Path     string
	Encoding Optional[string]
}
type FileWriteArgs struct {
	Path, Content string
	Encoding      Optional[string]
	Append        Optional[bool]
}
type FileListArgs struct {
	Path       Optional[string]
	ShowHidden Optional[bool]
}
type FileSearchArgs struct {
	Pattern   string
	Path      Optional[string]
	Recursive Optional[bool]
	Limit     Optional[int32]
}
type FileDownloadArgs struct {
	Path      string
	LocalPath Optional[string]
}
type FileUploadArgs struct {
	Path                  string
	DataBase64, LocalPath Optional[string]
}
type RegReadArgs struct{ Key, ValueName string }
type RegWriteArgs struct {
	Key, ValueName, Data string
	RegType              Optional[string]
}
type FilterArgs struct{ Filter Optional[string] }
type NameArgs struct{ Name string }
type TaskCreateArgs struct{ Name, Command, Schedule string }
type PingArgs struct {
	Host  string
	Count Optional[int32]
}
type PortCheckArgs struct {
	Host                  string
	Port                  uint16
	ConnectTimeoutSeconds Optional[float64]
}
type NetConnectionsArgs struct {
	Filter Optional[string]
	Limit  Optional[int32]
}
type EventLogArgs struct {
	LogName Optional[string]
	Count   Optional[int32]
	Level   Optional[string]
}
type OCRArgs struct{ Region Optional[Region] }
type ScreenRecordArgs struct {
	Duration Optional[float64]
	FPS      Optional[int32]
	Region   Optional[Region]
	MaxWidth Optional[int32]
}
type TaskCancelArgs struct{ TaskID contract.TaskID }
type TaskStatusArgs struct {
	TaskID Optional[contract.TaskID]
	List   contract.ListQuery
}
type RunningTasksArgs struct{ List contract.ListQuery }
type RDPRequest struct {
	Name           contract.ToolName
	Endpoint       contract.Endpoint
	Arguments      RDPArguments
	TimeoutSeconds *int32
}

func (EmptyArgs) rdpArguments()             {}
func (SnapshotArgs) rdpArguments()          {}
func (AnnotatedSnapshotArgs) rdpArguments() {}
func (ClickArgs) rdpArguments()             {}
func (TypeArgs) rdpArguments()              {}
func (ScrollArgs) rdpArguments()            {}
func (MoveArgs) rdpArguments()              {}
func (ShortcutArgs) rdpArguments()          {}
func (WaitArgs) rdpArguments()              {}
func (FocusWindowArgs) rdpArguments()       {}
func (AppArgs) rdpArguments()               {}
func (ShellArgs) rdpArguments()             {}
func (TextArgs) rdpArguments()              {}
func (ListProcessesArgs) rdpArguments()     {}
func (KillProcessArgs) rdpArguments()       {}
func (ReconnectArgs) rdpArguments()         {}
func (NotificationArgs) rdpArguments()      {}
func (PlaySoundArgs) rdpArguments()         {}
func (URLArgs) rdpArguments()               {}
func (FileReadArgs) rdpArguments()          {}
func (FileWriteArgs) rdpArguments()         {}
func (FileListArgs) rdpArguments()          {}
func (FileSearchArgs) rdpArguments()        {}
func (FileDownloadArgs) rdpArguments()      {}
func (FileUploadArgs) rdpArguments()        {}
func (RegReadArgs) rdpArguments()           {}
func (RegWriteArgs) rdpArguments()          {}
func (FilterArgs) rdpArguments()            {}
func (NameArgs) rdpArguments()              {}
func (TaskCreateArgs) rdpArguments()        {}
func (PingArgs) rdpArguments()              {}
func (PortCheckArgs) rdpArguments()         {}
func (NetConnectionsArgs) rdpArguments()    {}
func (EventLogArgs) rdpArguments()          {}
func (OCRArgs) rdpArguments()               {}
func (ScreenRecordArgs) rdpArguments()      {}
func (TaskCancelArgs) rdpArguments()        {}
func (TaskStatusArgs) rdpArguments()        {}
func (RunningTasksArgs) rdpArguments()      {}
