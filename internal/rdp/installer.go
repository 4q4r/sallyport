package rdp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// scheduledTaskName is the Windows scheduled-task name the installer owns.
const scheduledTaskName = "WinRdpMCP"

// InstallerOptions configures one explicit local operator action. Installation
// is never implicit startup: W11 invokes it only for an install request.
type InstallerOptions struct {
	BinaryPath string
	ConfigPath string
}

// AgentInstaller registers or removes this binary's scheduled task. The OS
// actions are private fields so tests inject adapters and never touch a real
// task or service.
type AgentInstaller struct {
	binary string
	config string

	create  func(string, commandLine, taskTrigger) error
	remove  func(string) error
	absPath func(string) (string, error)
}

// NewAgentInstaller validates the operator input and returns one installer.
func NewAgentInstaller(opts InstallerOptions) (*AgentInstaller, error) {
	if opts.BinaryPath == "" {
		return nil, errors.New("rdp installer: a binary path is required")
	}
	return &AgentInstaller{
		binary:  opts.BinaryPath,
		config:  opts.ConfigPath,
		create:  createTask,
		remove:  deleteTask,
		absPath: filepath.Abs,
	}, nil
}

// AgentTaskArgs is the one launch grammar of the scheduled-task action: the
// agent process, its explicit transport, then the one configuration file. The
// task action and the process parser are both proven against this list.
func AgentTaskArgs(configPath string) []string {
	return []string{"agent", "-transport", "streamable-http", "-config", configPath}
}

func (i *AgentInstaller) command() (commandLine, error) {
	abs, err := i.absPath(i.binary)
	if err != nil {
		return commandLine{}, fmt.Errorf("rdp installer: resolving the binary path: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return commandLine{}, fmt.Errorf("rdp installer: %w", err)
	}
	if info.IsDir() {
		return commandLine{}, fmt.Errorf("rdp installer: %s is a directory", abs)
	}
	if i.config == "" {
		return commandLine{}, errors.New("rdp installer: a config path is required")
	}
	cfg, err := i.absPath(i.config)
	if err != nil {
		return commandLine{}, fmt.Errorf("rdp installer: resolving the config path: %w", err)
	}
	args := AgentTaskArgs(cfg)
	quoted := make([]string, len(args))
	for n, arg := range args {
		quoted[n] = quoteCommandArg(arg)
	}
	return commandLine{Path: abs, Args: strings.Join(quoted, " ")}, nil
}

// Install creates the scheduled task that starts the binary at boot. It runs
// as the logged-on user, not SYSTEM: a SYSTEM session has no desktop.
func (i *AgentInstaller) Install(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd, err := i.command()
	if err != nil {
		return err
	}
	if err := i.create(scheduledTaskName, cmd, triggerOnStart); err != nil {
		return fmt.Errorf("rdp installer: creating scheduled task %q: %w", scheduledTaskName, err)
	}
	return nil
}

// Uninstall removes the scheduled task.
func (i *AgentInstaller) Uninstall(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := i.remove(scheduledTaskName); err != nil {
		return fmt.Errorf("rdp installer: removing scheduled task %q: %w", scheduledTaskName, err)
	}
	return nil
}

// quoteCommandArg keeps a path with spaces one argument on the task's command
// line. Paths never contain a quote on the platforms the task action accepts.
func quoteCommandArg(arg string) string {
	if arg == "" || !strings.ContainsAny(arg, " \t\"") {
		return arg
	}
	return `"` + arg + `"`
}
