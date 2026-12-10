package rdp

// Main runs the retained RDP controller, agent or standalone server entrypoint
// and reports its outcome as a process exit status. It is a thin wrapper around
// run: a failure is logged through the package logger and exits with status 1,
// while success and pflag's clean --help path exit with status 0.
func Main(argv []string) int {
	if err := run(argv); err != nil {
		logf("%v", err)
		return 1
	}
	return 0
}
