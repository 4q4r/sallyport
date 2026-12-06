//go:build !windows

package rdp

import "context"

func regReadTool(context.Context, arguments) (toolResult, error) { return toolResult{}, errWindowsOnly }
func regWriteTool(context.Context, arguments) (toolResult, error) {
	return toolResult{}, errWindowsOnly
}
