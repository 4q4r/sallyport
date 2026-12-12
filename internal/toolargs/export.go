package toolargs

import (
	"slices"

	"github.com/4q4r/sallyport/internal/contract"
)

// Names returns every registered tool name in sorted order. The MCP adapter
// uses it to build its immutable registry; it adds no naming rules of its own.
func Names(limits contract.Limits) []contract.ToolName {
	specs := specifications(limits)
	names := make([]contract.ToolName, 0, len(specs))
	for name := range specs {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Schema returns the closed input object schema for one registered tool. The
// returned map is freshly built by the registry and belongs to the caller.
func Schema(name contract.ToolName, limits contract.Limits) (map[string]any, error) {
	return schemaFor(name, limits)
}

// DecodeFields strictly decodes and normalizes one tool's raw JSON arguments
// with the same boundary the typed decoders use: duplicate/unknown/null
// rejection, documented defaults and cross-field selectors. It performs no
// backend call and applies no policy of its own.
func DecodeFields(name contract.ToolName, raw []byte, limits contract.Limits) (map[string]any, error) {
	spec, ok := specifications(limits)[name]
	if !ok {
		return nil, argError("name", "unknown tool")
	}
	values, err := strictObject(raw, spec, limits)
	if err != nil {
		return nil, err
	}
	return validateFields(spec, values, limits)
}
