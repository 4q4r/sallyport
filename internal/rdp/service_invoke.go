package rdp

import (
	"context"
	"errors"
	"fmt"
	"image"
	"reflect"
	"strings"
	"time"

	json "encoding/json/v2"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// typedArguments flattens one validated typed request into the flat argument
// map the retained engine handlers consume. The naming rules are the same ones
// toolargs uses, so direct Go callers and the wire decoder agree.
func typedArguments(req toolargs.RDPRequest) (arguments, error) {
	if req.Arguments == nil {
		return arguments{}, nil
	}
	out := arguments{}
	v := reflect.ValueOf(req.Arguments)
	if v.Kind() != reflect.Struct {
		return nil, errors.New("rdp: typed arguments are not a struct")
	}
	walkTyped(out, v, "")
	if req.TimeoutSeconds != nil {
		out["timeout_seconds"] = int64(*req.TimeoutSeconds)
	}
	return out, nil
}

func walkTyped(out arguments, v reflect.Value, prefix string) {
	if v.Kind() != reflect.Struct {
		if prefix != "" {
			out[prefix] = typedValue(v)
		}
		return
	}
	if p := v.FieldByName("Present"); p.IsValid() {
		if !p.Bool() {
			return
		}
		walkTyped(out, v.FieldByName("Value"), prefix)
		return
	}
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f := t.Field(i)
		name := typedWireName(f.Name)
		switch f.Name {
		case "Point", "Region", "List":
			name = ""
		case "Start":
			name = "start"
		}
		if prefix != "" && name != "" {
			name = prefix + "_" + name
		} else if name == "" {
			name = prefix
		}
		walkTyped(out, v.Field(i), name)
	}
}

func typedWireName(s string) string {
	var b strings.Builder
	for i, c := range s {
		if c >= 'A' && c <= 'Z' {
			if i > 0 && (s[i-1] >= 'a' && s[i-1] <= 'z' || i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z') {
				b.WriteByte('_')
			}
			c += 'a' - 'A'
		}
		b.WriteRune(c)
	}
	return b.String()
}

func typedValue(v reflect.Value) any {
	switch v.Kind() {
	case reflect.String:
		return v.String()
	case reflect.Bool:
		return v.Bool()
	case reflect.Float32, reflect.Float64:
		return v.Float()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint()
	default:
		return v.Interface()
	}
}

// invokeTaskCapability adapts the three task tools that are part of the 45-name
// surface onto the scoped TaskStatus / RunningTasks / CancelTask methods.
func (s *Service) invokeTaskCapability(ctx context.Context, call contract.Call, req toolargs.RDPRequest) (contract.RDPReply, error) {
	switch args := req.Arguments.(type) {
	case toolargs.TaskCancelArgs:
		receipt, err := s.CancelTask(ctx, call, args.TaskID)
		if err != nil {
			return contract.RDPReply{}, err
		}
		text := fmt.Sprintf("Task %s is %s.", receipt.Reference, receipt.State)
		return inlineText(text), nil
	case toolargs.TaskStatusArgs:
		page, err := s.TaskStatus(ctx, call.Owner, contract.TaskQuery{
			TaskID:   args.TaskID.Value,
			Endpoint: req.Endpoint,
			List:     args.List,
		})
		if err != nil {
			return contract.RDPReply{}, err
		}
		return taskPageReply(page), nil
	case toolargs.RunningTasksArgs:
		page, err := s.RunningTasks(ctx, call.Owner, req.Endpoint, args.List)
		if err != nil {
			return contract.RDPReply{}, err
		}
		return taskPageReply(page), nil
	default:
		return contract.RDPReply{}, fmt.Errorf("rdp: unexpected task arguments %T", req.Arguments)
	}
}

func inlineText(text string) contract.RDPReply {
	return contract.RDPReply{Inline: []contract.InlineBlock{{Kind: contract.BlockKind("text"), Text: boundInlineText(text), MIME: "text/plain"}}}
}

func taskPageReply(page contract.TaskPage) contract.RDPReply {
	payload, err := json.Marshal(page)
	if err != nil {
		return inlineText(fmt.Sprintf("task page: %d item(s)", len(page.Items)))
	}
	return inlineText(string(payload))
}

// localDesktop routes the controller-local desktop tools for one remote
// endpoint. It never touches a package global; the element store belongs to
// this endpoint and the session lock guards its own connection.
func (ep *endpoint) localDesktop(ctx context.Context, gate effectCheck, name string, args arguments) (toolResult, error) {
	sess := ep.session
	if sess == nil {
		return toolResult{}, fmt.Errorf("%s needs a remote RDP session", name)
	}
	proxy := ep.proxy
	switch name {
	case "Snapshot":
		return sess.snapshot(ctx, args, proxy)
	case "Wait":
		return waitTool(ctx, args)
	case "ReconnectSession":
		result, err := sess.reconnect(ctx, gate, connectionInfo(ep), args.boolOr("force", false))
		if err == nil {
			ep.elements.reset()
		}
		return result, err
	case "Click":
		at, err := clickTarget(args, func(index int) (image.Point, error) {
			if proxy == nil {
				return image.Point{}, fmt.Errorf("clicking an element needs the in-session agent, which is disabled; use x and y")
			}
			conn, err := proxy.connection(ctx)
			if err != nil {
				return image.Point{}, err
			}
			return conn.elementCenter(ctx, index)
		})
		if err != nil {
			return toolResult{}, err
		}
		return sess.withInput(ctx, func(in *desktopInput) (toolResult, error) { return in.click(at, args) })
	}
	return sess.withInput(ctx, func(in *desktopInput) (toolResult, error) {
		switch name {
		case "Type":
			return in.typeText(ctx, args)
		case "Move":
			return in.move(ctx, args)
		case "Scroll":
			return in.scroll(args)
		case "Shortcut":
			return in.shortcut(args)
		}
		return toolResult{}, fmt.Errorf("no local handler for %s", name)
	})
}

func firstText(blocks []contentBlock) string {
	for _, b := range blocks {
		if b.Type == "text" {
			return b.Text
		}
	}
	return ""
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
