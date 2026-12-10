package toolargs

import (
	"encoding/json"
	"reflect"
	"strconv"

	"github.com/4q4r/sallyport/internal/contract"
)

func DecodeRDP(name contract.ToolName, raw []byte, limits contract.Limits) (RDPRequest, error) {
	spec, ok := specifications(limits)[name]
	if !ok || spec.source == "" {
		return RDPRequest{}, argError("name", "unknown rdp capability")
	}
	values, err := strictObject(raw, spec, limits)
	if err != nil {
		return RDPRequest{}, err
	}
	n, err := validateFields(spec, values, limits)
	if err != nil {
		return RDPRequest{}, err
	}
	if spec.source == "GetTaskStatus" && stringValue(n, "task_id") != "" {
		delete(n, "limit")
	}
	v := reflect.New(reflect.TypeOf(spec.args)).Elem()
	fillArguments(v, "", values, n)
	args, ok := v.Interface().(RDPArguments)
	if !ok {
		return RDPRequest{}, argError("arguments", "invalid argument type")
	}
	req := RDPRequest{Name: name, Arguments: args, Endpoint: contract.Endpoint{ConnectionID: contract.ConnectionID(stringValue(n, "connection_id")), LocalTargetRef: contract.LocalTargetRef(stringValue(n, "local_target_ref"))}}
	if _, ok := values["timeout_seconds"]; ok {
		x := int32(intValue(n, "timeout_seconds"))
		req.TimeoutSeconds = &x
	}
	return req, nil
}

func ValidateRDP(req RDPRequest, limits contract.Limits) error {
	spec, ok := specifications(limits)[req.Name]
	if !ok || spec.source == "" {
		return argError("name", "unknown rdp capability")
	}
	if reflect.TypeOf(req.Arguments) != reflect.TypeOf(spec.args) {
		return argError("arguments", "name and argument type mismatch")
	}
	values := map[string]any{}
	var defaultErr error
	walkArguments(reflect.ValueOf(req.Arguments), "", false, true, func(name string, v reflect.Value, optional, present bool) {
		if !present {
			if optional {
				if f, exists := spec.fields[name]; exists && f.def != nil && !matchesDefault(v, f.def) {
					defaultErr = argError(name, "absent field must carry its documented effective default")
				}
			}
			return
		}
		if (name == "cursor" || name == "limit") && v.IsZero() {
			return
		}
		values[name] = rawValue(v)
	})
	if defaultErr != nil {
		return defaultErr
	}
	if req.Endpoint.ConnectionID != "" {
		values["connection_id"] = string(req.Endpoint.ConnectionID)
	}
	if req.Endpoint.LocalTargetRef != "" {
		values["local_target_ref"] = string(req.Endpoint.LocalTargetRef)
	}
	if req.TimeoutSeconds != nil {
		values["timeout_seconds"] = json.Number(strconv.FormatInt(int64(*req.TimeoutSeconds), 10))
	}
	_, err := validateFields(spec, values, limits)
	return err
}

func matchesDefault(v reflect.Value, value any) bool {
	switch v.Kind() {
	case reflect.String:
		want, ok := value.(string)
		return ok && v.String() == want
	case reflect.Bool:
		want, ok := value.(bool)
		return ok && v.Bool() == want
	case reflect.Float64:
		switch want := value.(type) {
		case float64:
			return v.Float() == want
		case json.Number:
			n, err := strconv.ParseFloat(string(want), 64)
			return err == nil && v.Float() == n
		}
	case reflect.Uint16, reflect.Uint32, reflect.Uint64:
		want, ok := value.(json.Number)
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(string(want), 10, 64)
		return err == nil && v.Uint() == n
	case reflect.Int, reflect.Int32, reflect.Int64:
		want, ok := value.(json.Number)
		if !ok {
			return false
		}
		n, err := strconv.ParseInt(string(want), 10, 64)
		return err == nil && v.Int() == n
	}
	return false
}

func fillArguments(v reflect.Value, prefix string, raw, n map[string]any) {
	if v.Kind() == reflect.Struct {
		if p := v.FieldByName("Present"); p.IsValid() {
			keys := map[string]bool{}
			walkArguments(v.FieldByName("Value"), prefix, false, true, func(name string, _ reflect.Value, _, _ bool) { keys[name] = true })
			present := false
			for key := range keys {
				if _, ok := raw[key]; ok {
					present = true
				}
			}
			p.SetBool(present)
			fillArguments(v.FieldByName("Value"), prefix, raw, n)
			return
		}
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			name := wireName(f.Name)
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
			fillArguments(v.Field(i), name, raw, n)
		}
		return
	}
	value, ok := n[prefix]
	if !ok {
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(stringValue(n, prefix))
	case reflect.Bool:
		v.SetBool(boolValue(n, prefix))
	case reflect.Float64:
		x, ok := value.(float64)
		if ok {
			v.SetFloat(x)
		}
	case reflect.Uint16, reflect.Uint64, reflect.Uint32:
		x, ok := value.(json.Number)
		if ok {
			u, err := strconv.ParseUint(x.String(), 10, 64)
			if err == nil {
				v.SetUint(u)
			}
		}
	default:
		v.SetInt(intValue(n, prefix))
	}
}
