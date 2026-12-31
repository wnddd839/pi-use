package upstream

import (
	"encoding/json"
	"errors"
)

var unsupportedSIWCFields = []string{
	"background",
	"conversation",
	"max_output_tokens",
	"max_tool_calls",
	"metadata",
	"moderation",
	"multi_agent",
	"previous_response_id",
	"prompt",
	"prompt_cache_options",
	"prompt_cache_retention",
	"safety_identifier",
	"temperature",
	"top_logprobs",
	"top_p",
	"truncation",
	"user",
}

// SanitizeResponsesPayload applies the mandatory Sign-in-with-ChatGPT payload
// rules: streaming is always enabled, persistence is disabled, unsupported
// fields are removed, string input is converted into a message array, system
// roles are rewritten to developer, unsupported hosted tools are dropped, and
// configuration_update / tool_search input items are stripped.
//
// Values that are not touched are kept as json.RawMessage. This is deliberate:
// decoding an entire payload into map[string]any round-trips every number
// through float64 and corrupts large 64-bit integer literals.
func SanitizeResponsesPayload(body []byte) ([]byte, error) {
	sanitized, _, err := SanitizeResponsesPayloadReport(body)
	return sanitized, err
}

// SanitizeReport lists what sanitization removed from one payload.
type SanitizeReport struct {
	StrippedFields []string
	DroppedTools   []string
}

func (r *SanitizeReport) dropTool(toolType string) {
	if r != nil {
		r.DroppedTools = append(r.DroppedTools, toolType)
	}
}

// SanitizeResponsesPayloadReport is SanitizeResponsesPayload plus a report of
// the removed fields and dropped tool types, for the request journal.
func SanitizeResponsesPayloadReport(body []byte) ([]byte, SanitizeReport, error) {
	return SanitizeResponsesPayloadWithCacheKey(body, "")
}

// SanitizeResponsesPayloadWithCacheKey supplies a fallback routing hint without
// replacing a nonempty client-provided prompt_cache_key.
func SanitizeResponsesPayloadWithCacheKey(body []byte, cacheKey string) ([]byte, SanitizeReport, error) {
	var report SanitizeReport
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, report, err
	}
	if payload == nil {
		return nil, report, errors.New("upstream: Responses payload must be a JSON object")
	}
	if raw := payload["prompt_cache_key"]; cacheKey != "" && (raw == nil || string(raw) == `""` || string(raw) == "null") {
		payload["prompt_cache_key"], _ = json.Marshal(cacheKey)
	}
	for _, field := range unsupportedSIWCFields {
		if _, present := payload[field]; present {
			report.StrippedFields = append(report.StrippedFields, field)
			delete(payload, field)
		}
	}
	payload["stream"] = json.RawMessage("true")
	payload["store"] = json.RawMessage("false")
	if rawTools, present := payload["tools"]; present {
		tools, ok, err := sanitizeToolList(rawTools, &report)
		if err != nil {
			return nil, report, err
		}
		if ok {
			payload["tools"] = tools
		}
	}
	if rawChoice, present := payload["tool_choice"]; present && !supportedToolChoice(rawChoice) {
		payload["tool_choice"] = json.RawMessage(`"auto"`)
	}
	if rawInput, present := payload["input"]; present {
		filtered, ok, err := sanitizeInputItems(rawInput, &report)
		if err != nil {
			return nil, report, err
		}
		if ok {
			payload["input"] = filtered
		}
	}
	out, err := json.Marshal(payload)
	return out, report, err
}

// SetPromptCacheKey sets or replaces prompt_cache_key on a Responses payload
// without decoding arbitrary numbers through float64.
func SetPromptCacheKey(body []byte, cacheKey string) ([]byte, error) {
	if cacheKey == "" {
		return body, nil
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	if payload == nil {
		return nil, errors.New("upstream: Responses payload must be a JSON object")
	}
	encodedKey, err := json.Marshal(cacheKey)
	if err != nil {
		return nil, err
	}
	payload["prompt_cache_key"] = encodedKey
	return json.Marshal(payload)
}

func sanitizeInputItems(raw json.RawMessage, report *SanitizeReport) (json.RawMessage, bool, error) {
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		// The Responses API permits bare string input, but the SIWC route
		// requires an explicit message array.
		content, cerr := json.Marshal(text)
		if cerr != nil {
			return nil, false, cerr
		}
		item := []byte(`[{"role":"user","content":` + string(content) + `}]`)
		return json.RawMessage(item), true, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		// Non-array non-string input is not an item list and therefore has
		// nothing to filter.
		return nil, false, nil
	}
	filtered := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		var probe struct {
			Type string `json:"type"`
			Role string `json:"role"`
		}
		if err := json.Unmarshal(item, &probe); err != nil {
			filtered = append(filtered, item)
			continue
		}
		if probe.Type == "configuration_update" || probe.Type == "tool_search_call" || probe.Type == "tool_search_output" {
			continue
		}
		if probe.Type == "additional_tools" {
			rewritten, err := sanitizeAdditionalTools(item, report)
			if err != nil {
				return nil, false, err
			}
			filtered = append(filtered, rewritten)
			continue
		}
		isMessage := probe.Type == "message" || (probe.Type == "" && probe.Role != "")
		if isMessage && probe.Role == "system" {
			rewritten, err := rewriteItemRole(item)
			if err != nil {
				return nil, false, err
			}
			filtered = append(filtered, rewritten)
			continue
		}
		filtered = append(filtered, item)
	}
	out, err := json.Marshal(filtered)
	if err != nil {
		return nil, false, err
	}
	return json.RawMessage(out), true, nil
}

// sanitizeToolList keeps only the tool types SIWC accepts (developer-defined
// function/custom tools, namespaces, and web_search). Hosted tools such as
// tool_search or image_generation are rejected upstream, so they are dropped,
// and defer_loading is cleared so tools that relied on tool_search to load
// are declared directly instead of becoming unreachable.
func sanitizeToolList(raw json.RawMessage, report *SanitizeReport) (json.RawMessage, bool, error) {
	var tools []json.RawMessage
	if err := json.Unmarshal(raw, &tools); err != nil {
		return nil, false, nil
	}
	kept := make([]json.RawMessage, 0, len(tools))
	for _, tool := range tools {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(tool, &fields); err != nil {
			continue
		}
		var toolType string
		_ = json.Unmarshal(fields["type"], &toolType)
		switch toolType {
		case "function", "custom":
			delete(fields, "defer_loading")
		case "namespace":
			delete(fields, "defer_loading")
			if nested, present := fields["tools"]; present {
				cleaned, ok, err := sanitizeToolList(nested, report)
				if err != nil {
					return nil, false, err
				}
				if ok {
					fields["tools"] = cleaned
				}
			}
		case "web_search":
		case "web_search_preview", "web_search_preview_2025_03_11":
			fields["type"] = json.RawMessage(`"web_search"`)
		default:
			report.dropTool(toolType)
			continue
		}
		out, err := json.Marshal(fields)
		if err != nil {
			return nil, false, err
		}
		kept = append(kept, out)
	}
	out, err := json.Marshal(kept)
	if err != nil {
		return nil, false, err
	}
	return json.RawMessage(out), true, nil
}

func sanitizeAdditionalTools(item json.RawMessage, report *SanitizeReport) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(item, &fields); err != nil {
		return item, nil
	}
	rawTools, present := fields["tools"]
	if !present {
		return item, nil
	}
	cleaned, ok, err := sanitizeToolList(rawTools, report)
	if err != nil || !ok {
		return item, err
	}
	fields["tools"] = cleaned
	return json.Marshal(fields)
}

// supportedToolChoice reports whether tool_choice can be forwarded as-is. An
// object choice that forces a dropped hosted tool falls back to "auto".
func supportedToolChoice(raw json.RawMessage) bool {
	var choice struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &choice); err != nil {
		return true
	}
	switch choice.Type {
	case "function", "custom", "allowed_tools", "web_search":
		return true
	default:
		return false
	}
}

func rewriteItemRole(item json.RawMessage) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(item, &fields); err != nil {
		return nil, err
	}
	fields["role"] = json.RawMessage(`"developer"`)
	out, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}
