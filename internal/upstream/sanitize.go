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
// roles are rewritten to developer, and configuration_update input items are
// stripped.
//
// Values that are not touched are kept as json.RawMessage. This is deliberate:
// decoding an entire payload into map[string]any round-trips every number
// through float64 and corrupts large 64-bit integer literals.
func SanitizeResponsesPayload(body []byte) ([]byte, error) {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	if payload == nil {
		return nil, errors.New("upstream: Responses payload must be a JSON object")
	}
	for _, field := range unsupportedSIWCFields {
		delete(payload, field)
	}
	payload["stream"] = json.RawMessage("true")
	payload["store"] = json.RawMessage("false")
	if rawInput, present := payload["input"]; present {
		filtered, ok, err := sanitizeInputItems(rawInput)
		if err != nil {
			return nil, err
		}
		if ok {
			payload["input"] = filtered
		}
	}
	return json.Marshal(payload)
}

func sanitizeInputItems(raw json.RawMessage) (json.RawMessage, bool, error) {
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
		if probe.Type == "configuration_update" {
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
