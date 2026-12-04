package upstream

import (
	"encoding/json"
	"errors"
)

var unsupportedSIWCFields = []string{
	"prompt_cache_retention",
	"prompt_cache_options",
	"max_output_tokens",
	"temperature",
}

// SanitizeResponsesPayload applies the mandatory Sign-in-with-ChatGPT payload
// rules: streaming is always enabled, persistence is disabled, unsupported
// fields are removed, and configuration_update input items are stripped.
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
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		// The Responses API permits string input. Non-array input is not an
		// item list and therefore has nothing to filter.
		return nil, false, nil
	}
	filtered := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		var typeProbe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(item, &typeProbe); err == nil && typeProbe.Type == "configuration_update" {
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
