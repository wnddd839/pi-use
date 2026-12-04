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
func SanitizeResponsesPayload(body []byte) ([]byte, error) {
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	if payload == nil {
		return nil, errors.New("upstream: Responses payload must be a JSON object")
	}
	SanitizeResponsesMap(payload)
	return json.Marshal(payload)
}

// SanitizeResponsesMap mutates payload with the same rules as
// SanitizeResponsesPayload. It preserves every field not explicitly forbidden.
func SanitizeResponsesMap(payload map[string]any) {
	payload["stream"] = true
	payload["store"] = false
	for _, field := range unsupportedSIWCFields {
		delete(payload, field)
	}
	input, ok := payload["input"].([]any)
	if !ok {
		return
	}
	filtered := input[:0]
	for _, item := range input {
		if object, ok := item.(map[string]any); ok {
			if itemType, _ := object["type"].(string); itemType == "configuration_update" {
				continue
			}
		}
		filtered = append(filtered, item)
	}
	for i := len(filtered); i < len(input); i++ {
		input[i] = nil
	}
	payload["input"] = filtered
}
