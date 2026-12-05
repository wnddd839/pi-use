// Package gateway translates OpenAI Chat Completions into the official
// Responses API and coordinates account-pool failover/streaming.
package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// TranslateChatCompletionsRequest converts an OpenAI chat.completions JSON
// request into a Responses API JSON request. Chat-only controls are consumed
// or omitted; Responses-compatible controls are preserved.
func TranslateChatCompletionsRequest(body []byte) ([]byte, error) {
	var request map[string]any
	if err := json.Unmarshal(body, &request); err != nil {
		return nil, fmt.Errorf("gateway: chat request is invalid JSON: %w", err)
	}
	if request == nil {
		return nil, errors.New("gateway: chat request must be a JSON object")
	}
	out := make(map[string]any)
	for _, key := range []string{
		"model", "instructions", "parallel_tool_calls", "prompt_cache_key",
		"service_tier", "include", "stream",
	} {
		if value, ok := request[key]; ok {
			out[key] = value
		}
	}
	if reasoning, ok := request["reasoning"]; ok {
		out["reasoning"] = reasoning
	}

	messages, ok := request["messages"].([]any)
	if !ok || len(messages) == 0 {
		return nil, errors.New("gateway: chat request requires a non-empty messages array")
	}
	input := make([]any, 0, len(messages)+2)
	for _, rawMessage := range messages {
		message, ok := rawMessage.(map[string]any)
		if !ok {
			return nil, errors.New("gateway: every chat message must be an object")
		}
		role, _ := message["role"].(string)
		if role == "" {
			return nil, errors.New("gateway: every chat message requires a role")
		}
		if role == "tool" {
			callID := stringFrom(message, "tool_call_id", "call_id")
			if callID == "" {
				return nil, errors.New("gateway: tool message requires tool_call_id")
			}
			output := any(stringifyContent(message["content"]))
			if items, rich := translateToolOutputContent(message["content"]); rich {
				output = items
			}
			input = append(input, map[string]any{
				"type":    "function_call_output",
				"call_id": callID,
				"output":  output,
			})
			continue
		}
		contentItems := translateContent(role, message["content"])
		if len(contentItems) > 0 {
			outRole := role
			if outRole == "system" {
				// SIWC rejects explicit system messages; developer is the supported equivalent.
				outRole = "developer"
			}
			item := map[string]any{
				"type":    "message",
				"role":    outRole,
				"content": contentItems,
			}
			if role == "assistant" {
				item["status"] = "completed"
			}
			if name, ok := message["name"].(string); ok && name != "" {
				item["name"] = name
			}
			input = append(input, item)
		}
		if role == "assistant" {
			if toolCalls, ok := message["tool_calls"].([]any); ok {
				for _, rawCall := range toolCalls {
					call, ok := rawCall.(map[string]any)
					if !ok {
						continue
					}
					function, _ := call["function"].(map[string]any)
					arguments := function["arguments"]
					argumentText, _ := arguments.(string)
					if argumentText == "" && arguments != nil {
						encoded, _ := json.Marshal(arguments)
						argumentText = string(encoded)
					}
					input = append(input, map[string]any{
						"type":      "function_call",
						"call_id":   stringFrom(call, "id", "call_id"),
						"name":      stringFrom(function, "name"),
						"arguments": argumentText,
					})
				}
			}
		}
	}
	if len(input) == 0 {
		return nil, errors.New("gateway: chat messages produced no Responses input")
	}
	out["input"] = input

	if rawTools, ok := request["tools"].([]any); ok {
		tools := make([]any, 0, len(rawTools))
		for _, rawTool := range rawTools {
			tool, ok := rawTool.(map[string]any)
			if !ok {
				continue
			}
			toolType, _ := tool["type"].(string)
			if toolType != "function" {
				tools = append(tools, tool)
				continue
			}
			function, _ := tool["function"].(map[string]any)
			converted := map[string]any{"type": "function"}
			for _, key := range []string{"name", "description", "parameters", "strict"} {
				if value, present := function[key]; present {
					converted[key] = value
				}
			}
			tools = append(tools, converted)
		}
		out["tools"] = tools
	}
	if choice, present := request["tool_choice"]; present {
		out["tool_choice"] = translateToolChoice(choice)
	}
	if effort, ok := request["reasoning_effort"].(string); ok && effort != "" {
		reasoning, _ := out["reasoning"].(map[string]any)
		if reasoning == nil {
			reasoning = make(map[string]any)
		}
		reasoning["effort"] = effort
		out["reasoning"] = reasoning
	}
	if reasoning, ok := out["reasoning"].(map[string]any); ok && reasoning["effort"] != nil && reasoning["summary"] == nil {
		// Without a summary request the upstream streams no reasoning text,
		// leaving chat clients with nothing to show as reasoning_content.
		reasoning["summary"] = "auto"
	}
	if format, present := request["response_format"]; present {
		out["text"] = map[string]any{"format": translateResponseFormat(format)}
	}
	return json.Marshal(out)
}

func stringFrom(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key].(string); ok {
			return value
		}
	}
	return ""
}

func translateContent(role string, content any) []any {
	if content == nil {
		return nil
	}
	textType := "input_text"
	if role == "assistant" {
		textType = "output_text"
	}
	if text, ok := content.(string); ok {
		if text == "" {
			return nil
		}
		if role == "assistant" {
			return []any{map[string]any{"type": textType, "text": text, "annotations": []any{}}}
		}
		return []any{map[string]any{"type": textType, "text": text}}
	}
	parts, ok := content.([]any)
	if !ok {
		return nil
	}
	out := make([]any, 0, len(parts))
	for _, rawPart := range parts {
		part, ok := rawPart.(map[string]any)
		if !ok {
			continue
		}
		partType, _ := part["type"].(string)
		switch partType {
		case "text", "input_text", "output_text":
			text, _ := part["text"].(string)
			if text != "" {
				partOut := map[string]any{"type": textType, "text": text}
				if role == "assistant" && textType == "output_text" {
					partOut["annotations"] = []any{}
				}
				out = append(out, partOut)
			}
		case "image_url":
			if image := translateImagePart(part); image != nil {
				out = append(out, image)
			}
		case "input_image":
			copy := map[string]any{"type": "input_image", "detail": "auto"}
			for _, key := range []string{"image_url", "file_id", "detail"} {
				if value, present := part[key]; present {
					copy[key] = value
				}
			}
			out = append(out, copy)
		case "file":
			if file := translateFilePart(part); file != nil {
				out = append(out, file)
			}
		case "input_file":
			copy := map[string]any{"type": "input_file"}
			for _, key := range []string{"file_data", "filename", "file_id"} {
				if value, present := part[key]; present {
					copy[key] = value
				}
			}
			out = append(out, copy)
		case "refusal":
			if refusal, _ := part["refusal"].(string); refusal != "" {
				out = append(out, map[string]any{"type": "refusal", "refusal": refusal})
			}
		}
	}
	return out
}

// translateImagePart converts a chat image_url part (string or object form,
// including data:image/...;base64 URLs) into a Responses input_image part. The
// detail field is mandatory upstream and defaults to "auto".
func translateImagePart(part map[string]any) map[string]any {
	image := map[string]any{"type": "input_image", "detail": "auto"}
	switch value := part["image_url"].(type) {
	case string:
		image["image_url"] = value
	case map[string]any:
		if url, _ := value["url"].(string); url != "" {
			image["image_url"] = url
		}
		if detail, _ := value["detail"].(string); detail != "" {
			image["detail"] = detail
		}
	}
	if fileID, _ := part["file_id"].(string); fileID != "" {
		image["file_id"] = fileID
	}
	if image["image_url"] != nil || image["file_id"] != nil {
		return image
	}
	return nil
}

// translateFilePart converts a chat file part into a Responses input_file
// part, keeping whichever of file_data/filename/file_id is present.
func translateFilePart(part map[string]any) map[string]any {
	file, _ := part["file"].(map[string]any)
	if file == nil {
		return nil
	}
	out := map[string]any{"type": "input_file"}
	present := false
	for _, key := range []string{"file_data", "filename", "file_id"} {
		if value, ok := file[key]; ok && value != nil && value != "" {
			out[key] = value
			present = true
		}
	}
	if !present {
		return nil
	}
	return out
}

// translateToolOutputContent converts a tool message content array containing
// image or file parts into Responses function_call_output content items.
// Text-only or string content keeps the legacy stringified form.
func translateToolOutputContent(content any) ([]any, bool) {
	parts, ok := content.([]any)
	if !ok {
		return nil, false
	}
	out := make([]any, 0, len(parts))
	rich := false
	for _, rawPart := range parts {
		part, ok := rawPart.(map[string]any)
		if !ok {
			continue
		}
		partType, _ := part["type"].(string)
		switch partType {
		case "text", "input_text", "output_text":
			text, _ := part["text"].(string)
			if text != "" {
				out = append(out, map[string]any{"type": "input_text", "text": text})
			}
		case "image_url", "input_image":
			if image := translateImagePart(part); image != nil {
				rich = true
				out = append(out, image)
			}
		case "file":
			if file := translateFilePart(part); file != nil {
				rich = true
				out = append(out, file)
			}
		case "input_file":
			copy := map[string]any{"type": "input_file"}
			for _, key := range []string{"file_data", "filename", "file_id"} {
				if value, present := part[key]; present {
					copy[key] = value
				}
			}
			rich = true
			out = append(out, copy)
		}
	}
	if !rich {
		return nil, false
	}
	return out, true
}

func stringifyContent(content any) string {
	switch value := content.(type) {
	case nil:
		return ""
	case string:
		return value
	case []any:
		var parts []string
		for _, raw := range value {
			if object, ok := raw.(map[string]any); ok {
				if text, ok := object["text"].(string); ok {
					parts = append(parts, text)
					continue
				}
			}
			encoded, _ := json.Marshal(raw)
			parts = append(parts, string(encoded))
		}
		return strings.Join(parts, "\n")
	default:
		encoded, _ := json.Marshal(value)
		return string(encoded)
	}
}

func translateToolChoice(choice any) any {
	object, ok := choice.(map[string]any)
	if !ok {
		return choice
	}
	if function, ok := object["function"].(map[string]any); ok {
		return map[string]any{"type": "function", "name": function["name"]}
	}
	return object
}

func translateResponseFormat(format any) map[string]any {
	object, ok := format.(map[string]any)
	if !ok {
		return map[string]any{"type": "text"}
	}
	formatType, _ := object["type"].(string)
	switch formatType {
	case "json_schema":
		schemaObject, _ := object["json_schema"].(map[string]any)
		converted := map[string]any{"type": "json_schema"}
		for _, key := range []string{"name", "description", "schema", "strict"} {
			if value, present := schemaObject[key]; present {
				converted[key] = value
			}
		}
		return converted
	case "json_object":
		return map[string]any{"type": "json_object"}
	default:
		return map[string]any{"type": "text"}
	}
}
