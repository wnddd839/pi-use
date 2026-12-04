package gateway

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type extractedToolCall struct {
	Index     int
	ID        string
	Name      string
	Arguments string
}

type extractedResponse struct {
	Text      string
	Reasoning string
	Refusal   string
	ToolCalls []extractedToolCall
}

func extractResponseOutput(response map[string]any) extractedResponse {
	var out extractedResponse
	output, _ := response["output"].([]any)
	toolIndex := 0
	for _, rawItem := range output {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		itemType, _ := item["type"].(string)
		switch itemType {
		case "message":
			content, _ := item["content"].([]any)
			for _, rawPart := range content {
				part, ok := rawPart.(map[string]any)
				if !ok {
					continue
				}
				partType, _ := part["type"].(string)
				switch partType {
				case "output_text", "text":
					if text, ok := part["text"].(string); ok {
						out.Text += text
					}
				case "reasoning_text", "summary_text":
					if text, ok := part["text"].(string); ok {
						out.Reasoning += text
					}
				case "refusal":
					if text, ok := part["refusal"].(string); ok {
						out.Refusal += text
					} else if text, ok := part["text"].(string); ok {
						out.Refusal += text
					}
				}
			}
		case "reasoning":
			out.Reasoning += extractReasoningText(item)
		case "function_call":
			id := stringFrom(item, "call_id", "id")
			out.ToolCalls = append(out.ToolCalls, extractedToolCall{
				Index:     toolIndex,
				ID:        id,
				Name:      stringFrom(item, "name"),
				Arguments: stringFrom(item, "arguments"),
			})
			toolIndex++
		}
	}
	return out
}

func extractReasoningText(item map[string]any) string {
	var parts []string
	for _, key := range []string{"summary", "content"} {
		array, _ := item[key].([]any)
		for _, raw := range array {
			object, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if text, ok := object["text"].(string); ok && text != "" {
				parts = append(parts, text)
			}
		}
	}
	if text, ok := item["text"].(string); ok && text != "" {
		parts = append(parts, text)
	}
	return strings.Join(parts, "\n")
}

func chatFinishReason(response map[string]any, hasTools bool) string {
	finishReason := "stop"
	if hasTools {
		finishReason = "tool_calls"
	}
	if status, _ := response["status"].(string); status == "incomplete" {
		if details, ok := response["incomplete_details"].(map[string]any); ok {
			switch reason, _ := details["reason"].(string); reason {
			case "content_filter":
				return "content_filter"
			case "max_output_tokens", "length":
				return "length"
			}
		} else {
			return "length"
		}
	}
	return finishReason
}

// ResponseObjectToChatCompletion converts a final Responses API object into a
// standard non-streaming chat.completion object.
func ResponseObjectToChatCompletion(response map[string]any) map[string]any {
	extracted := extractResponseOutput(response)
	message := map[string]any{"role": "assistant"}
	if extracted.Text != "" || len(extracted.ToolCalls) == 0 {
		message["content"] = extracted.Text
	} else {
		message["content"] = nil
	}
	if extracted.Reasoning != "" {
		message["reasoning_content"] = extracted.Reasoning
	}
	if extracted.Refusal != "" {
		message["refusal"] = extracted.Refusal
	}
	if len(extracted.ToolCalls) > 0 {
		toolCalls := make([]any, 0, len(extracted.ToolCalls))
		for _, call := range extracted.ToolCalls {
			toolCalls = append(toolCalls, map[string]any{
				"index": call.Index,
				"id":    call.ID,
				"type":  "function",
				"function": map[string]any{
					"name":      call.Name,
					"arguments": call.Arguments,
				},
			})
		}
		message["tool_calls"] = toolCalls
	}
	finishReason := chatFinishReason(response, len(extracted.ToolCalls) > 0)
	id, _ := response["id"].(string)
	if id == "" {
		id = fmt.Sprintf("chatcmpl-%d", time.Now().UnixNano())
	} else if !strings.HasPrefix(id, "chatcmpl-") {
		id = "chatcmpl-" + strings.TrimPrefix(id, "resp_")
	}
	created := time.Now().Unix()
	if value, ok := response["created"].(float64); ok && value > 0 {
		created = int64(value)
	} else if value, ok := response["created_at"].(float64); ok && value > 0 {
		created = int64(value)
	}
	chat := map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": created,
		"model":   response["model"],
		"choices": []any{map[string]any{
			"index":         0,
			"message":       message,
			"finish_reason": finishReason,
		}},
	}
	if usage := ConvertResponsesUsage(response); usage != nil {
		chat["usage"] = usage
	}
	return chat
}

// ConvertResponsesUsage maps Responses usage names to Chat Completions names.
func ConvertResponsesUsage(response map[string]any) map[string]any {
	usage, ok := response["usage"].(map[string]any)
	if !ok {
		return nil
	}
	input := int64FromAny(usage["input_tokens"])
	output := int64FromAny(usage["output_tokens"])
	total := int64FromAny(usage["total_tokens"])
	if total == 0 {
		total = input + output
	}
	out := map[string]any{
		"prompt_tokens":     input,
		"completion_tokens": output,
		"total_tokens":      total,
	}
	if details, ok := usage["input_tokens_details"].(map[string]any); ok {
		out["prompt_tokens_details"] = details
	}
	if details, ok := usage["output_tokens_details"].(map[string]any); ok {
		out["completion_tokens_details"] = details
	}
	return out
}

func int64FromAny(value any) int64 {
	switch typed := value.(type) {
	case float64:
		return int64(typed)
	case int64:
		return typed
	case int:
		return int64(typed)
	case json.Number:
		n, _ := typed.Int64()
		return n
	default:
		return 0
	}
}
