package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

func decodeJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTranslateChatCompletionsRequestComprehensive(t *testing.T) {
	input := []byte(`{
		"model":"gpt-5","messages":[
			{"role":"system","content":"be terse"},
			{"role":"user","content":[{"type":"text","text":"describe"},{"type":"image_url","image_url":{"url":"https://example.com/image.png","detail":"high"}}]},
			{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"q\":\"x\"}"}}]},
			{"role":"tool","tool_call_id":"call_1","content":[{"type":"text","text":"result"}]}
		],
		"tools":[{"type":"function","function":{"name":"lookup","description":"search","parameters":{"type":"object"},"strict":true}}],
		"tool_choice":{"type":"function","function":{"name":"lookup"}},
		"reasoning_effort":"high",
		"response_format":{"type":"json_schema","json_schema":{"name":"answer","schema":{"type":"object"},"strict":true}},
		"prompt_cache_key":"session-1","parallel_tool_calls":false,
		"temperature":0.5,"max_tokens":100
	}`)
	translated, err := TranslateChatCompletionsRequest(input)
	if err != nil {
		t.Fatal(err)
	}
	payload := decodeJSON(t, translated)
	if payload["model"] != "gpt-5" || payload["prompt_cache_key"] != "session-1" || payload["parallel_tool_calls"] != false {
		t.Fatalf("compatible fields not preserved: %+v", payload)
	}
	if _, present := payload["temperature"]; present {
		t.Fatal("chat-only temperature leaked into Responses payload")
	}
	items := payload["input"].([]any)
	if len(items) != 4 {
		t.Fatalf("input item count = %d, want 4: %+v", len(items), items)
	}
	system := items[0].(map[string]any)
	if system["role"] != "developer" || system["content"].([]any)[0].(map[string]any)["type"] != "input_text" {
		t.Fatalf("system message conversion wrong: %+v", system)
	}
	user := items[1].(map[string]any)
	parts := user["content"].([]any)
	if len(parts) != 2 || parts[1].(map[string]any)["type"] != "input_image" || parts[1].(map[string]any)["image_url"] != "https://example.com/image.png" {
		t.Fatalf("multimodal conversion wrong: %+v", parts)
	}
	call := items[2].(map[string]any)
	if call["type"] != "function_call" || call["call_id"] != "call_1" || call["name"] != "lookup" {
		t.Fatalf("assistant tool call conversion wrong: %+v", call)
	}
	output := items[3].(map[string]any)
	if output["type"] != "function_call_output" || output["output"] != "result" {
		t.Fatalf("tool output conversion wrong: %+v", output)
	}
	tool := payload["tools"].([]any)[0].(map[string]any)
	if tool["type"] != "function" || tool["name"] != "lookup" || tool["strict"] != true {
		t.Fatalf("tool conversion wrong: %+v", tool)
	}
	choice := payload["tool_choice"].(map[string]any)
	if choice["type"] != "function" || choice["name"] != "lookup" {
		t.Fatalf("tool choice conversion wrong: %+v", choice)
	}
	if payload["reasoning"].(map[string]any)["effort"] != "high" {
		t.Fatalf("reasoning effort missing: %+v", payload)
	}
	format := payload["text"].(map[string]any)["format"].(map[string]any)
	if format["type"] != "json_schema" || format["name"] != "answer" || format["strict"] != true {
		t.Fatalf("response format conversion wrong: %+v", format)
	}
}

func TestResponseObjectToChatCompletion(t *testing.T) {
	response := map[string]any{
		"id": "resp_abc", "created_at": float64(12345), "model": "gpt-5", "status": "completed",
		"output": []any{
			map[string]any{"type": "reasoning", "summary": []any{map[string]any{"type": "summary_text", "text": "thinking"}}},
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": "answer"}}},
			map[string]any{"type": "function_call", "call_id": "call_1", "name": "lookup", "arguments": `{"q":"x"}`},
		},
		"usage": map[string]any{"input_tokens": float64(7), "output_tokens": float64(3), "total_tokens": float64(10)},
	}
	chat := ResponseObjectToChatCompletion(response)
	if chat["object"] != "chat.completion" || chat["id"] != "chatcmpl-abc" || chat["created"] != int64(12345) {
		t.Fatalf("chat envelope wrong: %+v", chat)
	}
	choice := chat["choices"].([]any)[0].(map[string]any)
	message := choice["message"].(map[string]any)
	if message["content"] != "answer" || message["reasoning_content"] != "thinking" {
		t.Fatalf("message conversion wrong: %+v", message)
	}
	if choice["finish_reason"] != "tool_calls" {
		t.Fatalf("finish reason = %v", choice["finish_reason"])
	}
	toolCall := message["tool_calls"].([]any)[0].(map[string]any)
	if toolCall["id"] != "call_1" || toolCall["function"].(map[string]any)["arguments"] != `{"q":"x"}` {
		t.Fatalf("tool call conversion wrong: %+v", toolCall)
	}
	usage := chat["usage"].(map[string]any)
	if usage["prompt_tokens"] != int64(7) || usage["completion_tokens"] != int64(3) || usage["total_tokens"] != int64(10) {
		t.Fatalf("usage conversion wrong: %+v", usage)
	}
	if strings.Contains(strings.ToLower(string(mustJSON(t, chat))), "resp_abc") {
		t.Fatal("chat response leaked upstream response ID")
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
