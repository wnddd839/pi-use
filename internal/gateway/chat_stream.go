package gateway

import (
	"encoding/json"
	"strings"
	"time"

	"pi-codex/internal/upstream"
)

type streamToolState struct {
	Index      int
	ItemID     string
	ID         string
	Name       string
	ArgsSent   int
	Announced  bool
	Arguments  string
	OutputSeen bool
}

// ChatStreamTranslator incrementally converts Responses API SSE events into
// OpenAI chat.completion.chunk JSON payloads. The returned byte slices are JSON
// objects only; the caller writes the surrounding "data: ...\n\n" framing.
type ChatStreamTranslator struct {
	id              string
	includeUsage    bool
	model           string
	created         int64
	roleSent        bool
	textSeen        bool
	reasoningSeen   bool
	refusalSeen     bool
	toolsByOutput   map[int]*streamToolState
	toolsByItemID   map[string]*streamToolState
	orderedTools    []*streamToolState
	nextToolIndex   int
	terminalHandled bool
}

// NewChatStreamTranslator constructs a stateful translator for one upstream stream.
func NewChatStreamTranslator(includeUsage bool) *ChatStreamTranslator {
	return &ChatStreamTranslator{
		includeUsage:  includeUsage,
		created:       time.Now().Unix(),
		toolsByOutput: make(map[int]*streamToolState),
		toolsByItemID: make(map[string]*streamToolState),
	}
}

// Handle consumes one upstream SSE event and returns zero or more chat chunks.
func (t *ChatStreamTranslator) Handle(event upstream.SSEEvent) ([][]byte, error) {
	if len(strings.TrimSpace(event.Data)) == 0 {
		return nil, nil
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(event.Data), &data); err != nil {
		return nil, err
	}
	eventType := event.Name
	if eventType == "" {
		eventType, _ = data["type"].(string)
	}
	var chunks [][]byte
	if response, ok := data["response"].(map[string]any); ok {
		t.adoptResponseMetadata(response)
	}
	switch {
	case eventType == "response.created":
		chunks = t.appendRoleChunk(chunks)
	case eventType == "response.output_text.delta":
		if delta, ok := data["delta"].(string); ok && delta != "" {
			t.textSeen = true
			chunks = t.appendRoleChunk(chunks)
			chunks = append(chunks, t.chunk(map[string]any{"content": delta}, nil, nil))
		}
	case eventType == "response.refusal.delta" || eventType == "response.output_refusal.delta":
		if delta, ok := data["delta"].(string); ok && delta != "" {
			t.refusalSeen = true
			chunks = t.appendRoleChunk(chunks)
			chunks = append(chunks, t.chunk(map[string]any{"refusal": delta}, nil, nil))
		}
	case strings.HasPrefix(eventType, "response.reasoning") && strings.HasSuffix(eventType, ".delta"):
		if delta, ok := data["delta"].(string); ok && delta != "" {
			t.reasoningSeen = true
			chunks = t.appendRoleChunk(chunks)
			chunks = append(chunks, t.chunk(map[string]any{"reasoning_content": delta}, nil, nil))
		}
	case eventType == "response.output_item.added":
		if item, ok := data["item"].(map[string]any); ok {
			if itemType, _ := item["type"].(string); itemType == "function_call" {
				state := t.toolFor(data, item)
				if !state.Announced {
					state.Announced = true
					chunks = t.appendRoleChunk(chunks)
					chunks = append(chunks, t.chunk(map[string]any{"tool_calls": []any{toolDelta(state, "")}}, nil, nil))
				}
			}
		}
	case eventType == "response.function_call_arguments.delta":
		state := t.toolFor(data, nil)
		if delta, ok := data["delta"].(string); ok && delta != "" {
			state.ArgsSent += len(delta)
			chunks = t.appendRoleChunk(chunks)
			if !state.Announced {
				state.Announced = true
				chunks = append(chunks, t.chunk(map[string]any{"tool_calls": []any{toolDelta(state, "")}}, nil, nil))
			}
			chunks = append(chunks, t.chunk(map[string]any{"tool_calls": []any{toolArgumentsDelta(state, delta)}}, nil, nil))
		}
	case eventType == "response.function_call_arguments.done":
		state := t.toolFor(data, nil)
		if arguments, ok := data["arguments"].(string); ok {
			state.Arguments = arguments
			if len(arguments) > state.ArgsSent {
				delta := arguments[state.ArgsSent:]
				state.ArgsSent = len(arguments)
				chunks = t.appendRoleChunk(chunks)
				if !state.Announced {
					state.Announced = true
					chunks = append(chunks, t.chunk(map[string]any{"tool_calls": []any{toolDelta(state, "")}}, nil, nil))
				}
				chunks = append(chunks, t.chunk(map[string]any{"tool_calls": []any{toolArgumentsDelta(state, delta)}}, nil, nil))
			}
		}
	case eventType == "response.output_item.done":
		if item, ok := data["item"].(map[string]any); ok {
			if itemType, _ := item["type"].(string); itemType == "function_call" {
				state := t.toolFor(data, item)
				arguments := stringFrom(item, "arguments")
				if arguments != "" && len(arguments) > state.ArgsSent {
					delta := arguments[state.ArgsSent:]
					state.ArgsSent = len(arguments)
					chunks = t.appendRoleChunk(chunks)
					if !state.Announced {
						state.Announced = true
						chunks = append(chunks, t.chunk(map[string]any{"tool_calls": []any{toolDelta(state, "")}}, nil, nil))
					}
					chunks = append(chunks, t.chunk(map[string]any{"tool_calls": []any{toolArgumentsDelta(state, delta)}}, nil, nil))
				}
			}
		}
	case eventType == "response.completed" || eventType == "response.incomplete":
		chunks = append(chunks, t.finishChunks(data)...)
		t.terminalHandled = true
	case eventType == "response.failed":
		t.terminalHandled = true
	}
	return chunks, nil
}

func (t *ChatStreamTranslator) adoptResponseMetadata(response map[string]any) {
	if id, ok := response["id"].(string); ok && id != "" && t.id == "" {
		if strings.HasPrefix(id, "chatcmpl-") {
			t.id = id
		} else {
			t.id = "chatcmpl-" + strings.TrimPrefix(id, "resp_")
		}
	}
	if model, ok := response["model"].(string); ok && model != "" {
		t.model = model
	}
	if created := int64FromAny(response["created"]); created > 0 {
		t.created = created
	} else if created := int64FromAny(response["created_at"]); created > 0 {
		t.created = created
	}
}

func (t *ChatStreamTranslator) appendRoleChunk(chunks [][]byte) [][]byte {
	if t.roleSent {
		return chunks
	}
	t.roleSent = true
	return append(chunks, t.chunk(map[string]any{"role": "assistant"}, nil, nil))
}

func (t *ChatStreamTranslator) chunk(delta map[string]any, finishReason any, usage map[string]any) []byte {
	if t.id == "" {
		t.id = "chatcmpl-stream"
	}
	choice := map[string]any{"index": 0, "delta": map[string]any{}}
	if delta != nil {
		choice["delta"] = delta
	}
	if finishReason != nil {
		choice["finish_reason"] = finishReason
	} else {
		choice["finish_reason"] = nil
	}
	object := map[string]any{
		"id":      t.id,
		"object":  "chat.completion.chunk",
		"created": t.created,
		"choices": []any{choice},
	}
	if t.model != "" {
		object["model"] = t.model
	}
	if usage != nil {
		object["usage"] = usage
	}
	encoded, _ := json.Marshal(object)
	return encoded
}

func (t *ChatStreamTranslator) toolFor(data map[string]any, item map[string]any) *streamToolState {
	outputIndex := -1
	if raw, present := data["output_index"]; present {
		outputIndex = int(int64FromAny(raw))
	}
	itemID := stringFrom(data, "item_id")
	if item != nil {
		if itemID == "" {
			itemID = stringFrom(item, "id")
		}
	}
	var state *streamToolState
	if existing, ok := t.toolsByOutput[outputIndex]; ok && outputIndex >= 0 {
		state = existing
	}
	if state == nil && itemID != "" {
		state = t.toolsByItemID[itemID]
	}
	if state == nil {
		state = &streamToolState{Index: t.nextToolIndex, ItemID: itemID}
		t.nextToolIndex++
		t.orderedTools = append(t.orderedTools, state)
	}
	if outputIndex >= 0 {
		t.toolsByOutput[outputIndex] = state
	}
	if itemID != "" {
		state.ItemID = itemID
		t.toolsByItemID[itemID] = state
	}
	if item != nil {
		if id := stringFrom(item, "call_id", "id"); id != "" {
			state.ID = id
		}
		if name := stringFrom(item, "name"); name != "" {
			state.Name = name
		}
		if arguments := stringFrom(item, "arguments"); arguments != "" {
			state.Arguments = arguments
		}
		state.OutputSeen = true
	}
	if state.ID == "" {
		state.ID = state.ItemID
	}
	return state
}

func toolDelta(state *streamToolState, arguments string) map[string]any {
	return map[string]any{
		"index": state.Index,
		"id":    state.ID,
		"type":  "function",
		"function": map[string]any{
			"name":      state.Name,
			"arguments": arguments,
		},
	}
}

func toolArgumentsDelta(state *streamToolState, arguments string) map[string]any {
	return map[string]any{
		"index": state.Index,
		"function": map[string]any{
			"arguments": arguments,
		},
	}
}

func (t *ChatStreamTranslator) finishChunks(data map[string]any) [][]byte {
	response, _ := data["response"].(map[string]any)
	if response == nil {
		response = make(map[string]any)
	}
	t.adoptResponseMetadata(response)
	extracted := extractResponseOutput(response)
	var chunks [][]byte
	chunks = t.appendRoleChunk(chunks)
	if !t.textSeen && extracted.Text != "" {
		chunks = append(chunks, t.chunk(map[string]any{"content": extracted.Text}, nil, nil))
		t.textSeen = true
	}
	if !t.reasoningSeen && extracted.Reasoning != "" {
		chunks = append(chunks, t.chunk(map[string]any{"reasoning_content": extracted.Reasoning}, nil, nil))
		t.reasoningSeen = true
	}
	if !t.refusalSeen && extracted.Refusal != "" {
		chunks = append(chunks, t.chunk(map[string]any{"refusal": extracted.Refusal}, nil, nil))
		t.refusalSeen = true
	}
	for _, call := range extracted.ToolCalls {
		if t.hasToolCall(call.ID) {
			continue
		}
		state := &streamToolState{Index: t.nextToolIndex, ID: call.ID, Name: call.Name, Arguments: call.Arguments, Announced: true}
		t.nextToolIndex++
		t.orderedTools = append(t.orderedTools, state)
		chunks = append(chunks, t.chunk(map[string]any{"tool_calls": []any{toolDelta(state, call.Arguments)}}, nil, nil))
	}
	finishReason := chatFinishReason(response, len(extracted.ToolCalls) > 0 || len(t.orderedTools) > 0)
	chunks = append(chunks, t.chunk(map[string]any{}, finishReason, nil))
	if t.includeUsage {
		if usage := ConvertResponsesUsage(response); usage != nil {
			chunks = append(chunks, t.usageChunk(usage))
		}
	}
	return chunks
}

func (t *ChatStreamTranslator) hasToolCall(id string) bool {
	if id == "" {
		return len(t.orderedTools) > 0
	}
	for _, state := range t.orderedTools {
		if state.ID == id || state.ItemID == id {
			return true
		}
	}
	return false
}

func (t *ChatStreamTranslator) usageChunk(usage map[string]any) []byte {
	object := map[string]any{
		"id":      t.id,
		"object":  "chat.completion.chunk",
		"created": t.created,
		"choices": []any{},
		"usage":   usage,
	}
	if t.model != "" {
		object["model"] = t.model
	}
	encoded, _ := json.Marshal(object)
	return encoded
}
