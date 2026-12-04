package upstream

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
)

// SSEEvent is one parsed server-sent event. Responses API events carry a
// named event line and JSON data.
type SSEEvent struct {
	Name string
	Data string
}

// Format serializes the event using canonical SSE syntax.
func (e SSEEvent) Format() []byte {
	var out bytes.Buffer
	if e.Name != "" {
		out.WriteString("event: ")
		out.WriteString(e.Name)
		out.WriteByte('\n')
	}
	data := strings.Split(e.Data, "\n")
	for _, line := range data {
		out.WriteString("data: ")
		out.WriteString(line)
		out.WriteByte('\n')
	}
	out.WriteByte('\n')
	return out.Bytes()
}

// SSEScanner incrementally parses SSE using bufio.Reader.ReadBytes rather
// than bufio.Scanner, so arbitrarily large base64/tool JSON lines are safe.
type SSEScanner struct {
	reader *bufio.Reader
	eof    bool
}

// NewSSEScanner constructs a streaming parser.
func NewSSEScanner(reader io.Reader) *SSEScanner {
	return &SSEScanner{reader: bufio.NewReaderSize(reader, 32*1024)}
}

// Next returns the next complete event. io.EOF is returned only when no
// partial event remains.
func (s *SSEScanner) Next() (SSEEvent, error) {
	if s.eof {
		return SSEEvent{}, io.EOF
	}
	var event SSEEvent
	var data strings.Builder
	seenData := false
	seenField := false
	for {
		line, err := s.reader.ReadBytes('\n')
		if err != nil && len(line) == 0 {
			if errors.Is(err, io.EOF) {
				s.eof = true
				if seenData || event.Name != "" {
					if seenData {
						event.Data = data.String()
					}
					return event, nil
				}
			}
			return SSEEvent{}, err
		}
		complete := len(line) > 0 && line[len(line)-1] == '\n'
		line = bytes.TrimSuffix(line, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		text := string(line)

		if text == "" {
			if seenData || event.Name != "" {
				if seenData {
					event.Data = data.String()
				}
				if !complete && err != nil {
					s.eof = true
				}
				return event, nil
			}
		} else if !strings.HasPrefix(text, ":") {
			seenField = true
			field, value, found := strings.Cut(text, ":")
			if found {
				value = strings.TrimPrefix(value, " ")
			} else {
				value = ""
			}
			switch field {
			case "event":
				event.Name = value
			case "data":
				if seenData {
					data.WriteByte('\n')
				}
				data.WriteString(value)
				seenData = true
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				s.eof = true
				if seenData || event.Name != "" {
					if seenData {
						event.Data = data.String()
					}
					return event, nil
				}
			}
			if seenField || seenData || event.Name != "" {
				return SSEEvent{}, err
			}
			return SSEEvent{}, err
		}
	}
}
