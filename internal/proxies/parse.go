package proxies

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"pi-codex/internal/egress"
)

type ParseOptions struct {
	DefaultScheme string
	LabelPrefix   string
}

type ParsedProxy struct {
	URL   string
	Label string
}

type ParseResult struct {
	Proxies            []ParsedProxy
	Skipped            int
	UnsupportedSchemes map[string]int
}

var unsupportedSchemes = map[string]bool{
	"vmess": true, "vless": true, "ss": true, "ssr": true, "shadowsocks": true, "trojan": true,
	"hysteria": true, "hysteria2": true, "hy2": true, "tuic": true, "wg": true, "wireguard": true,
}

func normalizeDefaultScheme(scheme string) string {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme == "" {
		return "http"
	}
	if scheme == "socks" || scheme == "socks5" {
		return "socks5h"
	}
	return scheme
}

func result() ParseResult {
	return ParseResult{UnsupportedSchemes: make(map[string]int)}
}

func (r *ParseResult) unsupported(scheme string) {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme == "" {
		scheme = "unknown"
	}
	r.UnsupportedSchemes[scheme]++
	r.Skipped++
}

func ParsePayload(input string, opts ParseOptions) (ParseResult, error) {
	trimmed := strings.TrimSpace(input)
	out := result()
	if trimmed == "" {
		return out, nil
	}
	if decoded, ok := decodeBase64Payload(trimmed); ok {
		trimmed = decoded
	}
	lower := strings.ToLower(trimmed)
	var err error
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		err = parseJSONPayload(trimmed, &out, opts)
	} else if strings.Contains(lower, "proxies:") || strings.Contains(lower, "- {") {
		err = parseClashPayload(trimmed, &out, opts)
	} else {
		err = parseLinesPayload(trimmed, &out, opts)
	}
	if err != nil {
		return out, err
	}
	out.Proxies = dedupeParsed(out.Proxies)
	return out, nil
}

func decodeBase64Payload(input string) (string, bool) {
	if strings.HasPrefix(input, "{") || strings.HasPrefix(input, "[") || strings.Contains(input, "://") || strings.HasPrefix(strings.ToLower(input), "proxies:") {
		return "", false
	}
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, input)
	if compact == "" {
		return "", false
	}
	encodings := []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(compact)
		if err != nil || !utf8.Valid(decoded) {
			continue
		}
		text := strings.TrimSpace(string(decoded))
		lower := strings.ToLower(text)
		if strings.Contains(lower, "://") || strings.Contains(lower, "proxies:") || strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") || strings.Count(text, ":") >= 1 {
			return text, true
		}
	}
	return "", false
}

func parseJSONPayload(input string, out *ParseResult, opts ParseOptions) error {
	var value any
	if err := json.Unmarshal([]byte(input), &value); err != nil {
		return fmt.Errorf("proxies: invalid JSON payload: %w", err)
	}
	items, ok := jsonItems(value)
	if !ok {
		return fmt.Errorf("proxies: JSON payload does not contain a proxy list")
	}
	for _, item := range items {
		switch typed := item.(type) {
		case string:
			addLineProxy(typed, out, opts)
		case map[string]any:
			addJSONProxy(typed, out, opts)
		default:
			out.Skipped++
		}
	}
	return nil
}

func jsonItems(value any) ([]any, bool) {
	if array, ok := value.([]any); ok {
		return array, true
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}
	for _, key := range []string{"proxies", "data", "list", "nodes", "items"} {
		if array, ok := object[key].([]any); ok {
			return array, true
		}
	}
	return nil, false
}

func addJSONProxy(object map[string]any, out *ParseResult, opts ParseOptions) {
	if raw := firstString(object, "url", "uri"); raw != "" {
		addLineProxy(raw, out, opts)
		return
	}
	host := firstString(object, "host", "server", "ip")
	if host == "" {
		out.Skipped++
		return
	}
	port := intFromValue(object["port"])
	if port <= 0 || port > 65535 {
		out.Skipped++
		return
	}
	scheme := normalizeDefaultScheme(firstString(object, "type", "scheme", "protocol"))
	if scheme == "" {
		scheme = normalizeDefaultScheme(opts.DefaultScheme)
	}
	if unsupportedSchemes[scheme] {
		out.unsupported(scheme)
		return
	}
	if scheme == "http" {
		if truthy(object["tls"]) {
			scheme = "https"
		}
	} else if scheme == "socks" || scheme == "socks5" {
		scheme = "socks5h"
	}
	if scheme != "http" && scheme != "https" && scheme != "socks5h" {
		out.unsupported(scheme)
		return
	}
	user := firstString(object, "username", "user")
	pass := firstString(object, "password", "pass")
	label := firstString(object, "name", "label", "remark")
	addConstructed(scheme, host, port, user, pass, label, out)
}

func firstString(object map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := object[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func intFromValue(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(typed))
		return n
	default:
		return 0
	}
}

func truthy(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return strings.EqualFold(typed, "true") || typed == "1" || strings.EqualFold(typed, "yes")
	case float64:
		return typed != 0
	default:
		return false
	}
}

func addConstructed(scheme, host string, port int, user, pass, label string, out *ParseResult) {
	u := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(port))}
	if user != "" {
		if pass != "" {
			u.User = url.UserPassword(user, pass)
		} else {
			u.User = url.User(user)
		}
	}
	addCanonical(u.String(), label, out)
}

func addCanonical(raw, label string, out *ParseResult) {
	canonical, err := Canonicalize(raw)
	if err != nil {
		out.Skipped++
		return
	}
	out.Proxies = append(out.Proxies, ParsedProxy{URL: canonical, Label: label})
}

func parseLinesPayload(input string, out *ParseResult, opts ParseOptions) error {
	for _, line := range strings.Split(input, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, part := range strings.Split(line, ";") {
			if part = strings.TrimSpace(part); part != "" {
				addLineProxy(part, out, opts)
			}
		}
	}
	return nil
}

func addLineProxy(line string, out *ParseResult, opts ParseOptions) {
	line = strings.TrimSpace(line)
	label := ""
	if index := strings.LastIndex(line, "#"); index >= 0 && strings.Contains(line[:index], "://") {
		remark, err := url.QueryUnescape(line[index+1:])
		if err == nil {
			label = strings.TrimSpace(remark)
		}
		line = strings.TrimSpace(line[:index])
	}
	if schemeEnd := strings.Index(line, "://"); schemeEnd > 0 {
		scheme := strings.ToLower(line[:schemeEnd])
		rest := line[schemeEnd+3:]
		if unsupportedSchemes[scheme] {
			out.unsupported(scheme)
			return
		}
		if scheme == "socks" || scheme == "socks5" {
			scheme = "socks5h"
		}
		if scheme == "socks5h" || scheme == "http" || scheme == "https" {
			addCanonical(scheme+"://"+rest, label, out)
			return
		}
		out.unsupported(scheme)
		return
	}
	scheme := normalizeDefaultScheme(opts.DefaultScheme)
	if scheme != "http" && scheme != "https" && scheme != "socks5h" {
		scheme = "http"
	}
	parts := strings.Split(line, ":")
	if len(parts) >= 4 && !strings.HasPrefix(line, "[") {
		if port, err := strconv.Atoi(parts[1]); err == nil && port > 0 && port <= 65535 {
			user := parts[2]
			pass := strings.Join(parts[3:], ":")
			addConstructed(scheme, parts[0], port, user, pass, label, out)
			return
		}
	}
	if strings.Contains(line, "@") {
		addCanonical(scheme+"://"+line, label, out)
		return
	}
	addCanonical(scheme+"://"+line, label, out)
}

func parseClashPayload(input string, out *ParseResult, opts ParseOptions) error {
	_ = opts
	var block map[string]string
	flush := func() {
		if len(block) > 0 {
			addClashProxy(block, out)
			block = nil
		}
	}
	for _, rawLine := range strings.Split(input, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "proxies:") {
			continue
		}
		if strings.HasPrefix(line, "-") {
			flush()
			item := strings.TrimSpace(strings.TrimPrefix(line, "-"))
			block = make(map[string]string)
			if strings.HasPrefix(item, "{") && strings.HasSuffix(item, "}") {
				for key, value := range parseFlowMapping(item[1 : len(item)-1]) {
					block[key] = value
				}
				flush()
			} else if key, value, ok := strings.Cut(item, ":"); ok {
				block[strings.TrimSpace(key)] = unquoteYAML(strings.TrimSpace(value))
			}
			continue
		}
		if block != nil {
			if key, value, ok := strings.Cut(line, ":"); ok {
				block[strings.TrimSpace(key)] = unquoteYAML(strings.TrimSpace(value))
			}
		}
	}
	flush()
	return nil
}

func parseFlowMapping(body string) map[string]string {
	out := make(map[string]string)
	var parts []string
	start, quote := 0, rune(0)
	for i, r := range body {
		if quote != 0 {
			if r == quote {
				quote = 0
			}
		} else if r == '\'' || r == '"' {
			quote = r
		} else if r == ',' {
			parts = append(parts, body[start:i])
			start = i + 1
		}
	}
	parts = append(parts, body[start:])
	for _, part := range parts {
		if key, value, ok := strings.Cut(strings.TrimSpace(part), ":"); ok {
			out[strings.TrimSpace(key)] = unquoteYAML(strings.TrimSpace(value))
		}
	}
	return out
}

func unquoteYAML(value string) string {
	if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
		return value[1 : len(value)-1]
	}
	return value
}

func addClashProxy(block map[string]string, out *ParseResult) {
	typeName := strings.ToLower(block["type"])
	if unsupportedSchemes[typeName] {
		out.unsupported(typeName)
		return
	}
	scheme := ""
	switch typeName {
	case "http":
		if strings.EqualFold(block["tls"], "true") {
			scheme = "https"
		} else {
			scheme = "http"
		}
	case "socks", "socks5":
		scheme = "socks5h"
	default:
		out.unsupported(typeName)
		return
	}
	port, err := strconv.Atoi(block["port"])
	if block["server"] == "" || err != nil || port <= 0 || port > 65535 {
		out.Skipped++
		return
	}
	addConstructed(scheme, block["server"], port, block["username"], block["password"], firstNonEmpty(block["name"], block["label"], block["remark"]), out)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func dedupeParsed(items []ParsedProxy) []ParsedProxy {
	seen := make(map[string]int)
	out := make([]ParsedProxy, 0, len(items))
	for _, item := range items {
		if index, ok := seen[item.URL]; ok {
			if out[index].Label == "" && item.Label != "" {
				out[index].Label = item.Label
			}
			continue
		}
		seen[item.URL] = len(out)
		out = append(out, item)
	}
	return out
}

var _ = egress.ErrUnsupportedScheme
