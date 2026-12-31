package hunt

import (
	"bufio"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"strings"
)

var (
	agenticToolNames = map[string]bool{
		"record_fact": true, "report_finding": true, "insert_assets": true,
		"graph_overview": true, "add_intent": true, "prove_goal": true,
		"steer_work": true, "search_all_worker_traces": true,
		"save_task_credential": true, "list_findings": true, "shell_send": true,
	}
	reStrongAgentMarker = regexp.MustCompile(`\[\[ARTEX_DATA nonce=|artex-data-marker-removed|Untrusted data rule \(code-owned\):|/tasks/\d+/i\d+/|artex-exec-wrap`)
	reWeakAgentMarker   = regexp.MustCompile(`<<<UNTRUSTED_OUTPUT|\bARTEX\b`)
	gatewayIdentityKeys = []string{"api_key_alias", "key_alias", "user", "team_id", "token_name", "token_id", "client_ip", "request_id"}
)

// GatewayHit reports one suspicious LLM-gateway request without printing prompt content.
type GatewayHit struct {
	Line           int               `json:"line"`
	Level          string            `json:"level"` // high | medium
	Signals        []string          `json:"signals"`
	DeclaredTools  []string          `json:"declared_tools,omitempty"`
	InvokedTools   []string          `json:"invoked_tools,omitempty"`
	Identity       map[string]string `json:"identity"`
	ClientIdentity map[string]string `json:"client_identity,omitempty"`
}

// LLMGatewayReport summarizes a privacy-preserving scan of LLM gateway JSONL logs.
type LLMGatewayReport struct {
	LinesRead    int          `json:"lines_read"`
	InvalidLines int          `json:"invalid_lines"`
	ScanError    string       `json:"scan_error,omitempty"`
	Hits         []GatewayHit `json:"hits"`
}

func normalizeToolName(name string) string {
	if idx := strings.LastIndex(name, "__"); idx >= 0 {
		name = name[idx+2:]
	}
	return strings.TrimSpace(name)
}

func collectToolFromItem(item any, out map[string]bool) {
	m, ok := item.(map[string]any)
	if !ok {
		return
	}
	// OpenAI tool schema: {"type":"function","function":{"name":"..."}}
	if fn, ok := m["function"].(map[string]any); ok {
		if name, ok := fn["name"].(string); ok && name != "" {
			out[normalizeToolName(name)] = true
		}
	}
	// Anthropic/LiteLLM/legacy function schema: {"name":"..."} inside tools/functions/tool_calls
	if name, ok := m["name"].(string); ok && name != "" {
		out[normalizeToolName(name)] = true
	}
}

// collectScopedToolNames separates declared tools (tools, functions) from observed tool
// invocations (tool_calls, function_call, messages[].tool_calls, choices[].message.tool_calls),
// preventing unrelated JSON objects with a "name" field from causing false positives.
func collectScopedToolNames(obj map[string]any, declared, invoked map[string]bool) {
	if obj == nil {
		return
	}
	for _, listKey := range []string{"tools", "functions"} {
		if list, ok := obj[listKey].([]any); ok {
			for _, item := range list {
				collectToolFromItem(item, declared)
			}
		}
	}
	if list, ok := obj["tool_calls"].([]any); ok {
		for _, item := range list {
			collectToolFromItem(item, invoked)
		}
	}
	if fc, ok := obj["function_call"].(map[string]any); ok {
		collectToolFromItem(fc, invoked)
	}
	if msgs, ok := obj["messages"].([]any); ok {
		for _, m := range msgs {
			if mm, ok := m.(map[string]any); ok {
				if tcs, ok := mm["tool_calls"].([]any); ok {
					for _, tc := range tcs {
						collectToolFromItem(tc, invoked)
					}
				}
				if fc, ok := mm["function_call"].(map[string]any); ok {
					collectToolFromItem(fc, invoked)
				}
			}
		}
	}
	if choices, ok := obj["choices"].([]any); ok {
		for _, ch := range choices {
			if cm, ok := ch.(map[string]any); ok {
				if msg, ok := cm["message"].(map[string]any); ok {
					if tcs, ok := msg["tool_calls"].([]any); ok {
						for _, tc := range tcs {
							collectToolFromItem(tc, invoked)
						}
					}
				}
			}
		}
	}
	if req, ok := obj["request"].(map[string]any); ok {
		collectScopedToolNames(req, declared, invoked)
	}
	if resp, ok := obj["response"].(map[string]any); ok {
		collectScopedToolNames(resp, declared, invoked)
	}
}

// extractGatewayIdentity separates authenticated top-level/metadata gateway identity from
// client-supplied `request` fields so request payloads can never overwrite authenticated identity.
func extractGatewayIdentity(d map[string]any) (authID map[string]string, clientID map[string]string) {
	authID = make(map[string]string)
	copyFields := func(src map[string]any, dst map[string]string, overwrite bool) {
		for _, k := range gatewayIdentityKeys {
			if !overwrite {
				if _, exists := dst[k]; exists {
					continue
				}
			}
			if val, ok := src[k]; ok && val != nil {
				s := strings.TrimSpace(toString(val))
				if s != "" {
					if len(s) > 80 {
						s = s[:80]
					}
					dst[k] = s
				}
			}
		}
	}
	copyFields(d, authID, true)
	if m, ok := d["metadata"].(map[string]any); ok {
		copyFields(m, authID, false)
	}
	if r, ok := d["request"].(map[string]any); ok {
		clientID = make(map[string]string)
		copyFields(r, clientID, true)
		if len(clientID) == 0 {
			clientID = nil
		}
	}
	return authID, clientID
}

func toString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

// HuntLLMGateway scans LiteLLM / OpenAI-compatible gateway JSONL logs for stolen keys driving offensive agents.
func HuntLLMGateway(r io.Reader) LLMGatewayReport {
	rep := LLMGatewayReport{Hits: []GatewayHit{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		rep.LinesRead++
		var obj map[string]any
		if err := json.Unmarshal([]byte(raw), &obj); err != nil {
			rep.InvalidLines++
			continue
		}
		declared := make(map[string]bool)
		invoked := make(map[string]bool)
		collectScopedToolNames(obj, declared, invoked)

		var matchedDeclared, matchedInvoked []string
		matchedAll := make(map[string]bool)
		for n := range declared {
			if agenticToolNames[n] {
				matchedDeclared = append(matchedDeclared, n)
				matchedAll[n] = true
			}
		}
		for n := range invoked {
			if agenticToolNames[n] {
				matchedInvoked = append(matchedInvoked, n)
				matchedAll[n] = true
			}
		}
		sort.Strings(matchedDeclared)
		sort.Strings(matchedInvoked)
		var matchedTools []string
		for n := range matchedAll {
			matchedTools = append(matchedTools, n)
		}
		sort.Strings(matchedTools)

		var signals []string
		if len(matchedInvoked) >= 3 {
			signals = append(signals, "invoked_tools: "+strings.Join(matchedInvoked, ", "))
		}
		if len(matchedDeclared) >= 3 {
			signals = append(signals, "declared_tools: "+strings.Join(matchedDeclared, ", "))
		}
		if len(signals) == 0 && len(matchedTools) >= 3 {
			signals = append(signals, "tools: "+strings.Join(matchedTools, ", "))
		}
		if m := reStrongAgentMarker.FindString(raw); m != "" {
			if len(m) > 40 {
				m = m[:40]
			}
			signals = append(signals, "marker: "+m)
		}
		level := ""
		if len(signals) > 0 {
			level = "high"
		} else if len(matchedTools) > 0 && reWeakAgentMarker.MatchString(raw) {
			level = "medium"
			signals = append(signals, matchedTools[0]+" + agentic marker")
		}
		if level != "" {
			authID, clientID := extractGatewayIdentity(obj)
			rep.Hits = append(rep.Hits, GatewayHit{
				Line:           lineNo,
				Level:          level,
				Signals:        signals,
				DeclaredTools:  matchedDeclared,
				InvokedTools:   matchedInvoked,
				Identity:       authID,
				ClientIdentity: clientID,
			})
		}
	}
	if err := sc.Err(); err != nil {
		rep.ScanError = err.Error()
	}
	return rep
}
