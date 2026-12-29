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
	Line     int               `json:"line"`
	Level    string            `json:"level"` // high | medium
	Signals  []string          `json:"signals"`
	Identity map[string]string `json:"identity"`
}

// LLMGatewayReport summarizes a privacy-preserving scan of LLM gateway JSONL logs.
type LLMGatewayReport struct {
	LinesRead    int          `json:"lines_read"`
	InvalidLines int          `json:"invalid_lines"`
	Hits         []GatewayHit `json:"hits"`
}

func collectToolNames(v any, out map[string]bool) {
	switch t := v.(type) {
	case map[string]any:
		if name, ok := t["name"].(string); ok && name != "" {
			if idx := strings.LastIndex(name, "__"); idx >= 0 {
				name = name[idx+2:]
			}
			out[name] = true
		}
		for _, val := range t {
			collectToolNames(val, out)
		}
	case []any:
		for _, elem := range t {
			collectToolNames(elem, out)
		}
	}
}

func extractGatewayIdentity(d map[string]any) map[string]string {
	out := make(map[string]string)
	sources := []map[string]any{d}
	if m, ok := d["metadata"].(map[string]any); ok {
		sources = append(sources, m)
	}
	if r, ok := d["request"].(map[string]any); ok {
		sources = append(sources, r)
	}
	for _, src := range sources {
		for _, k := range gatewayIdentityKeys {
			if val, ok := src[k]; ok && val != nil {
				s := strings.TrimSpace(toString(val))
				if s != "" {
					if len(s) > 80 {
						s = s[:80]
					}
					out[k] = s
				}
			}
		}
	}
	return out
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
		names := make(map[string]bool)
		collectToolNames(obj, names)
		var matchedTools []string
		for n := range names {
			if agenticToolNames[n] {
				matchedTools = append(matchedTools, n)
			}
		}
		sort.Strings(matchedTools)

		var signals []string
		if len(matchedTools) >= 3 {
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
			rep.Hits = append(rep.Hits, GatewayHit{
				Line:     lineNo,
				Level:    level,
				Signals:  signals,
				Identity: extractGatewayIdentity(obj),
			})
		}
	}
	return rep
}
