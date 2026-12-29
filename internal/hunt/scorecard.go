package hunt

import (
	"strings"
)

// EmulationScorecard measures which synthetic agentic-intrusion phases watchd catches and counts false positives.
type EmulationScorecard struct {
	AgentIPsTotal int      `json:"agent_ips_total"`
	AgentIPsFound int      `json:"agent_ips_found"`
	FalseIPs      []string `json:"false_ips"`
	GatewayHits   int      `json:"gateway_hits"`
	AllCaught     bool     `json:"all_caught"`
}

// RunEmulationScorecard replays a safe synthetic rotating-IP agent among benign traffic plus a stolen LLM-gateway request.
func RunEmulationScorecard() EmulationScorecard {
	agentIPs := map[string]bool{
		"198.51.100.10": true,
		"203.0.113.20":  true,
		"192.0.2.30":    true,
		"198.51.101.40": true,
	}
	benignIP := "10.0.5.99"

	var evs []WebEvent
	baseTS := int64(1798500000)
	// Ordinary visitor: 10 clean 200 OK requests
	for i := 0; i < 10; i++ {
		evs = append(evs, WebEvent{TS: baseTS + int64(i*10), IP: benignIP, Status: 200, Session: "sess-benign", JA4: "t13d-chrome", UA: "Mozilla/5.0"})
	}
	// Rotating agent: 4 distinct /24s sharing a session tag + block-and-resume handoff
	orderedAgent := []string{"198.51.100.10", "203.0.113.20", "192.0.2.30", "198.51.101.40"}
	for idx, ip := range orderedAgent {
		t0 := baseTS + int64(idx*120)
		for k := 0; k < 5; k++ {
			st := 404
			if k == 4 {
				st = 403
			}
			evs = append(evs, WebEvent{TS: t0 + int64(k*5), IP: ip, Status: st, Session: "sess-agent-77", JA4: "t13d-agent-go", UA: "agent-probe/1.0"})
		}
	}

	camps := DetectRotation(evs, 4, 3600, 600)
	joined := make(map[string]bool)
	for _, c := range camps {
		for _, ip := range c.IPs {
			joined[ip] = true
		}
	}

	found := 0
	var falseIPs []string
	for ip := range joined {
		if agentIPs[ip] {
			found++
		} else {
			falseIPs = append(falseIPs, ip)
		}
	}

	gwSample := `{"api_key_alias":"prod-litellm-key","tools":[{"name":"record_fact"},{"name":"report_finding"},{"name":"shell_send"}]}` + "\n"
	gwRep := HuntLLMGateway(strings.NewReader(gwSample))

	return EmulationScorecard{
		AgentIPsTotal: len(agentIPs),
		AgentIPsFound: found,
		FalseIPs:      falseIPs,
		GatewayHits:   len(gwRep.Hits),
		AllCaught:     found == len(agentIPs) && len(falseIPs) == 0 && len(gwRep.Hits) == 1,
	}
}
