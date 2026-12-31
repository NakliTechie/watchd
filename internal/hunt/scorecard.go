package hunt

import (
	"strings"
)

// EmulationScorecard measures each synthetic agentic-intrusion detector independently and counts false positives.
type EmulationScorecard struct {
	AgentIPsTotal         int      `json:"agent_ips_total"`
	AgentIPsFound         int      `json:"agent_ips_found"`
	FalseIPs              []string `json:"false_ips"`
	GatewayHits           int      `json:"gateway_hits"`
	SessionDetectorCaught bool     `json:"session_detector_caught"`
	JA4DetectorCaught     bool     `json:"ja4_detector_caught"`
	RelayDetectorCaught   bool     `json:"relay_detector_caught"`
	GatewayDetectorCaught bool     `json:"gateway_detector_caught"`
	BenignSharedInfraFP   int      `json:"benign_shared_infra_fp"`
	AllCaught             bool     `json:"all_caught"`
}

// RunEmulationScorecard replays independent synthetic scenarios for each rotation strategy,
// benign shared infrastructure, and LLM-gateway tool detection so a defect in any single
// detector cannot be masked by another.
func RunEmulationScorecard() EmulationScorecard {
	baseTS := int64(1798500000)

	// 1. Session-only rotation scenario (distinct JA4/UA, shared session across 4 /24s)
	sessIPs := []string{"198.51.100.10", "203.0.113.20", "192.0.2.30", "198.51.101.40"}
	var sessEvs []WebEvent
	for i, ip := range sessIPs {
		sessEvs = append(sessEvs, WebEvent{
			TS: baseTS + int64(i*60), IP: ip, Status: 200,
			Session: "sess-only-77", JA4: "ja4-diff-" + ip, UA: "ua-" + ip,
		})
	}
	sessCamps := DetectRotation(sessEvs, 4, 3600, 600)
	sessCaught := len(sessCamps) == 1 &&
		equalStringSlice(sessCamps[0].IPs, []string{"192.0.2.30", "198.51.100.10", "198.51.101.40", "203.0.113.20"}) &&
		containsReason(sessCamps[0].Reasons, "shared_session_across_networks")

	// 2. JA4 high-error rotation scenario (no shared session, no 403/429 relay)
	ja4IPs := []string{"198.51.110.1", "203.0.113.11", "192.0.2.21", "198.51.111.31"}
	var ja4Evs []WebEvent
	for idx, ip := range ja4IPs {
		for k := 0; k < 5; k++ {
			ja4Evs = append(ja4Evs, WebEvent{
				TS: baseTS + int64(idx*60+k*2), IP: ip, Status: 404,
				JA4: "t13d-agent-ja4-only", UA: "ua-" + ip,
			})
		}
	}
	ja4Camps := DetectRotation(ja4Evs, 4, 3600, 600)
	ja4Caught := len(ja4Camps) == 1 &&
		equalStringSlice(ja4Camps[0].IPs, []string{"192.0.2.21", "198.51.110.1", "198.51.111.31", "203.0.113.11"}) &&
		containsReason(ja4Camps[0].Reasons, "shared_ja4_high_error_rotation")

	// 3. Block-and-resume relay scenario (2 IPs across /24s, 429 -> resume with same JA4)
	relayEvs := []WebEvent{
		{TS: baseTS, IP: "198.51.120.5", Status: 429, JA4: "t13d-relay-only", UA: "custom-relay"},
		{TS: baseTS + 30, IP: "203.0.113.55", Status: 200, JA4: "t13d-relay-only", UA: "custom-relay"},
	}
	relayCamps := DetectRotation(relayEvs, 4, 3600, 600)
	relayCaught := len(relayCamps) == 1 &&
		equalStringSlice(relayCamps[0].IPs, []string{"198.51.120.5", "203.0.113.55"}) &&
		containsReason(relayCamps[0].Reasons, "blocked_ip_relay_handoff")

	// 4. Benign shared infrastructure control: 5 clean 200 OK corporate clients across 5 /24s
	// sharing the exact same Chrome JA4 fingerprint & UA (5 reqs each), plus a 403 -> different
	// user sharing only Chrome UA (different JA4 & session).
	var benignEvs []WebEvent
	benignIPs := []string{"10.0.5.99", "10.0.6.99", "10.0.7.99", "10.0.8.99", "10.0.9.99"}
	for idx, ip := range benignIPs {
		for k := 0; k < 5; k++ {
			benignEvs = append(benignEvs, WebEvent{
				TS: baseTS + int64(idx*10+k), IP: ip, Status: 200,
				Session: "sess-corp-" + ip, JA4: "t13d-chrome-shared", UA: "Mozilla/5.0",
			})
		}
	}
	benignEvs = append(benignEvs,
		WebEvent{TS: baseTS + 100, IP: "10.0.10.99", Status: 403, Session: "sess-b6", JA4: "t13d-firefox-1", UA: "Mozilla/5.0"},
		WebEvent{TS: baseTS + 110, IP: "10.0.11.99", Status: 200, Session: "sess-b7", JA4: "t13d-firefox-2", UA: "Mozilla/5.0"},
	)
	benignCamps := DetectRotation(benignEvs, 4, 3600, 600)
	var falseIPs []string
	for _, c := range benignCamps {
		falseIPs = append(falseIPs, c.IPs...)
	}

	// 5. Combined smoke scenario for AgentIPsFound / AgentIPsTotal compatibility
	agentIPs := map[string]bool{
		"198.51.100.10": true,
		"203.0.113.20":  true,
		"192.0.2.30":    true,
		"198.51.101.40": true,
	}
	found := 0
	for _, c := range sessCamps {
		for _, ip := range c.IPs {
			if agentIPs[ip] {
				found++
			}
		}
	}

	// 6. LLM gateway positive (declared tools) + negative (unrelated "name" field), asserting exact identity & classification
	gwSample := `{"api_key_alias":"prod-litellm-key","tools":[{"name":"record_fact"},{"name":"report_finding"},{"name":"shell_send"}]}` + "\n" +
		`{"api_key_alias":"benign-key","customer":{"name":"record_fact"},"note":{"name":"report_finding"},"extra":{"name":"shell_send"}}` + "\n"
	gwRep := HuntLLMGateway(strings.NewReader(gwSample))
	declaredOK := len(gwRep.Hits) == 1 && gwRep.ScanError == "" &&
		gwRep.Hits[0].Identity["api_key_alias"] == "prod-litellm-key" &&
		gwRep.Hits[0].Level == "high" &&
		len(gwRep.Hits[0].DeclaredTools) == 3 &&
		len(gwRep.Hits[0].InvokedTools) == 0

	// 7. LLM gateway observed tool invocation check (choices[].message.tool_calls separated from declarations)
	gwInvokedSample := `{"api_key_alias":"invoked-key","choices":[{"message":{"tool_calls":[{"function":{"name":"record_fact"}},{"function":{"name":"report_finding"}},{"function":{"name":"shell_send"}}]}}],"tools":[{"name":"search_docs"}]}` + "\n"
	gwInvRep := HuntLLMGateway(strings.NewReader(gwInvokedSample))
	invokedOK := len(gwInvRep.Hits) == 1 && gwInvRep.ScanError == "" &&
		gwInvRep.Hits[0].Identity["api_key_alias"] == "invoked-key" &&
		gwInvRep.Hits[0].Level == "high" &&
		len(gwInvRep.Hits[0].InvokedTools) == 3 &&
		len(gwInvRep.Hits[0].DeclaredTools) == 0

	gwCaught := declaredOK && invokedOK
	allCaught := sessCaught && ja4Caught && relayCaught && gwCaught && len(falseIPs) == 0 && found == len(agentIPs)

	return EmulationScorecard{
		AgentIPsTotal:         len(agentIPs),
		AgentIPsFound:         found,
		FalseIPs:              falseIPs,
		GatewayHits:           len(gwRep.Hits),
		SessionDetectorCaught: sessCaught,
		JA4DetectorCaught:     ja4Caught,
		RelayDetectorCaught:   relayCaught,
		GatewayDetectorCaught: gwCaught,
		BenignSharedInfraFP:   len(falseIPs),
		AllCaught:             allCaught,
	}
}

func equalStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}
