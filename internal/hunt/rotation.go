package hunt

import (
	"net/netip"
	"sort"
)

// WebEvent represents a normalized web/access log event for IP-rotation and relay correlation.
type WebEvent struct {
	TS      int64  `json:"ts"`
	IP      string `json:"ip"`
	Status  int    `json:"status"`
	Session string `json:"session,omitempty"` // short prefix or hash, never full cookie
	JA4     string `json:"ja4,omitempty"`
	UA      string `json:"ua,omitempty"`
}

// RotationCampaign groups multiple IP addresses operated by one rotating/relaying attacker.
type RotationCampaign struct {
	IPs     []string `json:"ips"`
	Reasons []string `json:"reasons"`
}

func ipSubnet(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return raw
	}
	return p.String()
}

// qualifyingWindowIPs returns only the IPs that actually participate in a sliding window
// of at most windowSec seconds meeting both minDistinctSubnets and minDistinctIPs.
// Observations outside every qualifying window are never joined.
func qualifyingWindowIPs(evs []WebEvent, windowSec int64, minSubnets, minIPs int) []string {
	subnetCnt := make(map[string]int)
	ipCnt := make(map[string]int)
	qualifying := make(map[string]bool)
	lo := 0
	for hi, e := range evs {
		subnetCnt[ipSubnet(e.IP)]++
		ipCnt[e.IP]++
		for evs[hi].TS-evs[lo].TS > windowSec {
			old := evs[lo]
			sub := ipSubnet(old.IP)
			subnetCnt[sub]--
			if subnetCnt[sub] <= 0 {
				delete(subnetCnt, sub)
			}
			ipCnt[old.IP]--
			if ipCnt[old.IP] <= 0 {
				delete(ipCnt, old.IP)
			}
			lo++
		}
		if len(subnetCnt) >= minSubnets && len(ipCnt) >= minIPs {
			for ip := range ipCnt {
				qualifying[ip] = true
			}
		}
	}
	if len(qualifying) < minIPs {
		return nil
	}
	out := make([]string, 0, len(qualifying))
	for ip := range qualifying {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// DetectRotation joins rotating/relaying attacker IPs using Union-Find across shared session hashes,
// shared JA4 TLS fingerprints with high error rates (>=50% 4xx/5xx), and block-and-resume relay handoffs.
func DetectRotation(events []WebEvent, minIPs int, windowSec, relayGapSec int64) []RotationCampaign {
	if minIPs <= 0 {
		minIPs = 4
	}
	if windowSec <= 0 {
		windowSec = 3600
	}
	if relayGapSec <= 0 {
		relayGapSec = 600
	}
	evs := make([]WebEvent, len(events))
	copy(evs, events)
	sort.Slice(evs, func(i, j int) bool { return evs[i].TS < evs[j].TS })

	byIP := make(map[string][]WebEvent)
	for _, e := range evs {
		byIP[e.IP] = append(byIP[e.IP], e)
	}

	parent := make(map[string]string, len(byIP))
	for ip := range byIP {
		parent[ip] = ip
	}
	var find func(string) string
	find = func(x string) string {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	why := make(map[string]map[string]bool)
	join := func(ips []string, reason string) {
		if len(ips) < 2 {
			return
		}
		root := find(ips[0])
		for _, ip := range ips {
			if why[ip] == nil {
				why[ip] = make(map[string]bool)
			}
			why[ip][reason] = true
			parent[find(ip)] = root
		}
	}

	// 1. Shared session hash across >=3 /24 networks and >=minIPs addresses within a qualifying window.
	sessGroups := make(map[string][]WebEvent)
	ja4Groups := make(map[string][]WebEvent)
	for _, e := range evs {
		if e.Session != "" {
			sessGroups[e.Session] = append(sessGroups[e.Session], e)
		}
		if e.JA4 != "" {
			ja4Groups[e.JA4] = append(ja4Groups[e.JA4], e)
		}
	}
	for _, g := range sessGroups {
		if ips := qualifyingWindowIPs(g, windowSec, 3, minIPs); len(ips) >= minIPs {
			join(ips, "shared_session_across_networks")
		}
	}

	// 2. Shared JA4 fingerprint among error-heavy clients (>=5 reqs, >=50% 4xx/5xx) within a qualifying window.
	badIPs := make(map[string]bool)
	for ip, list := range byIP {
		if len(list) < 5 {
			continue
		}
		errs := 0
		for _, e := range list {
			if e.Status >= 400 {
				errs++
			}
		}
		if float64(errs)/float64(len(list)) >= 0.5 {
			badIPs[ip] = true
		}
	}
	for _, g := range ja4Groups {
		var filtered []WebEvent
		for _, e := range g {
			if badIPs[e.IP] {
				filtered = append(filtered, e)
			}
		}
		if ips := qualifyingWindowIPs(filtered, windowSec, minIPs, minIPs); len(ips) >= minIPs {
			join(ips, "shared_ja4_high_error_rotation")
		}
	}

	// 3. Block-and-resume relay handoff: IP A ends on 403/429 and a fresh IP B from a different /24
	// resumes within relayGapSec with matching Session or JA4 (never bare User-Agent alone).
	type ipSpan struct {
		ip          string
		first, last WebEvent
	}
	spans := make([]ipSpan, 0, len(byIP))
	for ip, list := range byIP {
		spans = append(spans, ipSpan{ip: ip, first: list[0], last: list[len(list)-1]})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].first.TS < spans[j].first.TS })
	for i := 0; i < len(spans); i++ {
		a := spans[i]
		if a.last.Status != 403 && a.last.Status != 429 {
			continue
		}
		for j := i + 1; j < len(spans); j++ {
			b := spans[j]
			gap := b.first.TS - a.last.TS
			if gap < 0 || gap > relayGapSec {
				continue
			}
			if ipSubnet(a.ip) == ipSubnet(b.ip) {
				continue
			}
			sameStrongSig := (a.last.Session != "" && a.last.Session == b.first.Session) ||
				(a.last.JA4 != "" && a.last.JA4 == b.first.JA4)
			if sameStrongSig {
				join([]string{a.ip, b.ip}, "blocked_ip_relay_handoff")
				break
			}
		}
	}

	// Collect connected components with at least one reason
	comps := make(map[string][]string)
	for ip := range why {
		r := find(ip)
		comps[r] = append(comps[r], ip)
	}
	var out []RotationCampaign
	for _, ips := range comps {
		sort.Strings(ips)
		rset := make(map[string]bool)
		for _, ip := range ips {
			for r := range why[ip] {
				rset[r] = true
			}
		}
		reasons := make([]string, 0, len(rset))
		for r := range rset {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		out = append(out, RotationCampaign{IPs: ips, Reasons: reasons})
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i].IPs) > len(out[j].IPs) })
	return out
}
