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

// RotationCampaign groups multiple IP addresses operated by one rotating/relaying attacker
// within a bounded time interval [StartTS, EndTS].
type RotationCampaign struct {
	IPs     []string `json:"ips"`
	Reasons []string `json:"reasons"`
	StartTS int64    `json:"start_ts,omitempty"`
	EndTS   int64    `json:"end_ts,omitempty"`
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

type windowCluster struct {
	ips     map[string]bool
	reasons map[string]bool
	startTS int64
	endTS   int64
}

// qualifyingSessionWindows returns separate qualifying time intervals where a shared session
// appears across >= minSubnets distinct subnets and >= minIPs distinct IPs within windowSec.
// Disjoint time periods are preserved as separate clusters rather than merged.
func qualifyingSessionWindows(evs []WebEvent, windowSec int64, minSubnets, minIPs int) []windowCluster {
	subnetCnt := make(map[string]int)
	ipCnt := make(map[string]int)
	var clusters []windowCluster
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
			wStart, wEnd := evs[lo].TS, evs[hi].TS
			if len(clusters) > 0 && wStart <= clusters[len(clusters)-1].endTS {
				last := &clusters[len(clusters)-1]
				if wEnd > last.endTS {
					last.endTS = wEnd
				}
				for ip := range ipCnt {
					last.ips[ip] = true
				}
			} else {
				ips := make(map[string]bool, len(ipCnt))
				for ip := range ipCnt {
					ips[ip] = true
				}
				clusters = append(clusters, windowCluster{
					ips:     ips,
					reasons: map[string]bool{"shared_session_across_networks": true},
					startTS: wStart,
					endTS:   wEnd,
				})
			}
		}
	}
	return clusters
}

// qualifyingJA4Windows computes per-IP request counts (>=5) and error ratios (>=50% 4xx/5xx)
// strictly inside each candidate sliding window [evs[lo].TS, evs[hi].TS], never globally across history.
func qualifyingJA4Windows(evs []WebEvent, windowSec int64, minSubnets, minIPs int) []windowCluster {
	type ipWinStats struct {
		total int
		errs  int
	}
	stats := make(map[string]*ipWinStats)
	var clusters []windowCluster
	lo := 0
	for hi, e := range evs {
		st := stats[e.IP]
		if st == nil {
			st = &ipWinStats{}
			stats[e.IP] = st
		}
		st.total++
		if e.Status >= 400 {
			st.errs++
		}
		for evs[hi].TS-evs[lo].TS > windowSec {
			old := evs[lo]
			ost := stats[old.IP]
			ost.total--
			if old.Status >= 400 {
				ost.errs--
			}
			if ost.total <= 0 {
				delete(stats, old.IP)
			}
			lo++
		}
		// Evaluate qualifying error-heavy IPs strictly within this window.
		qualSubnets := make(map[string]bool)
		var qualIPs []string
		for ip, s := range stats {
			if s.total >= 5 && float64(s.errs)/float64(s.total) >= 0.5 {
				qualIPs = append(qualIPs, ip)
				qualSubnets[ipSubnet(ip)] = true
			}
		}
		if len(qualSubnets) >= minSubnets && len(qualIPs) >= minIPs {
			wStart, wEnd := evs[lo].TS, evs[hi].TS
			if len(clusters) > 0 && wStart <= clusters[len(clusters)-1].endTS {
				last := &clusters[len(clusters)-1]
				if wEnd > last.endTS {
					last.endTS = wEnd
				}
				for _, ip := range qualIPs {
					last.ips[ip] = true
				}
			} else {
				ips := make(map[string]bool, len(qualIPs))
				for _, ip := range qualIPs {
					ips[ip] = true
				}
				clusters = append(clusters, windowCluster{
					ips:     ips,
					reasons: map[string]bool{"shared_ja4_high_error_rotation": true},
					startTS: wStart,
					endTS:   wEnd,
				})
			}
		}
	}
	return clusters
}

// DetectRotation groups rotating/relaying attacker IPs into time-bounded campaigns across:
// 1. Shared session hashes across >=3 /24 networks and >=minIPs addresses within a window.
// 2. Shared JA4 TLS fingerprints with window-local high error rates (>=5 reqs, >=50% 4xx/5xx).
// 3. Block-and-resume relay handoffs (403/429 followed within relayGapSec by a fresh /24 IP with matching Session or JA4).
// Separate time periods are never merged into one campaign.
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

	var rawClusters []windowCluster

	// 1. Shared session across networks (per qualifying window).
	for _, g := range sessGroups {
		rawClusters = append(rawClusters, qualifyingSessionWindows(g, windowSec, 3, minIPs)...)
	}

	// 2. Shared JA4 high-error rotation (error ratio computed strictly inside each candidate window).
	for _, g := range ja4Groups {
		rawClusters = append(rawClusters, qualifyingJA4Windows(g, windowSec, minIPs, minIPs)...)
	}

	// 3. Block-and-resume relay handoff: event-level 403/429 on IP A followed within relayGapSec
	// by IP B from a different /24 with matching Session or JA4 (never bare User-Agent alone).
	seenRelay := make(map[string]bool)
	for i := 0; i < len(evs); i++ {
		a := evs[i]
		if a.Status != 403 && a.Status != 429 {
			continue
		}
		if a.Session == "" && a.JA4 == "" {
			continue
		}
		subA := ipSubnet(a.IP)
		for j := i + 1; j < len(evs); j++ {
			b := evs[j]
			gap := b.TS - a.TS
			if gap > relayGapSec {
				break
			}
			if b.IP == a.IP || ipSubnet(b.IP) == subA {
				continue
			}
			sameStrongSig := (a.Session != "" && a.Session == b.Session) ||
				(a.JA4 != "" && a.JA4 == b.JA4)
			if sameStrongSig {
				pairKey := a.IP + "|" + b.IP + "|" + string(rune(a.TS/relayGapSec))
				if !seenRelay[pairKey] {
					seenRelay[pairKey] = true
					rawClusters = append(rawClusters, windowCluster{
						ips:     map[string]bool{a.IP: true, b.IP: true},
						reasons: map[string]bool{"blocked_ip_relay_handoff": true},
						startTS: a.TS,
						endTS:   b.TS,
					})
				}
				break
			}
		}
	}

	if len(rawClusters) == 0 {
		return nil
	}

	// Merge clusters ONLY when they share at least one IP AND their time intervals overlap.
	sort.Slice(rawClusters, func(i, j int) bool { return rawClusters[i].startTS < rawClusters[j].startTS })
	var merged []windowCluster
	for _, c := range rawClusters {
		joined := false
		for idx := range merged {
			m := &merged[idx]
			if c.startTS > m.endTS || m.startTS > c.endTS {
				continue
			}
			sharesIP := false
			for ip := range c.ips {
				if m.ips[ip] {
					sharesIP = true
					break
				}
			}
			if sharesIP {
				for ip := range c.ips {
					m.ips[ip] = true
				}
				for r := range c.reasons {
					m.reasons[r] = true
				}
				if c.startTS < m.startTS {
					m.startTS = c.startTS
				}
				if c.endTS > m.endTS {
					m.endTS = c.endTS
				}
				joined = true
				break
			}
		}
		if !joined {
			merged = append(merged, c)
		}
	}

	out := make([]RotationCampaign, 0, len(merged))
	for _, m := range merged {
		ips := make([]string, 0, len(m.ips))
		for ip := range m.ips {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		reasons := make([]string, 0, len(m.reasons))
		for r := range m.reasons {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		out = append(out, RotationCampaign{
			IPs:     ips,
			Reasons: reasons,
			StartTS: m.startTS,
			EndTS:   m.endTS,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].IPs) != len(out[j].IPs) {
			return len(out[i].IPs) > len(out[j].IPs)
		}
		return out[i].StartTS < out[j].StartTS
	})
	return out
}
