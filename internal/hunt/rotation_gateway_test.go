package hunt

import (
	"strings"
	"testing"
)

func TestRotationGatewayAndEmulationScorecard(t *testing.T) {
	sc := RunEmulationScorecard()
	if !sc.AllCaught {
		t.Fatalf("expected emulation scorecard AllCaught=true, got %+v", sc)
	}
	if sc.AgentIPsFound != 4 || len(sc.FalseIPs) != 0 || sc.GatewayHits != 1 {
		t.Fatalf("unexpected scorecard metrics: %+v", sc)
	}

	// Verify benign LLM gateway request produces 0 hits
	benign := `{"api_key_alias":"dev","tools":[{"name":"search_docs"}]}` + "\n"
	rep := HuntLLMGateway(strings.NewReader(benign))
	if len(rep.Hits) != 0 {
		t.Fatalf("expected 0 hits on benign gateway log, got %+v", rep.Hits)
	}
}
