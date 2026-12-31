package ebpfmon

import (
	"testing"
)

func TestEmbeddedBPFHasDropsByTypeAndHealthTracking(t *testing.T) {
	spec, err := LoadSpec()
	if err != nil {
		t.Fatalf("LoadSpec failed: %v", err)
	}
	if _, ok := spec.Maps["ringbuf_drops_by_type"]; !ok {
		t.Fatalf("expected embedded BPF object to include ringbuf_drops_by_type map")
	}
	if _, ok := spec.Maps["ringbuf_drops"]; !ok {
		t.Fatalf("expected embedded BPF object to include ringbuf_drops map")
	}

	hr := NewHealthRegistry(true)
	hr.SetRingbufDrops(7)
	hr.SetRingbufDropsByType(map[string]uint64{
		EventKindName(EventKindExec):        5,
		EventKindName(EventKindLSMFileOpen): 2,
	})
	snap := hr.Snapshot()
	if snap.RingbufDrops != 7 || snap.RingbufDropsByType["exec"] != 5 || snap.RingbufDropsByType["lsm_file_open"] != 2 {
		t.Fatalf("unexpected ringbuf drop snapshot: %+v", snap)
	}
}
