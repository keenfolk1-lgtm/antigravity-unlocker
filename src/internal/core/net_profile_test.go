package core

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestNetProfileStorePersistenceTTLAndClose(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "net_profile_v1.json")

	now := time.Now().Truncate(time.Second)
	s := NewNetProfileStore(path)
	s.clockNow = func() time.Time { return now }

	pqTrue := true
	s.Update("wifi-home|192.168.1.1", func(ent *NetProfileEntry) {
		ent.PreferredCarrier = "hydra-16"
		ent.PQSupported = &pqTrue
		ent.BestDoHUpstream = "1.1.1.1"
		ent.FastAnycastIPs = []string{"104.16.1.1"}
	})
	s.RecordPhantomNeg("wifi-home|192.168.1.1", "ptls-nl:443", 5*time.Minute)

	ent, ok := s.Get("wifi-home|192.168.1.1")
	if !ok {
		t.Fatalf("expected profile entry")
	}
	if ent.PreferredCarrier != "hydra-16" || ent.PQSupported == nil || !*ent.PQSupported || ent.BestDoHUpstream != "1.1.1.1" {
		t.Fatalf("unexpected entry: %+v", ent)
	}
	if len(ent.PhantomNegUntil) != 1 {
		t.Fatalf("expected 1 negative hint, got %+v", ent.PhantomNegUntil)
	}
	if err := s.Flush(); err != nil {
		t.Fatalf("flush error: %v", err)
	}
	s.Close()

	s2 := NewNetProfileStore(path)
	s2.clockNow = func() time.Time { return now.Add(2 * time.Hour) }
	ent2, ok := s2.Get("wifi-home|192.168.1.1")
	if !ok || ent2.PreferredCarrier != "hydra-16" {
		t.Fatalf("expected persisted profile entry, got ok=%v ent=%+v", ok, ent2)
	}
	if len(ent2.PhantomNegUntil) != 0 {
		t.Fatalf("expected expired phantom neg hint to be pruned on clone, got %+v", ent2.PhantomNegUntil)
	}

	// Expire entry past 24h TTL.
	s2.clockNow = func() time.Time { return now.Add(25 * time.Hour) }
	if _, ok := s2.Get("wifi-home|192.168.1.1"); ok {
		t.Fatalf("expected 24h TTL expiration")
	}
	s2.Close()
}

func TestNetProfileStoreConcurrentUpdatesRaceSafe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "net_profile_v1.json")
	s := NewNetProfileStore(path)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			netFP := "net-" + string(rune('a'+idx%4))
			s.Update(netFP, func(ent *NetProfileEntry) {
				ent.PreferredCarrier = "phantom-tls"
			})
			_, _ = s.Get(netFP)
			s.InvalidateCarrier(netFP)
		}(i)
	}
	wg.Wait()
	s.Close()
}
