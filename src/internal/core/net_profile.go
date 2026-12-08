package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	netProfileTTL          = 24 * time.Hour
	maxNetProfileEntries   = 16
	netProfileFlushDelay   = 1500 * time.Millisecond
)

// NetProfileEntry caches per-network transport capabilities so cold starts and reconnects
// avoid wasting seconds probing known-blocked carriers or PQ modes.
type NetProfileEntry struct {
	NetFP              string           `json:"net_fp"`
	PreferredCarrier   string           `json:"preferred_carrier,omitempty"` // "phantom-tls" | "hydra-16" | "cf-hydra"
	PQSupported        *bool            `json:"pq_supported,omitempty"`
	PhantomNegUntil    map[string]int64 `json:"phantom_neg_until,omitempty"`
	DegradedHosts      map[string]int64 `json:"degraded_hosts,omitempty"`
	CF16KBClampedUntil int64            `json:"cf_16kb_clamped_until,omitempty"`
	FastAnycastIPs     []string         `json:"fast_anycast_ips,omitempty"`
	BestDoHUpstream    string           `json:"best_doh_upstream,omitempty"`
	UpdatedUnix        int64            `json:"updated_unix"`
}

type persistedNetProfiles struct {
	Version int                        `json:"version"`
	Entries map[string]NetProfileEntry `json:"entries"`
}

// NetProfileStore manages persistent network capability hints with async debounced disk writes.
type NetProfileStore struct {
	mu          sync.RWMutex
	ioMu        sync.Mutex
	path        string
	sandbox     bool
	entries     map[string]NetProfileEntry
	clockNow    func() time.Time
	dirty       atomic.Bool
	closed      atomic.Bool
	flushTimer  *time.Timer
	flushMu     sync.Mutex
	wg          sync.WaitGroup
}

// NewNetProfileStore initializes a NetProfileStore anchored to DefaultStateDir().
// When path == "" and PIXEL_TEST_LOCAL_SANDBOX == "1", disk I/O is skipped to keep tests isolated.
func NewNetProfileStore(path string) *NetProfileStore {
	sandbox := os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" && strings.TrimSpace(path) == ""
	if strings.TrimSpace(path) == "" && !sandbox {
		path = filepath.Join(DefaultStateDir(), "net_profile_v1.json")
	}
	s := &NetProfileStore{
		path:     strings.TrimSpace(path),
		sandbox:  sandbox,
		entries:  make(map[string]NetProfileEntry),
		clockNow: time.Now,
	}
	if s.path != "" && !s.sandbox {
		s.loadFromDisk()
	}
	return s
}

func (s *NetProfileStore) now() time.Time {
	if s != nil && s.clockNow != nil {
		return s.clockNow()
	}
	return time.Now()
}

func normalizeNetProfileKey(netFP string) string {
	trimmed := strings.TrimSpace(netFP)
	if trimmed == "" {
		return "default"
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:8])
}

// Get returns a fresh copy of the NetProfileEntry for netFP if it exists and is within the 24h TTL.
func (s *NetProfileStore) Get(netFP string) (NetProfileEntry, bool) {
	if s == nil {
		return NetProfileEntry{}, false
	}
	key := normalizeNetProfileKey(netFP)
	now := s.now()

	s.mu.RLock()
	ent, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		return NetProfileEntry{}, false
	}
	if ent.UpdatedUnix <= 0 || now.Sub(time.Unix(ent.UpdatedUnix, 0)) > netProfileTTL {
		s.mu.Lock()
		if cur, exists := s.entries[key]; exists && (cur.UpdatedUnix <= 0 || now.Sub(time.Unix(cur.UpdatedUnix, 0)) > netProfileTTL) {
			delete(s.entries, key)
			s.scheduleFlushLocked()
		}
		s.mu.Unlock()
		return NetProfileEntry{}, false
	}
	return cloneNetProfileEntry(ent, now.Unix()), true
}

// Update atomically applies mutator fn to the entry for netFP and schedules an async flush.
func (s *NetProfileStore) Update(netFP string, fn func(*NetProfileEntry)) {
	if s == nil || fn == nil || s.closed.Load() {
		return
	}
	key := normalizeNetProfileKey(netFP)
	now := s.now()

	s.mu.Lock()
	if s.entries == nil {
		s.entries = make(map[string]NetProfileEntry)
	}
	s.pruneExpiredLocked(now)
	ent, ok := s.entries[key]
	if !ok {
		s.evictOverflowLocked(maxNetProfileEntries - 1)
		ent = NetProfileEntry{NetFP: strings.TrimSpace(netFP)}
	}
	fn(&ent)
	ent.NetFP = strings.TrimSpace(netFP)
	ent.UpdatedUnix = now.Unix()
	s.entries[key] = cloneNetProfileEntry(ent, now.Unix())
	s.scheduleFlushLocked()
	s.mu.Unlock()
}

// InvalidateCarrier clears preferred carrier and optionally PQ hint immediately on failure.
func (s *NetProfileStore) InvalidateCarrier(netFP string) {
	if s == nil {
		return
	}
	key := normalizeNetProfileKey(netFP)
	now := s.now()
	s.mu.Lock()
	ent, ok := s.entries[key]
	if ok {
		ent.PreferredCarrier = ""
		ent.UpdatedUnix = now.Unix()
		s.entries[key] = ent
		s.scheduleFlushLocked()
	}
	s.mu.Unlock()
}

// RecordPhantomNeg caches a temporary negative Phantom-TLS endpoint entry.
func (s *NetProfileStore) RecordPhantomNeg(netFP, endpointKey string, ttl time.Duration) {
	ep := strings.TrimSpace(endpointKey)
	if s == nil || ep == "" || ttl <= 0 {
		return
	}
	until := s.now().Add(ttl).Unix()
	s.Update(netFP, func(ent *NetProfileEntry) {
		if ent.PhantomNegUntil == nil {
			ent.PhantomNegUntil = make(map[string]int64)
		}
		ent.PhantomNegUntil[ep] = until
	})
}

// RecordDegradedHost caches a soft-demotion TTL for a degraded direct host (without short-circuiting a longer active ban).
func (s *NetProfileStore) RecordDegradedHost(netFP, host string, ttl time.Duration) {
	h := strings.ToLower(strings.TrimSpace(host))
	if s == nil || h == "" || strings.HasPrefix(h, "ws.") || ttl <= 0 {
		return
	}
	until := s.now().Add(ttl).Unix()
	s.Update(netFP, func(ent *NetProfileEntry) {
		if ent.DegradedHosts == nil {
			ent.DegradedHosts = make(map[string]int64)
		}
		if cur, ok := ent.DegradedHosts[h]; !ok || until > cur {
			ent.DegradedHosts[h] = until
		}
	})
}

// ClearNegativeHints clears all negative carrier/CF clamp hints for netFP while preserving DegradedHosts on the same network.
func (s *NetProfileStore) ClearNegativeHints(netFP string) {
	if s == nil {
		return
	}
	key := normalizeNetProfileKey(netFP)
	now := s.now()
	s.mu.Lock()
	if ent, ok := s.entries[key]; ok {
		ent.PhantomNegUntil = nil
		ent.CF16KBClampedUntil = 0
		ent.PQSupported = nil
		ent.UpdatedUnix = now.Unix()
		s.entries[key] = ent
		s.scheduleFlushLocked()
	}
	s.mu.Unlock()
}

// ClearDegradedHosts clears persisted degraded-host demotions for netFP (used on network/route/account resets).
func (s *NetProfileStore) ClearDegradedHosts(netFP string) {
	if s == nil {
		return
	}
	key := normalizeNetProfileKey(netFP)
	now := s.now()
	s.mu.Lock()
	if ent, ok := s.entries[key]; ok && len(ent.DegradedHosts) > 0 {
		ent.DegradedHosts = nil
		ent.UpdatedUnix = now.Unix()
		s.entries[key] = ent
		s.scheduleFlushLocked()
	}
	s.mu.Unlock()
}

func cloneNetProfileEntry(in NetProfileEntry, nowUnix int64) NetProfileEntry {
	out := in
	if in.PQSupported != nil {
		v := *in.PQSupported
		out.PQSupported = &v
	}
	if len(in.PhantomNegUntil) > 0 {
		out.PhantomNegUntil = make(map[string]int64, len(in.PhantomNegUntil))
		for k, ts := range in.PhantomNegUntil {
			if ts > nowUnix {
				out.PhantomNegUntil[k] = ts
			}
		}
		if len(out.PhantomNegUntil) == 0 {
			out.PhantomNegUntil = nil
		}
	}
	if len(in.DegradedHosts) > 0 {
		out.DegradedHosts = make(map[string]int64, len(in.DegradedHosts))
		for k, ts := range in.DegradedHosts {
			norm := strings.ToLower(strings.TrimSpace(k))
			if norm != "" && ts > nowUnix {
				if cur, exists := out.DegradedHosts[norm]; !exists || ts > cur {
					out.DegradedHosts[norm] = ts
				}
			}
		}
		if len(out.DegradedHosts) == 0 {
			out.DegradedHosts = nil
		}
	}
	if in.CF16KBClampedUntil > 0 && in.CF16KBClampedUntil <= nowUnix {
		out.CF16KBClampedUntil = 0
	}
	if len(in.FastAnycastIPs) > 0 {
		out.FastAnycastIPs = append([]string(nil), in.FastAnycastIPs...)
	}
	return out
}

func (s *NetProfileStore) pruneExpiredLocked(now time.Time) {
	for k, ent := range s.entries {
		if ent.UpdatedUnix <= 0 || now.Sub(time.Unix(ent.UpdatedUnix, 0)) > netProfileTTL {
			delete(s.entries, k)
		}
	}
}

func (s *NetProfileStore) evictOverflowLocked(targetMax int) {
	if targetMax < 0 {
		targetMax = 0
	}
	if len(s.entries) <= targetMax {
		return
	}
	type kv struct {
		key string
		ts  int64
	}
	items := make([]kv, 0, len(s.entries))
	for k, ent := range s.entries {
		items = append(items, kv{key: k, ts: ent.UpdatedUnix})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].ts != items[j].ts {
			return items[i].ts < items[j].ts
		}
		return items[i].key < items[j].key
	})
	for i := 0; i < len(items) && len(s.entries) > targetMax; i++ {
		delete(s.entries, items[i].key)
	}
}

func (s *NetProfileStore) scheduleFlushLocked() {
	if s.path == "" || s.sandbox || s.closed.Load() {
		return
	}
	s.dirty.Store(true)
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	if s.closed.Load() {
		return
	}
	if s.flushTimer != nil && s.flushTimer.Stop() {
		s.wg.Done()
	}
	s.wg.Add(1)
	s.flushTimer = time.AfterFunc(netProfileFlushDelay, func() {
		defer s.wg.Done()
		if s.closed.Load() {
			return
		}
		_ = s.Flush()
	})
}

// Flush writes the current snapshot atomically to disk if dirty.
func (s *NetProfileStore) Flush() (retErr error) {
	if s == nil || s.path == "" || s.sandbox {
		return nil
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()

	if !s.dirty.Swap(false) {
		return nil
	}
	defer func() {
		if retErr != nil {
			s.dirty.Store(true)
		}
	}()

	s.mu.RLock()
	nowUnix := s.now().Unix()
	snap := make(map[string]NetProfileEntry, len(s.entries))
	for k, ent := range s.entries {
		if ent.UpdatedUnix > 0 && s.now().Sub(time.Unix(ent.UpdatedUnix, 0)) <= netProfileTTL {
			snap[k] = cloneNetProfileEntry(ent, nowUnix)
		}
	}
	s.mu.RUnlock()

	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(persistedNetProfiles{
		Version: 1,
		Entries: snap,
	}, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(s.path), "net_profile_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename net profile: %w", err)
	}
	return nil
}

// Close cancels pending flush timers, performs one final synchronous flush, and waits for timers.
func (s *NetProfileStore) Close() {
	if s == nil {
		return
	}
	s.closed.Store(true)
	s.flushMu.Lock()
	if s.flushTimer != nil {
		if s.flushTimer.Stop() {
			s.wg.Done()
		}
		s.flushTimer = nil
	}
	s.flushMu.Unlock()
	s.wg.Wait()
	if s.dirty.Load() {
		_ = s.Flush()
	}
}

func (s *NetProfileStore) loadFromDisk() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var doc persistedNetProfiles
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Entries) == 0 {
		return
	}
	now := s.now()
	nowUnix := now.Unix()
	s.mu.Lock()
	if s.entries == nil {
		s.entries = make(map[string]NetProfileEntry)
	}
	for k, ent := range doc.Entries {
		if ent.UpdatedUnix > 0 && now.Sub(time.Unix(ent.UpdatedUnix, 0)) <= netProfileTTL {
			s.entries[k] = cloneNetProfileEntry(ent, nowUnix)
		}
	}
	s.evictOverflowLocked(maxNetProfileEntries)
	s.mu.Unlock()
}
