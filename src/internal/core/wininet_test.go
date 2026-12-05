//go:build windows

package core

import (
	"path/filepath"
	"strings"
	"testing"
)

type fakeWininetWrite struct {
	proxyEnable   uint32
	proxyServer   string
	setAutoURL    bool
	autoConfigURL string
}

type fakeWininetBackend struct {
	enable  uint32
	server  string
	autoURL string
	hasAuto bool
	writes  []fakeWininetWrite
	notify  int
}

func (f *fakeWininetBackend) ReadSettings() (uint32, string, string, bool, error) {
	return f.enable, f.server, f.autoURL, f.hasAuto, nil
}

func (f *fakeWininetBackend) WriteSettings(proxyEnable uint32, proxyServer string, setAutoURL bool, autoConfigURL string) error {
	f.enable = proxyEnable
	f.server = proxyServer
	f.hasAuto = setAutoURL
	f.autoURL = autoConfigURL
	f.writes = append(f.writes, fakeWininetWrite{
		proxyEnable:   proxyEnable,
		proxyServer:   proxyServer,
		setAutoURL:    setAutoURL,
		autoConfigURL: autoConfigURL,
	})
	return nil
}

func (f *fakeWininetBackend) NotifyChanged() {
	f.notify++
}

func TestAtomicWininetConfigureHotUpdateAndRollback(t *testing.T) {
	SetStateDir(t.TempDir())
	t.Cleanup(func() { SetStateDir("") })

	fake := &fakeWininetBackend{
		enable: 1,
		server: "legacy-corp:8080",
	}
	restore := SetWininetBackendForTest(fake)
	defer restore()

	if err := ConfigureSystemProxy("http://127.0.0.1:17900/proxy.pac?r=1", 17900, false); err != nil {
		t.Fatalf("Configure r=1: %v", err)
	}
	if err := ConfigureSystemProxy("http://127.0.0.1:17900/proxy.pac?r=2", 17900, false); err != nil {
		t.Fatalf("Configure r=2: %v", err)
	}

	// Must never have rolled back to legacy-corp between r=1 and r=2 (zero PAC drop gap)
	if len(fake.writes) != 2 {
		t.Fatalf("expected exactly 2 atomic writes (no intermediate rollback), got %d (%+v)", len(fake.writes), fake.writes)
	}
	if !fake.hasAuto || !strings.HasSuffix(fake.autoURL, "r=2") {
		t.Fatalf("expected updated r=2 PAC URL, got %+v", fake)
	}

	if err := RollbackSystemProxy(false); err != nil {
		t.Fatalf("RollbackSystemProxy: %v", err)
	}
	if fake.enable != 1 || fake.server != "legacy-corp:8080" || fake.hasAuto {
		t.Fatalf("expected clean rollback to legacy-corp:8080, got %+v", fake)
	}
}

func TestEmbeddedSignedManifestAndIsolatedCachePath(t *testing.T) {
	tmp := t.TempDir()
	SetStateDir(tmp)
	t.Cleanup(func() { SetStateDir("") })

	if !strings.HasPrefix(DefaultManifestCachePath(), tmp) || !strings.HasPrefix(DefaultManifestVerPath(), tmp) {
		t.Fatalf("manifest paths must stay isolated inside SetStateDir, got cache=%s ver=%s", DefaultManifestCachePath(), DefaultManifestVerPath())
	}

	doc, src, err := LoadCachedOrEmbeddedManifest(ManifestVerifierOptions{
		VersionFilePath: filepath.Join(tmp, "manifest_ver.dat"),
		CacheFilePath:   filepath.Join(tmp, "nodes_v3.cache.enc"),
		AllowSameVer:    true,
	})
	if err != nil || doc == nil || len(doc.Nodes) == 0 {
		t.Fatalf("expected embedded manifest verification to succeed: err=%v src=%s doc=%v", err, src, doc)
	}
}
