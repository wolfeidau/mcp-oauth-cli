package secretstore

import (
	"errors"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestKeyringStoreRoundTripAndCompression(t *testing.T) {
	stored := make(map[string]string)
	ks := &KeyringStore{
		service: Service,
		getFn: func(service, user string) (string, error) {
			if service != Service {
				t.Fatalf("unexpected service %q", service)
			}
			v, ok := stored[user]
			if !ok {
				return "", keyring.ErrNotFound
			}
			return v, nil
		},
		setFn: func(service, user, password string) error {
			if service != Service {
				t.Fatalf("unexpected service %q", service)
			}
			stored[user] = password
			return nil
		},
		deleteFn: func(service, user string) error {
			if service != Service {
				t.Fatalf("unexpected service %q", service)
			}
			if _, ok := stored[user]; !ok {
				return keyring.ErrNotFound
			}
			delete(stored, user)
			return nil
		},
	}

	if _, err := ks.Get("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing err = %v, want ErrNotFound", err)
	}

	payload := `{"current_token":{"access_token":"tok-1","refresh_token":"ref-1"}}`
	if err := ks.Set("acct-1", payload); err != nil {
		t.Fatal(err)
	}
	// Short payloads are stored uncompressed when gzip+base64 would expand them.
	if stored["acct-1"] != payload {
		t.Fatalf("expected short payload stored uncompressed, got %q", stored["acct-1"])
	}
	got, err := ks.Get("acct-1")
	if err != nil {
		t.Fatal(err)
	}
	if got != payload {
		t.Fatalf("Get = %q, want %q", got, payload)
	}

	// Compressible payloads use the gz1: prefix and shrink below raw length.
	compressible := strings.Repeat(`{"scope":"read write admin"}`, 30)
	if err := ks.Set("acct-gz", compressible); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored["acct-gz"], gzipPrefix) || len(stored["acct-gz"]) >= len(compressible) {
		t.Fatalf("expected compressed payload shorter than %d, got len=%d prefix=%q", len(compressible), len(stored["acct-gz"]), stored["acct-gz"][:4])
	}
	gotGZ, err := ks.Get("acct-gz")
	if err != nil || gotGZ != compressible {
		t.Fatalf("Get compressed = (%q, %v)", gotGZ, err)
	}

	// Values literally starting with gz1: still round-trip unambiguously.
	prefixed := gzipPrefix + "literal"
	if err := ks.Set("acct-prefixed", prefixed); err != nil {
		t.Fatal(err)
	}
	gotPrefixed, err := ks.Get("acct-prefixed")
	if err != nil || gotPrefixed != prefixed {
		t.Fatalf("Get prefixed = (%q, %v), want %q", gotPrefixed, err, prefixed)
	}

	if err := ks.Delete("acct-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Delete("acct-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing err = %v, want ErrNotFound", err)
	}
}

func TestKeyringStoreErrorsIncludeFileHint(t *testing.T) {
	boom := errors.New("dbus unavailable")
	ks := &KeyringStore{
		service:  Service,
		getFn:    func(_, _ string) (string, error) { return "", boom },
		setFn:    func(_, _, _ string) error { return boom },
		deleteFn: func(_, _ string) error { return boom },
	}

	for name, err := range map[string]error{
		"get":    func() error { _, e := ks.Get("a"); return e }(),
		"set":    ks.Set("a", "v"),
		"delete": ks.Delete("a"),
	} {
		if !errors.Is(err, boom) {
			t.Fatalf("%s error %v does not wrap underlying error", name, err)
		}
		if !strings.Contains(err.Error(), "--secret-store=file") {
			t.Fatalf("%s error %q missing --secret-store=file hint", name, err.Error())
		}
	}
}

func TestMemoryStore(t *testing.T) {
	m := NewMemoryStore()
	if _, err := m.Get("k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing = %v, want ErrNotFound", err)
	}
	if err := m.Set("k", "v"); err != nil {
		t.Fatal(err)
	}
	got, err := m.Get("k")
	if err != nil || got != "v" {
		t.Fatalf("Get = (%q, %v), want (v, nil)", got, err)
	}
	if err := m.Delete("k"); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing = %v, want ErrNotFound", err)
	}
}
