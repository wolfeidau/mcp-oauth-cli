package state

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/wolfeidau/mcp-oauth-cli/internal/secretstore"
)

type failingStore struct {
	err error
}

func (f failingStore) Get(string) (string, error) { return "", f.err }
func (f failingStore) Set(string, string) error   { return f.err }
func (f failingStore) Delete(string) error        { return f.err }

// macOSCappedStore enforces go-keyring v0.2.8's macOS Keychain command-length
// cap (4096 bytes after go-keyring's base64 framing) on every Set call.
type macOSCappedStore struct {
	*secretstore.MemoryStore
	maxCmdLen int
}

func (s *macOSCappedStore) Set(account, value string) error {
	b64 := "go-keyring-base64:" + base64.StdEncoding.EncodeToString([]byte(value))
	cmd := fmt.Sprintf("add-generic-password -U -s '%s' -a '%s' -w '%s'\n", secretstore.Service, account, b64)
	if len(cmd) > s.maxCmdLen {
		return fmt.Errorf("keyring command too big: %d > %d", len(cmd), s.maxCmdLen)
	}
	return s.MemoryStore.Set(account, value)
}

func randomJWT(t *testing.T, byteLen int) string {
	t.Helper()
	raw := make([]byte, byteLen)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	return "eyJhbGciOiJSUzI1NiJ9." + encoded + ".sig"
}

func TestSaveAndLoadWithSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store := secretstore.NewMemoryStore()

	st := &State{
		Discovery: &DiscoveryState{ServerURL: "https://mcp.posthog.com/mcp"},
		Client: &ClientState{
			Mode:         "pre-registered",
			ClientID:     "client-1",
			ClientSecret: "client-secret-1",
			Registration: &oauthex.ClientRegistrationResponse{
				ClientID:     "client-1",
				ClientSecret: "reg-secret-1",
			},
		},
		Authorization: &AuthorizationState{
			AuthURL:    "https://oauth.posthog.com/oauth/authorize/",
			Code:       "one-time-auth-code",
			State:      "state-1",
			ReceivedAt: time.Now().UTC(),
		},
		CurrentToken: &TokenState{
			AccessToken:  "access-current",
			RefreshToken: "refresh-current",
			TokenType:    "Bearer",
			Scope:        "openid",
			Raw:          json.RawMessage(`{"access_token":"access-current","refresh_token":"refresh-current"}`),
		},
		PreviousTokens: []TokenState{
			{
				AccessToken:  "access-old",
				RefreshToken: "refresh-old",
				TokenType:    "Bearer",
				Raw:          json.RawMessage(`{"access_token":"access-old","refresh_token":"refresh-old"}`),
			},
		},
	}

	if err := SaveWithSecrets(path, st, store); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(st.SecretID, "mcp.posthog.com/") {
		t.Fatalf("SecretID = %q, want mcp.posthog.com/ prefix", st.SecretID)
	}
	// In-memory state must remain intact after SaveWithSecrets.
	if st.CurrentToken.AccessToken != "access-current" || st.Client.ClientSecret != "client-secret-1" {
		t.Fatalf("SaveWithSecrets mutated in-memory secrets: %#v", st)
	}

	// Disk JSON must not contain any raw secret values.
	diskBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	disk := string(diskBytes)
	for _, secret := range []string{
		"client-secret-1",
		"reg-secret-1",
		"one-time-auth-code",
		"access-current",
		"refresh-current",
		"access-old",
		"refresh-old",
	} {
		if strings.Contains(disk, secret) {
			t.Fatalf("state file on disk leaked secret %q:\n%s", secret, disk)
		}
	}

	// Metadata-only Load preserves fingerprints without touching the secret store.
	metaOnly, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if metaOnly.CurrentToken.AccessToken != "" || metaOnly.CurrentToken.AccessFingerprint != Fingerprint("access-current") {
		t.Fatalf("metadata-only current token unexpected: %#v", metaOnly.CurrentToken)
	}
	if metaOnly.PreviousTokens[0].RefreshFingerprint != Fingerprint("refresh-old") {
		t.Fatalf("metadata-only previous token fingerprint unexpected: %#v", metaOnly.PreviousTokens[0])
	}
	redacted := RedactToken(metaOnly.CurrentToken)
	if redacted.AccessToken != Redacted("access-current") || redacted.RefreshToken != Redacted("refresh-current") {
		t.Fatalf("RedactToken on scrubbed token = %#v", redacted)
	}

	// LoadWithSecrets hydrates primary secrets without reading history entries.
	hydrated, err := LoadWithSecrets(path, store)
	if err != nil {
		t.Fatal(err)
	}
	if hydrated.Client.ClientSecret != "client-secret-1" || hydrated.Client.Registration.ClientSecret != "reg-secret-1" {
		t.Fatalf("hydrated client secrets mismatch: %#v", hydrated.Client)
	}
	if hydrated.CurrentToken.AccessToken != "access-current" || hydrated.CurrentToken.RefreshToken != "refresh-current" {
		t.Fatalf("hydrated current token mismatch: %#v", hydrated.CurrentToken)
	}
	if hydrated.CurrentToken.Raw != nil {
		t.Fatalf("expected Raw omitted from keyring bundle, got %s", string(hydrated.CurrentToken.Raw))
	}
	if hydrated.PreviousTokens[0].RefreshToken != "" {
		t.Fatalf("LoadWithSecrets should not hydrate history entries eagerly: %#v", hydrated.PreviousTokens[0])
	}

	// LoadWithHistorySecrets hydrates per-entry historical refresh tokens.
	withHistory, err := LoadWithHistorySecrets(path, store)
	if err != nil {
		t.Fatal(err)
	}
	if withHistory.PreviousTokens[0].RefreshToken != "refresh-old" {
		t.Fatalf("hydrated historical refresh token mismatch: %#v", withHistory.PreviousTokens[0])
	}
}

func TestSaveWithSecretsBoundedSizeAcrossJWTRotations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rotate.json")
	store := &macOSCappedStore{
		MemoryStore: secretstore.NewMemoryStore(),
		maxCmdLen:   4096,
	}

	st := &State{
		Discovery: &DiscoveryState{ServerURL: "https://mcp.example.com/mcp"},
		Client:    &ClientState{ClientID: "c1", ClientSecret: "client-secret-value"},
	}

	// Simulate 10 rotations with ~1.2 KB incompressible JWT access tokens and Raw payloads.
	var wantRefreshes []string
	for i := range 10 {
		access := randomJWT(t, 900) // ~1225 bytes
		refresh := fmt.Sprintf("refresh-token-%02d-%s", i, randomJWT(t, 96))
		wantRefreshes = append(wantRefreshes, refresh)
		SetToken(st, TokenState{
			AccessToken:  access,
			RefreshToken: refresh,
			TokenType:    "Bearer",
			Raw:          json.RawMessage(fmt.Sprintf(`{"access_token":%q,"refresh_token":%q}`, access, refresh)),
		})
		if err := SaveWithSecrets(path, st, store); err != nil {
			t.Fatalf("rotation %d SaveWithSecrets failed macOS 4096-byte cap: %v", i, err)
		}
		// Reload via primary-only LoadWithSecrets between rotations (matching rotate/call).
		var err error
		st, err = LoadWithSecrets(path, store)
		if err != nil {
			t.Fatalf("rotation %d LoadWithSecrets failed: %v", i, err)
		}
	}

	// All 9 previous refresh tokens + current refresh token must be recoverable.
	full, err := LoadWithHistorySecrets(path, store)
	if err != nil {
		t.Fatal(err)
	}
	if len(full.PreviousTokens) != 9 {
		t.Fatalf("PreviousTokens = %d, want 9", len(full.PreviousTokens))
	}
	for i := range 9 {
		if full.PreviousTokens[i].RefreshToken != wantRefreshes[i] {
			t.Fatalf("PreviousTokens[%d].RefreshToken mismatch", i)
		}
	}
	if full.CurrentToken.RefreshToken != wantRefreshes[9] {
		t.Fatalf("CurrentToken.RefreshToken mismatch")
	}

	// ClearSecrets must remove primary item and every per-entry prev/<n> item.
	secretID := full.SecretID
	if err := ClearSecrets(path, full, store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(secretID); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("primary secret %q still present: %v", secretID, err)
	}
	for i := range 9 {
		acct := prevSecretAccount(secretID, i)
		if _, err := store.Get(acct); !errors.Is(err, secretstore.ErrNotFound) {
			t.Fatalf("historical secret %q still present: %v", acct, err)
		}
	}
}

func TestLegacyPlaintextFileMigratesOnSaveWithSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.json")
	legacy := &State{
		Discovery: &DiscoveryState{ServerURL: "https://mcp.example.com/mcp"},
		CurrentToken: &TokenState{
			AccessToken:  "legacy-access",
			RefreshToken: "legacy-refresh",
			TokenType:    "Bearer",
		},
	}
	if err := Save(path, legacy); err != nil {
		t.Fatal(err)
	}

	store := secretstore.NewMemoryStore()
	loaded, err := LoadWithSecrets(path, store)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.CurrentToken.AccessToken != "legacy-access" {
		t.Fatalf("legacy token not loaded: %#v", loaded.CurrentToken)
	}
	if err := SaveWithSecrets(path, loaded, store); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), "legacy-access") || strings.Contains(string(disk), "legacy-refresh") {
		t.Fatalf("legacy plaintext tokens remained on disk:\n%s", string(disk))
	}
	reloaded, err := LoadWithSecrets(path, store)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.CurrentToken.AccessToken != "legacy-access" || reloaded.CurrentToken.RefreshToken != "legacy-refresh" {
		t.Fatalf("migrated tokens missing from keyring: %#v", reloaded.CurrentToken)
	}
}

func TestClearSecretsAndErrorHandling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store := secretstore.NewMemoryStore()

	st := &State{
		Discovery: &DiscoveryState{ServerURL: "https://mcp.example.com/mcp"},
		Client:    &ClientState{ClientID: "c1", ClientSecret: "s1"},
	}
	SetToken(st, TokenState{AccessToken: "a0", RefreshToken: "r0"})
	SetToken(st, TokenState{AccessToken: "a1", RefreshToken: "r1"})
	if err := SaveWithSecrets(path, st, store); err != nil {
		t.Fatal(err)
	}
	secretID := st.SecretID

	// ClearSecrets must refuse to orphan a SecretID if store is nil.
	if err := ClearSecrets(path, st, nil); err == nil {
		t.Fatal("expected error calling ClearSecrets with nil store when SecretID is set")
	}
	if st.SecretID != secretID {
		t.Fatalf("SecretID mutated on error: got %q, want %q", st.SecretID, secretID)
	}

	// Failing store must leave SecretID untouched on disk.
	boom := errors.New("keyring unavailable")
	if err := ClearSecrets(path, st, failingStore{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("expected keyring error on ClearSecrets, got %v", err)
	}
	stillOnDisk, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if stillOnDisk.SecretID != secretID {
		t.Fatalf("SecretID cleared on disk despite keyring failure: %q", stillOnDisk.SecretID)
	}

	if err := ClearSecrets(path, st, store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(secretID); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("expected primary secret deleted from store, got err=%v", err)
	}
	if _, err := store.Get(prevSecretAccount(secretID, 0)); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("expected historical secret deleted from store, got err=%v", err)
	}
	if st.SecretID != "" || st.CurrentToken != nil || st.Client.ClientSecret != "" || st.Client.ClientID != "c1" {
		t.Fatalf("unexpected state after ClearSecrets: %#v", st)
	}

	// Failing store fails closed and never writes plaintext tokens to disk.
	failPath := filepath.Join(t.TempDir(), "fail.json")
	err = SaveWithSecrets(failPath, &State{
		CurrentToken: &TokenState{AccessToken: "top-secret"},
	}, failingStore{err: boom})
	if !errors.Is(err, boom) {
		t.Fatalf("expected keyring error, got %v", err)
	}
	if _, statErr := os.Stat(failPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected state file not written when keyring fails, statErr=%v", statErr)
	}
}
