package state

import (
	"encoding/json"
	"errors"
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
			Raw:          json.RawMessage(`{"access_token":"access-current"}`),
		},
		PreviousTokens: []TokenState{
			{
				AccessToken:  "access-old",
				RefreshToken: "refresh-old",
				TokenType:    "Bearer",
				Raw:          json.RawMessage(`{"access_token":"access-old"}`),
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

	// LoadWithSecrets hydrates all secrets back from the store.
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
	if string(hydrated.CurrentToken.Raw) != `{"access_token":"access-current"}` {
		t.Fatalf("hydrated raw mismatch: %s", string(hydrated.CurrentToken.Raw))
	}
	if hydrated.PreviousTokens[0].AccessToken != "access-old" || hydrated.PreviousTokens[0].RefreshToken != "refresh-old" {
		t.Fatalf("hydrated previous token mismatch: %#v", hydrated.PreviousTokens[0])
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
		CurrentToken: &TokenState{
			AccessToken:  "a1",
			RefreshToken: "r1",
		},
	}
	if err := SaveWithSecrets(path, st, store); err != nil {
		t.Fatal(err)
	}
	secretID := st.SecretID

	if err := ClearSecrets(path, st, store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(secretID); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("expected secret deleted from store, got err=%v", err)
	}
	if st.SecretID != "" || st.CurrentToken != nil || st.Client.ClientSecret != "" || st.Client.ClientID != "c1" {
		t.Fatalf("unexpected state after ClearSecrets: %#v", st)
	}

	// Failing store fails closed and never writes plaintext tokens to disk.
	failPath := filepath.Join(t.TempDir(), "fail.json")
	boom := errors.New("keyring unavailable")
	err := SaveWithSecrets(failPath, &State{
		CurrentToken: &TokenState{AccessToken: "top-secret"},
	}, failingStore{err: boom})
	if !errors.Is(err, boom) {
		t.Fatalf("expected keyring error, got %v", err)
	}
	if _, statErr := os.Stat(failPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected state file not written when keyring fails, statErr=%v", statErr)
	}
}
