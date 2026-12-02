package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

func TestFingerprint(t *testing.T) {
	got := Fingerprint("secret-token")
	if got == "" {
		t.Fatal("Fingerprint returned empty string")
	}
	if len(got) != 16 {
		t.Fatalf("Fingerprint length = %d, want 16", len(got))
	}
	if got != Fingerprint("secret-token") {
		t.Fatal("Fingerprint is not stable")
	}
	if got == Fingerprint("another-token") {
		t.Fatal("Fingerprint should differ for different input")
	}
}

func TestSetTokenTracksHistoryAndFingerprints(t *testing.T) {
	st := &State{}
	SetToken(st, TokenState{AccessToken: "access-1", RefreshToken: "refresh-1"})
	if st.CurrentToken == nil {
		t.Fatal("Token was not set")
	}
	if st.CurrentToken.AccessFingerprint == "" || st.CurrentToken.RefreshFingerprint == "" {
		t.Fatal("token fingerprints were not populated")
	}

	firstFingerprint := st.CurrentToken.AccessFingerprint
	SetToken(st, TokenState{AccessToken: "access-2", RefreshToken: "refresh-2"})
	if len(st.PreviousTokens) != 1 {
		t.Fatalf("PreviousTokens length = %d, want 1", len(st.PreviousTokens))
	}
	if st.PreviousTokens[0].AccessFingerprint != firstFingerprint {
		t.Fatalf("history fingerprint = %q, want %q", st.PreviousTokens[0].AccessFingerprint, firstFingerprint)
	}
}

func TestStateSavesClearJSONKeys(t *testing.T) {
	st := &State{
		Discovery: &DiscoveryState{
			ServerURL: "https://example.com/mcp",
			Protected: &ProtectedResourceState{
				MetadataURL: "https://example.com/.well-known/oauth-protected-resource/mcp",
			},
		},
		CurrentToken:   &TokenState{AccessToken: "access-current"},
		PreviousTokens: []TokenState{{AccessToken: "access-old"}},
	}

	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var topLevel map[string]json.RawMessage
	if err := json.Unmarshal(data, &topLevel); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"discovery", "current_token", "previous_tokens"} {
		if _, ok := topLevel[want]; !ok {
			t.Fatalf("saved JSON missing %s: %s", want, string(data))
		}
	}
	for _, legacy := range []string{"server_url", "protected_resource", "auth_server", "token", "token_history"} {
		if _, ok := topLevel[legacy]; ok {
			t.Fatalf("saved JSON contains top-level legacy key %s: %s", legacy, string(data))
		}
	}
}

func TestSetToolsPersistsDefinitions(t *testing.T) {
	st := &State{}
	SetTools(st, []*mcp.Tool{{
		Name:        "weather",
		Description: "Get the weather for a location.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"location": map[string]any{"type": "string"},
			},
		},
	}})

	path := filepath.Join(t.TempDir(), "state.json")
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Tools) != 1 {
		t.Fatalf("Tools length = %d, want 1", len(loaded.Tools))
	}
	if loaded.Tools[0].Name != "weather" {
		t.Fatalf("tool name = %q, want %q", loaded.Tools[0].Name, "weather")
	}
	if loaded.ToolsListedAt.IsZero() {
		t.Fatal("ToolsListedAt was not populated")
	}
	schema, err := json.Marshal(loaded.Tools[0].InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	if string(schema) != `{"properties":{"location":{"type":"string"}},"type":"object"}` {
		t.Fatalf("input schema = %s", schema)
	}
}

func TestSetServerInstructionsPersistsText(t *testing.T) {
	st := &State{}
	SetServerInstructions(st, "Call the weather tool before answering forecast questions.")

	path := filepath.Join(t.TempDir(), "state.json")
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ServerInstructions != "Call the weather tool before answering forecast questions." {
		t.Fatalf("ServerInstructions = %q", loaded.ServerInstructions)
	}
	if loaded.ServerInstructionsAt.IsZero() {
		t.Fatal("ServerInstructionsAt was not populated")
	}
}

func TestSaveTightensPermissionsAndLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st := &State{}
	SetToken(st, TokenState{AccessToken: "secret-access"})
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("state file permissions = %o, want 0600", mode)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("unexpected files in state dir: %v", entries)
	}
}

func TestNilStateGuards(t *testing.T) {
	var st *State
	if err := st.RequireServer(); err == nil {
		t.Fatal("RequireServer on nil state should error")
	}
	if err := st.RequireAuthServer(); err == nil {
		t.Fatal("RequireAuthServer on nil state should error")
	}
	if err := st.RequireClient(); err == nil {
		t.Fatal("RequireClient on nil state should error")
	}
	if err := st.RequireToken(); err == nil {
		t.Fatal("RequireToken on nil state should error")
	}
	SetToken(nil, TokenState{AccessToken: "x"})
	SetTools(nil, nil)
	SetServerInstructions(nil, "x")
}

func TestLoadAndSaveEdgeCases(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "does-not-exist.json")
	st, err := Load(missingPath)
	if err != nil {
		t.Fatal(err)
	}
	if st == nil || st.Discovery != nil || st.CurrentToken != nil {
		t.Fatalf("expected empty state for missing file, got %#v", st)
	}

	badPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatal("expected error loading invalid JSON")
	}

	if err := Save(filepath.Join(t.TempDir(), "nil.json"), nil); err == nil {
		t.Fatal("expected error saving nil state")
	}
}

func TestRequireMethods(t *testing.T) {
	empty := &State{}
	if err := empty.RequireServer(); err == nil {
		t.Fatal("expected RequireServer error on empty state")
	}
	if err := empty.RequireAuthServer(); err == nil {
		t.Fatal("expected RequireAuthServer error on empty state")
	}
	if err := empty.RequireClient(); err == nil {
		t.Fatal("expected RequireClient error on empty state")
	}
	if err := empty.RequireToken(); err == nil {
		t.Fatal("expected RequireToken error on empty state")
	}

	populated := &State{
		Discovery: &DiscoveryState{
			ServerURL:  "https://mcp.example.com/mcp",
			AuthServer: &oauthex.AuthServerMeta{Issuer: "https://auth.example.com"},
		},
		Client:       &ClientState{ClientID: "c1"},
		CurrentToken: &TokenState{AccessToken: "a1"},
	}
	if err := populated.RequireServer(); err != nil {
		t.Fatal(err)
	}
	if err := populated.RequireAuthServer(); err != nil {
		t.Fatal(err)
	}
	if err := populated.RequireClient(); err != nil {
		t.Fatal(err)
	}
	if err := populated.RequireToken(); err != nil {
		t.Fatal(err)
	}
}

func TestEffectiveFingerprintsAndRedaction(t *testing.T) {
	if Fingerprint("") != "" || Redacted("") != "" {
		t.Fatal("empty secret should produce empty fingerprint and redaction")
	}
	var nilTok *TokenState
	if nilTok.EffectiveAccessFingerprint() != "" || nilTok.EffectiveRefreshFingerprint() != "" {
		t.Fatal("nil token should return empty fingerprints")
	}
	if RedactToken(nil) != nil || RedactState(nil) != nil {
		t.Fatal("redacting nil should return nil")
	}

	fallback := &TokenState{AccessToken: "a-raw", RefreshToken: "r-raw"}
	if got := fallback.EffectiveAccessFingerprint(); got != Fingerprint("a-raw") {
		t.Fatalf("EffectiveAccessFingerprint = %q, want %q", got, Fingerprint("a-raw"))
	}
	if got := fallback.EffectiveRefreshFingerprint(); got != Fingerprint("r-raw") {
		t.Fatalf("EffectiveRefreshFingerprint = %q, want %q", got, Fingerprint("r-raw"))
	}

	stored := &TokenState{
		AccessToken:        "a-raw",
		RefreshToken:       "r-raw",
		AccessFingerprint:  "stored-a",
		RefreshFingerprint: "stored-r",
		Raw:                json.RawMessage(`{"access_token":"a-raw"}`),
	}
	if stored.EffectiveAccessFingerprint() != "stored-a" || stored.EffectiveRefreshFingerprint() != "stored-r" {
		t.Fatal("stored fingerprints should take precedence")
	}
	redacted := RedactToken(stored)
	if redacted.AccessToken != Redacted("a-raw") || redacted.RefreshToken != Redacted("r-raw") || redacted.Raw != nil {
		t.Fatalf("unexpected RedactToken result: %#v", redacted)
	}
	if stored.AccessToken != "a-raw" || stored.Raw == nil {
		t.Fatal("RedactToken mutated input token")
	}
}
