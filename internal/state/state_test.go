package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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

func TestStateLoadsLegacyJSON(t *testing.T) {
	data := []byte(`{
		"server_url": "https://example.com/mcp",
		"protected_resource": {"metadata_url": "https://example.com/.well-known/oauth-protected-resource/mcp"},
		"auth_server": {"issuer": "https://example.com"},
		"token": {"access_token": "access-current", "refresh_token": "refresh-current"},
		"token_history": [{"access_token": "access-old", "refresh_token": "refresh-old"}]
	}`)

	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	if st.Discovery == nil {
		t.Fatal("legacy discovery fields were not loaded")
	}
	if st.Discovery.ServerURL != "https://example.com/mcp" {
		t.Fatalf("ServerURL = %q", st.Discovery.ServerURL)
	}
	if st.Discovery.Protected == nil || st.Discovery.Protected.MetadataURL == "" {
		t.Fatal("legacy protected resource metadata was not loaded")
	}
	if st.Discovery.AuthServer == nil || st.Discovery.AuthServer.Issuer != "https://example.com" {
		t.Fatalf("legacy auth server was not loaded: %#v", st.Discovery.AuthServer)
	}
	if st.CurrentToken == nil || st.CurrentToken.AccessToken != "access-current" {
		t.Fatalf("legacy token was not loaded: %#v", st.CurrentToken)
	}
	if len(st.PreviousTokens) != 1 || st.PreviousTokens[0].AccessToken != "access-old" {
		t.Fatalf("legacy token history was not loaded: %#v", st.PreviousTokens)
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
