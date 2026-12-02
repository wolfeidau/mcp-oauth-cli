package report

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, map[string]string{"key": "value"}); err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"key\": \"value\"\n}\n"
	if buf.String() != want {
		t.Fatalf("JSON() = %q, want %q", buf.String(), want)
	}
	if err := JSON(failingWriter{}, map[string]string{"a": "b"}); err == nil {
		t.Fatal("expected writer error")
	}
}

func TestTokenSummary(t *testing.T) {
	var nilBuf bytes.Buffer
	TokenSummary(&nilBuf, nil, false)
	if strings.TrimSpace(nilBuf.String()) != "No token saved." {
		t.Fatalf("nil TokenSummary = %q", nilBuf.String())
	}

	expiry := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	tok := &state.TokenState{
		AccessToken:  "access-secret",
		RefreshToken: "refresh-secret",
		TokenType:    "Bearer",
		Expiry:       expiry,
		Scope:        "mcp:read offline_access",
	}

	var redacted bytes.Buffer
	TokenSummary(&redacted, tok, false)
	out := redacted.String()
	if strings.Contains(out, "access-secret") || strings.Contains(out, "refresh-secret") {
		t.Fatalf("redacted TokenSummary leaked secrets:\n%s", out)
	}
	if !strings.Contains(out, "access_token: "+state.Redacted("access-secret")) {
		t.Fatalf("missing redacted access token:\n%s", out)
	}
	if !strings.Contains(out, "refresh_token: "+state.Redacted("refresh-secret")) {
		t.Fatalf("missing redacted refresh token:\n%s", out)
	}
	if !strings.Contains(out, "expiry: 2026-12-02T10:00:00Z") {
		t.Fatalf("missing expiry:\n%s", out)
	}
	if !strings.Contains(out, "scope: mcp:read offline_access") {
		t.Fatalf("missing scope:\n%s", out)
	}

	var sensitive bytes.Buffer
	TokenSummary(&sensitive, tok, true)
	if !strings.Contains(sensitive.String(), "access_token: access-secret") || !strings.Contains(sensitive.String(), "refresh_token: refresh-secret") {
		t.Fatalf("sensitive TokenSummary missing secrets:\n%s", sensitive.String())
	}

	// Fingerprint-only scrubbed token (stored in keyring) still displays redacted fingerprints.
	scrubbed := &state.TokenState{
		AccessFingerprint:  state.Fingerprint("access-secret"),
		RefreshFingerprint: state.Fingerprint("refresh-secret"),
		TokenType:          "Bearer",
	}
	var scrubbedOut bytes.Buffer
	TokenSummary(&scrubbedOut, scrubbed, false)
	if !strings.Contains(scrubbedOut.String(), "access_token: "+state.Redacted("access-secret")) ||
		!strings.Contains(scrubbedOut.String(), "refresh_token: "+state.Redacted("refresh-secret")) {
		t.Fatalf("scrubbed TokenSummary missing fingerprints:\n%s", scrubbedOut.String())
	}
}

func TestStateSummary(t *testing.T) {
	var nilBuf bytes.Buffer
	StateSummary(&nilBuf, nil, false)
	if nilBuf.Len() != 0 {
		t.Fatalf("nil StateSummary wrote %q", nilBuf.String())
	}

	st := &state.State{
		Discovery: &state.DiscoveryState{
			ServerURL: "https://mcp.example.com/mcp",
			Protected: &state.ProtectedResourceState{
				MetadataURL: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
			},
			AuthServer: &oauthex.AuthServerMeta{
				Issuer:                "https://auth.example.com",
				AuthorizationEndpoint: "https://auth.example.com/authorize",
				TokenEndpoint:         "https://auth.example.com/token",
				RegistrationEndpoint:  "https://auth.example.com/register",
			},
		},
		Client: &state.ClientState{
			ClientID: "client-1",
			Mode:     "dynamic",
		},
		CurrentToken: &state.TokenState{
			AccessToken: "secret-access",
			TokenType:   "Bearer",
		},
	}

	var redacted bytes.Buffer
	StateSummary(&redacted, st, false)
	for _, want := range []string{
		"server: https://mcp.example.com/mcp",
		"protected_resource_metadata: https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
		"issuer: https://auth.example.com",
		"authorization_endpoint: https://auth.example.com/authorize",
		"token_endpoint: https://auth.example.com/token",
		"registration_endpoint: https://auth.example.com/register",
		"client: client-1 (dynamic)",
		"access_token: " + state.Redacted("secret-access"),
	} {
		if !strings.Contains(redacted.String(), want) {
			t.Fatalf("StateSummary missing %q:\n%s", want, redacted.String())
		}
	}

	var sensitive bytes.Buffer
	StateSummary(&sensitive, st, true)
	if !strings.Contains(sensitive.String(), "access_token: secret-access") {
		t.Fatalf("sensitive StateSummary did not dump access token:\n%s", sensitive.String())
	}
}
