package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kong"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/wolfeidau/mcp-oauth-cli/internal/mcptest"
	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestClientWithUserAgentAddsHeader(t *testing.T) {
	var got string
	base := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			got = req.Header.Get("User-Agent")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	client := clientWithUserAgent(base, "mcp-oauth-cli/9.9.9")
	resp, err := client.Get("https://example.com/test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if got != "mcp-oauth-cli/9.9.9" {
		t.Fatalf("User-Agent = %q, want %q", got, "mcp-oauth-cli/9.9.9")
	}
}

func TestClientWithUserAgentPreservesExplicitHeader(t *testing.T) {
	var got string
	base := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			got = req.Header.Get("User-Agent")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	client := clientWithUserAgent(base, "mcp-oauth-cli/9.9.9")
	req, err := http.NewRequest(http.MethodGet, "https://example.com/test", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "custom-client/1.2.3")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if got != "custom-client/1.2.3" {
		t.Fatalf("User-Agent = %q, want %q", got, "custom-client/1.2.3")
	}
}

func TestTokenNeedsRefresh(t *testing.T) {
	now := time.Date(2026, 7, 6, 3, 55, 0, 0, time.UTC)

	tests := []struct {
		name string
		tok  *state.TokenState
		want bool
	}{
		{
			name: "expired token with refresh token",
			tok:  &state.TokenState{RefreshToken: "refresh", Expiry: now.Add(-time.Minute)},
			want: true,
		},
		{
			name: "token expiring inside skew",
			tok:  &state.TokenState{RefreshToken: "refresh", Expiry: now.Add(30 * time.Second)},
			want: true,
		},
		{
			name: "valid token outside skew",
			tok:  &state.TokenState{RefreshToken: "refresh", Expiry: now.Add(2 * time.Minute)},
			want: false,
		},
		{
			name: "missing refresh token",
			tok:  &state.TokenState{Expiry: now.Add(-time.Minute)},
			want: false,
		},
		{
			name: "missing expiry",
			tok:  &state.TokenState{RefreshToken: "refresh"},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tokenNeedsRefresh(tt.tok, now); got != tt.want {
				t.Fatalf("tokenNeedsRefresh() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRedactedStateRedactsAllSecretsAndPreservesHistory(t *testing.T) {
	st := &state.State{
		Client: &state.ClientState{
			ClientID:     "client-1",
			ClientSecret: "top-secret",
			Registration: &oauthex.ClientRegistrationResponse{
				ClientID:     "client-1",
				ClientSecret: "reg-secret",
			},
		},
		Authorization: &state.AuthorizationState{
			AuthURL: "https://auth.example.com/authorize",
			Code:    "auth-code-secret",
			State:   "csrf-state",
		},
		CurrentToken: &state.TokenState{
			AccessToken:  "access-current",
			RefreshToken: "refresh-current",
			Raw:          []byte(`{"access_token":"access-current"}`),
		},
		PreviousTokens: []state.TokenState{
			{
				AccessToken:  "access-old",
				RefreshToken: "refresh-old",
				Raw:          []byte(`{"access_token":"access-old"}`),
			},
		},
	}

	got := redactedState(st)
	if got.Client.ClientSecret != state.Redacted("top-secret") {
		t.Fatalf("Client.ClientSecret = %q", got.Client.ClientSecret)
	}
	if got.Client.Registration.ClientSecret != state.Redacted("reg-secret") {
		t.Fatalf("Client.Registration.ClientSecret = %q", got.Client.Registration.ClientSecret)
	}
	if got.Authorization.Code != state.Redacted("auth-code-secret") {
		t.Fatalf("Authorization.Code = %q", got.Authorization.Code)
	}
	if got.CurrentToken.AccessToken != state.Redacted("access-current") || got.CurrentToken.Raw != nil {
		t.Fatalf("CurrentToken not redacted: %#v", got.CurrentToken)
	}
	if len(got.PreviousTokens) != 1 {
		t.Fatalf("PreviousTokens length = %d, want 1", len(got.PreviousTokens))
	}
	if got.PreviousTokens[0].AccessToken != state.Redacted("access-old") || got.PreviousTokens[0].RefreshToken != state.Redacted("refresh-old") || got.PreviousTokens[0].Raw != nil {
		t.Fatalf("PreviousTokens[0] not redacted: %#v", got.PreviousTokens[0])
	}

	// Ensure original state was not mutated.
	if st.Client.Registration.ClientSecret != "reg-secret" || st.Authorization.Code != "auth-code-secret" || st.PreviousTokens[0].AccessToken != "access-old" {
		t.Fatal("redactedState mutated original state")
	}
}

func TestShowCmdDumpSensitiveInTextMode(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")
	st := &state.State{}
	state.SetToken(st, state.TokenState{AccessToken: "secret-access", RefreshToken: "secret-refresh", TokenType: "Bearer"})
	if err := state.Save(stateFile, st); err != nil {
		t.Fatal(err)
	}

	cli := &CLI{State: stateFile, Format: "text"}
	var redactedOut bytes.Buffer
	if err := (&ShowCmd{DumpSensitive: false}).Run(cli, &Runtime{Stdout: &redactedOut}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(redactedOut.String(), "secret-access") {
		t.Fatalf("redacted text output leaked access token: %s", redactedOut.String())
	}

	var sensitiveOut bytes.Buffer
	if err := (&ShowCmd{DumpSensitive: true}).Run(cli, &Runtime{Stdout: &sensitiveOut}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sensitiveOut.String(), "secret-access") || !strings.Contains(sensitiveOut.String(), "secret-refresh") {
		t.Fatalf("dump-sensitive text output missing secrets: %s", sensitiveOut.String())
	}
}

func TestWriteOutputDeterministicOrder(t *testing.T) {
	var buf bytes.Buffer
	cli := &CLI{Format: "text"}
	err := writeOutput(cli, &buf, map[string]any{
		"zeta":  1,
		"alpha": 2,
		"mid":   3,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "alpha: 2\nmid: 3\nzeta: 1\n"
	if buf.String() != want {
		t.Fatalf("writeOutput = %q, want %q", buf.String(), want)
	}
}

func TestCheckOldRefreshTokensRejectsNegativeLimit(t *testing.T) {
	cli := &CLI{State: filepath.Join(t.TempDir(), "state.json")}
	err := (&CheckOldRefreshTokensCmd{Limit: -1}).Run(context.Background(), cli, &Runtime{Stdout: io.Discard})
	if err == nil {
		t.Fatal("expected error for negative limit")
	}
}

func TestKongContextBindingInvokesCommand(t *testing.T) {
	var cli CLI
	parser, err := kong.New(&cli, kong.Bind(&cli))
	if err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(t.TempDir(), "state.json")
	kctx, err := parser.Parse([]string{"--state", stateFile, "token"})
	if err != nil {
		t.Fatal(err)
	}
	kctx.BindTo(context.Background(), (*context.Context)(nil))

	var out bytes.Buffer
	if err := kctx.Run(&Runtime{Stdout: &out}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No token saved.") {
		t.Fatalf("unexpected token output: %q", out.String())
	}
}

func TestCallCmdSavesProactivelyRotatedTokenWhenRetryRefreshFails(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")
	st := &state.State{
		Discovery: &state.DiscoveryState{
			ServerURL: "https://mcp.example.com/mcp",
			AuthServer: &oauthex.AuthServerMeta{
				Issuer:        "https://auth.example.com",
				TokenEndpoint: "https://auth.example.com/token",
			},
		},
		Client: &state.ClientState{
			ClientID:                "client-1",
			TokenEndpointAuthMethod: "none",
		},
	}
	state.SetToken(st, state.TokenState{
		AccessToken:  "old-access",
		RefreshToken: "old-refresh",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Minute),
	})
	if err := state.Save(stateFile, st); err != nil {
		t.Fatal(err)
	}

	tokenCalls := 0
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case "https://auth.example.com/token":
				tokenCalls++
				if tokenCalls == 1 {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"access_token":"rotated-access","refresh_token":"rotated-refresh","token_type":"Bearer","expires_in":3600}`)),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`)),
				}, nil
			case "https://mcp.example.com/mcp":
				return &http.Response{
					StatusCode: http.StatusUnauthorized,
					Header:     http.Header{"WWW-Authenticate": []string{`Bearer error="invalid_token"`}},
					Body:       io.NopCloser(strings.NewReader("unauthorized")),
				}, nil
			default:
				t.Fatalf("unexpected request URL: %s", req.URL.String())
				return nil, nil
			}
		}),
	}

	rt := &Runtime{
		Stdout:  io.Discard,
		Stderr:  io.Discard,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Client:  client,
		Version: "test",
	}
	err := (&CallCmd{Method: "ping"}).Run(context.Background(), &CLI{State: stateFile, Format: "text"}, rt)
	if err == nil {
		t.Fatal("expected error when retry refresh fails")
	}
	if !errors.Is(err, mcptest.ErrSavedTokenRejected) {
		t.Fatalf("error does not wrap ErrSavedTokenRejected: %v", err)
	}

	loaded, err := state.Load(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.CurrentToken == nil || loaded.CurrentToken.RefreshToken != "rotated-refresh" {
		t.Fatalf("proactively rotated refresh token was lost: %#v", loaded.CurrentToken)
	}
}
