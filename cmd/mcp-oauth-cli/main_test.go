package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
			name: "nil token",
			tok:  nil,
			want: false,
		},
		{
			name: "exact skew boundary",
			tok:  &state.TokenState{RefreshToken: "refresh", Expiry: now.Add(time.Minute)},
			want: true,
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

	got := state.RedactState(st)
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
	parser, err := newParser(&cli)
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

func TestTransportInvariants(t *testing.T) {
	var gotUA string
	base := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotUA = req.Header.Get("User-Agent")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
		}),
	}
	client := clientWithUserAgent(base, "mcp-oauth-cli/1.0.0")
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gotUA != "mcp-oauth-cli/1.0.0" {
		t.Fatalf("got User-Agent = %q", gotUA)
	}
	if req.Header.Get("User-Agent") != "" {
		t.Fatalf("caller request header was mutated: %q", req.Header.Get("User-Agent"))
	}

	gotUA = ""
	noopClient := clientWithUserAgent(base, "")
	resp, err = noopClient.Get("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gotUA != "" {
		t.Fatalf("empty userAgent set header: %q", gotUA)
	}

	origTransport := http.DefaultClient.Transport
	wrappedDefault := clientWithUserAgent(nil, "mcp-oauth-cli/1.0.0")
	if wrappedDefault == http.DefaultClient || http.DefaultClient.Transport != origTransport {
		t.Fatal("clientWithUserAgent(nil, ...) mutated http.DefaultClient")
	}
}

func TestDiscoverAndRegisterCommands(t *testing.T) {
	dir := t.TempDir()
	outState := filepath.Join(dir, "custom.json")

	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case "https://mcp.example.com/.well-known/oauth-protected-resource/mcp":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"]}`)),
				}, nil
			case "https://auth.example.com/.well-known/oauth-authorization-server":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/authorize","token_endpoint":"https://auth.example.com/token","registration_endpoint":"https://auth.example.com/register","code_challenge_methods_supported":["S256"]}`)),
				}, nil
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("not found"))}, nil
			}
		}),
	}

	var out bytes.Buffer
	rt := &Runtime{
		Stdout: &out,
		Stderr: io.Discard,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Client: httpClient,
	}
	cli := &CLI{State: filepath.Join(dir, "default.json"), Format: "json"}

	if err := (&DiscoverCmd{Server: "https://mcp.example.com/mcp", Out: outState}).Run(context.Background(), cli, rt); err != nil {
		t.Fatal(err)
	}
	var discoverOut map[string]any
	if err := json.Unmarshal(out.Bytes(), &discoverOut); err != nil {
		t.Fatal(err)
	}
	if discoverOut["state"] != outState || discoverOut["pkce_s256"] != true {
		t.Fatalf("unexpected discover output: %#v", discoverOut)
	}

	out.Reset()
	cli.State = outState
	cli.Format = "text"
	if err := (&RegisterCmd{
		ClientID:                "my-client",
		ClientSecret:            "my-secret",
		TokenEndpointAuthMethod: "client_secret_basic",
	}).Run(context.Background(), cli, rt); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "client_id: my-client\n") || !strings.Contains(out.String(), "has_client_secret: true\n") {
		t.Fatalf("unexpected register text output:\n%s", out.String())
	}
}

func TestTokenAndShowJSONCommands(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")
	st := &state.State{
		Discovery: &state.DiscoveryState{
			ServerURL: "https://mcp.example.com/mcp",
			AuthServer: &oauthex.AuthServerMeta{
				Issuer:        "https://auth.example.com",
				TokenEndpoint: "https://auth.example.com/token",
			},
		},
		Client: &state.ClientState{ClientID: "c1", ClientSecret: "c-secret", TokenEndpointAuthMethod: "client_secret_post"},
	}
	state.SetToken(st, state.TokenState{AccessToken: "access-1", RefreshToken: "refresh-1", TokenType: "Bearer"})
	if err := state.Save(stateFile, st); err != nil {
		t.Fatal(err)
	}

	httpClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"access_token":"access-2","refresh_token":"refresh-2","token_type":"Bearer"}`)),
			}, nil
		}),
	}
	var out bytes.Buffer
	rt := &Runtime{Stdout: &out, Stderr: io.Discard, Logger: newLogger(io.Discard, "debug", "json"), Client: httpClient}
	cli := &CLI{State: stateFile, Format: "json"}

	if err := (&TokenCmd{Refresh: true, Export: true}).Run(context.Background(), cli, rt); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "access-2") || strings.Contains(out.String(), "refresh-2") || strings.Contains(out.String(), `"scope"`) || strings.Contains(out.String(), `"raw"`) {
		t.Fatalf("redacted token JSON leaked secret or non-omitted fields:\n%s", out.String())
	}

	out.Reset()
	if err := (&ShowCmd{DumpSensitive: false}).Run(cli, rt); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "c-secret") || strings.Contains(out.String(), "access-2") || strings.Contains(out.String(), "access-1") {
		t.Fatalf("redacted show JSON leaked secrets:\n%s", out.String())
	}

	out.Reset()
	if err := (&ShowCmd{DumpSensitive: true}).Run(cli, rt); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "c-secret") || !strings.Contains(out.String(), "access-2") {
		t.Fatalf("dump-sensitive show JSON missing secrets:\n%s", out.String())
	}
}

func TestRotateAndCheckOldRefreshTokensCommands(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")
	st := &state.State{
		Discovery: &state.DiscoveryState{
			ServerURL: "https://mcp.example.com/mcp",
			AuthServer: &oauthex.AuthServerMeta{
				Issuer:        "https://auth.example.com",
				TokenEndpoint: "https://auth.example.com/token",
			},
		},
		Client: &state.ClientState{ClientID: "c1", TokenEndpointAuthMethod: "none"},
	}
	state.SetToken(st, state.TokenState{AccessToken: "a1", RefreshToken: "r-old-1"})
	state.SetToken(st, state.TokenState{AccessToken: "a2", RefreshToken: ""})
	state.SetToken(st, state.TokenState{AccessToken: "a3", RefreshToken: "r-old-2"})
	state.SetToken(st, state.TokenState{AccessToken: "a4", RefreshToken: "r-current"})
	if err := state.Save(stateFile, st); err != nil {
		t.Fatal(err)
	}

	if err := (&RotateCmd{Iterations: 0}).Run(context.Background(), &CLI{State: stateFile}, &Runtime{Stdout: io.Discard}); err == nil {
		t.Fatal("expected error for iterations < 1")
	}

	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			bodyBytes, _ := io.ReadAll(req.Body)
			body := string(bodyBytes)
			if strings.Contains(body, "refresh_token=r-old-1") {
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Body:       io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`)),
				}, nil
			}
			if strings.Contains(body, "refresh_token=r-current") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"a5","refresh_token":"r-rotated"}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"access_token":"a-reused","refresh_token":"r-old-2"}`)),
			}, nil
		}),
	}

	var out bytes.Buffer
	rt := &Runtime{Stdout: &out, Stderr: io.Discard, Logger: newLogger(io.Discard, "warn", "text"), Client: httpClient}
	err := (&CheckOldRefreshTokensCmd{Limit: 2, IncludeCurrent: true}).Run(context.Background(), &CLI{State: stateFile, Format: "json"}, rt)
	if err != nil {
		t.Fatal(err)
	}

	var checks []state.OldRefreshTokenCheck
	if err := json.Unmarshal(out.Bytes(), &checks); err != nil {
		t.Fatal(err)
	}
	if len(checks) != 3 {
		t.Fatalf("checks length = %d, want 3 (skipped empty refresh token)", len(checks))
	}
	if checks[0].Usable || checks[0].HistoryIndex != 0 {
		t.Fatalf("unexpected check[0]: %#v", checks[0])
	}
	if !checks[1].Usable || !checks[1].RefreshTokenReused || checks[1].HistoryIndex != 2 {
		t.Fatalf("unexpected check[1]: %#v", checks[1])
	}
	if !checks[2].Usable || !checks[2].RefreshTokenRotated || checks[2].HistoryIndex != -1 {
		t.Fatalf("unexpected check[2]: %#v", checks[2])
	}

	// Empty history without --include-current must fail.
	emptyFile := filepath.Join(t.TempDir(), "empty.json")
	if err := (&CheckOldRefreshTokensCmd{}).Run(context.Background(), &CLI{State: emptyFile}, rt); err == nil {
		t.Fatal("expected error with no historical tokens")
	}
}

func TestNewLoggerLevelsAndFormats(t *testing.T) {
	for _, level := range []string{"debug", "info", "warn", "error", "unknown"} {
		for _, format := range []string{"text", "json"} {
			if logger := newLogger(io.Discard, level, format); logger == nil {
				t.Fatalf("newLogger(%q, %q) returned nil", level, format)
			}
		}
	}
}
