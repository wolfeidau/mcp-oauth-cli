package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kong"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/wolfeidau/mcp-oauth-cli/internal/mcptest"
	"github.com/wolfeidau/mcp-oauth-cli/internal/secretstore"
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

func TestVersionFlag(t *testing.T) {
	type exitSentinel struct{ code int }

	var (
		cli      CLI
		out      bytes.Buffer
		exitCode = -1
	)
	parser, err := newParser(&cli,
		kong.Writers(&out, &out),
		kong.Exit(func(code int) { panic(exitSentinel{code: code}) }),
	)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			r := recover()
			if r == nil {
				return
			}
			s, ok := r.(exitSentinel)
			if !ok {
				panic(r)
			}
			exitCode = s.code
		}()
		_, err = parser.Parse([]string{"--version"})
	}()
	if err != nil {
		t.Fatal(err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if got, want := strings.TrimSpace(out.String()), versionString(version, commit, date); got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
	if got := versionString("", "", ""); got != "dev (none, unknown)" {
		t.Fatalf("versionString defaults = %q, want %q", got, "dev (none, unknown)")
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

	store := secretstore.NewMemoryStore()
	rt := &Runtime{
		Stdout:      io.Discard,
		Stderr:      io.Discard,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Client:      client,
		Version:     "test",
		SecretStore: store,
	}
	err := (&CallCmd{Method: "ping"}).Run(context.Background(), &CLI{State: stateFile, Format: "text"}, rt)
	if err == nil {
		t.Fatal("expected error when retry refresh fails")
	}
	if !errors.Is(err, mcptest.ErrSavedTokenRejected) {
		t.Fatalf("error does not wrap ErrSavedTokenRejected: %v", err)
	}

	loaded, err := state.LoadWithSecrets(stateFile, store)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.CurrentToken == nil || loaded.CurrentToken.RefreshToken != "rotated-refresh" {
		t.Fatalf("proactively rotated refresh token was lost: %#v", loaded.CurrentToken)
	}
	diskOnly, err := state.Load(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if diskOnly.CurrentToken.RefreshToken != "" {
		t.Fatalf("expected scrubbed refresh token on disk, got %q", diskOnly.CurrentToken.RefreshToken)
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
		Stdout:      &out,
		Stderr:      io.Discard,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Client:      httpClient,
		SecretStore: secretstore.NewMemoryStore(),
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
	rt := &Runtime{Stdout: &out, Stderr: io.Discard, Logger: newLogger(io.Discard, "debug", "json"), Client: httpClient, SecretStore: secretstore.NewMemoryStore()}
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

func TestRotateCmdSuccessAndFailures(t *testing.T) {
	baseState := func(t *testing.T) string {
		t.Helper()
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
			RotationAttempts: []state.RotationAttempt{
				{Iteration: 99, BeforeFingerprint: "prior-run", Rotated: true},
			},
		}
		state.SetToken(st, state.TokenState{AccessToken: "access-1", RefreshToken: "refresh-1", TokenType: "Bearer"})
		if err := state.Save(stateFile, st); err != nil {
			t.Fatal(err)
		}
		return stateFile
	}

	if err := (&RotateCmd{Iterations: 0}).Run(context.Background(), &CLI{State: baseState(t)}, &Runtime{Stdout: io.Discard, SecretStore: secretstore.NewMemoryStore()}); err == nil {
		t.Fatal("expected error for iterations < 1")
	}

	// Pre-refresh MCP call failure persists a failed RotationAttempt.
	failFile := baseState(t)
	failClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, errors.New("mcp unreachable")
		}),
	}
	failRT := &Runtime{Stdout: io.Discard, Stderr: io.Discard, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Client: failClient, Version: "test", SecretStore: secretstore.NewMemoryStore()}
	if err := (&RotateCmd{Iterations: 1, Delay: 0, Method: "tools/list"}).Run(context.Background(), &CLI{State: failFile}, failRT); err == nil || !strings.Contains(err.Error(), "mcp unreachable") {
		t.Fatalf("pre-refresh failure error = %v", err)
	}
	loadedFail, err := state.Load(failFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(loadedFail.RotationAttempts) != 2 || loadedFail.RotationAttempts[1].Error == "" || loadedFail.RotationAttempts[1].BeforeFingerprint != state.Fingerprint("access-1") {
		t.Fatalf("failed rotation attempt not persisted: %#v", loadedFail.RotationAttempts)
	}

	// Full rotation flow using an in-memory MCP StreamableHTTPHandler (no sockets):
	// Iteration 1 rotates access-1 -> access-2 (Rotated: true),
	// Iteration 2 reuses access-2 -> access-2 (Rotated: false).
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "test-mcp", Version: "1.0.0"}, nil)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, &mcp.StreamableHTTPOptions{Stateless: true})
	refreshCount := 0
	okClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://auth.example.com/token" {
				refreshCount++
				if refreshCount == 1 {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"access_token":"access-2","refresh_token":"refresh-2","token_type":"Bearer"}`)),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"access-2","refresh_token":"refresh-3","token_type":"Bearer"}`)),
				}, nil
			}
			rec := httptest.NewRecorder()
			mcpHandler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	okFile := baseState(t)
	okStore := secretstore.NewMemoryStore()
	var out bytes.Buffer
	okRT := &Runtime{Stdout: &out, Stderr: io.Discard, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Client: okClient, Version: "test", SecretStore: okStore}
	if err := (&RotateCmd{Iterations: 2, Delay: 0, Method: "tools/list"}).Run(context.Background(), &CLI{State: okFile}, okRT); err != nil {
		t.Fatal(err)
	}

	var runAttempts []state.RotationAttempt
	if err := json.Unmarshal(out.Bytes(), &runAttempts); err != nil {
		t.Fatal(err)
	}
	if len(runAttempts) != 2 {
		t.Fatalf("stdout attempts length = %d, want 2 (current run only)", len(runAttempts))
	}
	if !runAttempts[0].Rotated || runAttempts[0].BeforeFingerprint != state.Fingerprint("access-1") || runAttempts[0].AfterFingerprint != state.Fingerprint("access-2") {
		t.Fatalf("unexpected iteration 1 attempt: %#v", runAttempts[0])
	}
	if runAttempts[1].Rotated || runAttempts[1].BeforeFingerprint != state.Fingerprint("access-2") || runAttempts[1].AfterFingerprint != state.Fingerprint("access-2") {
		t.Fatalf("unexpected iteration 2 attempt: %#v", runAttempts[1])
	}

	loadedOK, err := state.LoadWithSecrets(okFile, okStore)
	if err != nil {
		t.Fatal(err)
	}
	if len(loadedOK.RotationAttempts) != 3 {
		t.Fatalf("persisted RotationAttempts = %d, want 3 (1 prior + 2 new)", len(loadedOK.RotationAttempts))
	}
	if loadedOK.CurrentToken == nil || loadedOK.CurrentToken.RefreshToken != "refresh-3" {
		t.Fatalf("persisted CurrentToken = %#v", loadedOK.CurrentToken)
	}
}

func TestCheckOldRefreshTokensCmd(t *testing.T) {
	newState := func(t *testing.T) string {
		t.Helper()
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
		return stateFile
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

	// Limit: 1 must truncate the two non-empty historical tokens to 1, plus current.
	limitedFile := newState(t)
	var limitedOut bytes.Buffer
	rt := &Runtime{Stdout: &limitedOut, Stderr: io.Discard, Logger: newLogger(io.Discard, "warn", "text"), Client: httpClient, SecretStore: secretstore.NewMemoryStore()}
	if err := (&CheckOldRefreshTokensCmd{Limit: 1, IncludeCurrent: true}).Run(context.Background(), &CLI{State: limitedFile, Format: "json"}, rt); err != nil {
		t.Fatal(err)
	}
	var limitedChecks []state.OldRefreshTokenCheck
	if err := json.Unmarshal(limitedOut.Bytes(), &limitedChecks); err != nil {
		t.Fatal(err)
	}
	if len(limitedChecks) != 2 || limitedChecks[0].HistoryIndex != 0 || limitedChecks[1].HistoryIndex != -1 {
		t.Fatalf("Limit: 1 checks = %#v, want [history 0, current -1]", limitedChecks)
	}
	loadedLimited, err := state.Load(limitedFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(loadedLimited.OldRefreshChecks) != 2 {
		t.Fatalf("persisted OldRefreshChecks = %d, want 2", len(loadedLimited.OldRefreshChecks))
	}

	// Limit: 0 tests all non-empty historical tokens (skipping index 1) plus current.
	allFile := newState(t)
	var out bytes.Buffer
	rt.Stdout = &out
	if err := (&CheckOldRefreshTokensCmd{Limit: 0, IncludeCurrent: true}).Run(context.Background(), &CLI{State: allFile, Format: "json"}, rt); err != nil {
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
	loadedAll, err := state.Load(allFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(loadedAll.OldRefreshChecks) != 3 {
		t.Fatalf("persisted OldRefreshChecks = %d, want 3", len(loadedAll.OldRefreshChecks))
	}

	// Empty history without --include-current must fail.
	emptyFile := filepath.Join(t.TempDir(), "empty.json")
	if err := (&CheckOldRefreshTokensCmd{}).Run(context.Background(), &CLI{State: emptyFile}, rt); err == nil {
		t.Fatal("expected error with no historical tokens")
	}
}

func TestSecretStoreModesAndLogout(t *testing.T) {
	dir := t.TempDir()
	keyringFile := filepath.Join(dir, "keyring.json")
	store := secretstore.NewMemoryStore()

	st := &state.State{
		Discovery: &state.DiscoveryState{ServerURL: "https://mcp.example.com/mcp"},
		Client:    &state.ClientState{ClientID: "c1", ClientSecret: "c-secret"},
	}
	state.SetToken(st, state.TokenState{AccessToken: "a1", RefreshToken: "r1", TokenType: "Bearer"})
	if err := state.SaveWithSecrets(keyringFile, st, store); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	rt := &Runtime{Stdout: &out, Stderr: io.Discard, SecretStore: store}
	cli := &CLI{State: keyringFile, SecretStore: "keyring", Format: "json"}

	// Redacted show displays fingerprints without needing raw secrets on disk.
	if err := (&ShowCmd{DumpSensitive: false}).Run(cli, rt); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), state.Redacted("a1")) || strings.Contains(out.String(), `"a1"`) {
		t.Fatalf("unexpected redacted show output:\n%s", out.String())
	}

	// Logout clears keyring entry and state secrets while preserving discovery and client_id.
	out.Reset()
	if err := (&LogoutCmd{}).Run(cli, rt); err != nil {
		t.Fatal(err)
	}
	var logoutOut map[string]any
	if err := json.Unmarshal(out.Bytes(), &logoutOut); err != nil {
		t.Fatal(err)
	}
	if logoutOut["cleared_keyring"] != true {
		t.Fatalf("expected cleared_keyring=true, got %#v", logoutOut)
	}
	afterLogout, err := state.Load(keyringFile)
	if err != nil {
		t.Fatal(err)
	}
	if afterLogout.SecretID != "" || afterLogout.CurrentToken != nil || afterLogout.Client == nil || afterLogout.Client.ClientID != "c1" {
		t.Fatalf("unexpected state after logout: %#v", afterLogout)
	}

	// Explicit --secret-store=file keeps raw tokens on disk without writing to keyring.
	fileModePath := filepath.Join(dir, "file.json")
	fileCLI := &CLI{State: fileModePath, SecretStore: "file"}
	fileState := &state.State{
		Discovery: &state.DiscoveryState{ServerURL: "https://mcp.example.com/mcp"},
	}
	state.SetToken(fileState, state.TokenState{AccessToken: "file-access", RefreshToken: "file-refresh"})
	if err := rt.saveState(fileCLI, fileModePath, fileState); err != nil {
		t.Fatal(err)
	}
	diskLoaded, err := state.Load(fileModePath)
	if err != nil {
		t.Fatal(err)
	}
	if diskLoaded.SecretID != "" || diskLoaded.CurrentToken == nil || diskLoaded.CurrentToken.AccessToken != "file-access" {
		t.Fatalf("file secret-store did not persist raw token on disk: %#v", diskLoaded)
	}

	// Mixed mode: state created in keyring mode, logout invoked with --secret-store=file
	// must still delete keyring secrets (or fail without clearing SecretID if unreachable).
	mixedFile := filepath.Join(dir, "mixed.json")
	mixedStore := secretstore.NewMemoryStore()
	mixedState := &state.State{
		Discovery: &state.DiscoveryState{ServerURL: "https://mcp.example.com/mcp"},
		Client:    &state.ClientState{ClientID: "c2", ClientSecret: "s2"},
	}
	state.SetToken(mixedState, state.TokenState{AccessToken: "a-prev", RefreshToken: "r-prev"})
	state.SetToken(mixedState, state.TokenState{AccessToken: "a-curr", RefreshToken: "r-curr"})
	if err := state.SaveWithSecrets(mixedFile, mixedState, mixedStore); err != nil {
		t.Fatal(err)
	}
	mixedSecretID := mixedState.SecretID

	// Unreachable keyring must fail without clearing SecretID on disk.
	brokenRT := &Runtime{Stdout: io.Discard, Stderr: io.Discard, SecretStore: failingSecretStore{err: errors.New("dbus unavailable")}}
	if err := (&LogoutCmd{}).Run(&CLI{State: mixedFile, SecretStore: "file", Format: "json"}, brokenRT); err == nil {
		t.Fatal("expected logout in file mode to fail when keyring is unreachable for keyring-backed state")
	}
	preserved, err := state.Load(mixedFile)
	if err != nil {
		t.Fatal(err)
	}
	if preserved.SecretID != mixedSecretID {
		t.Fatalf("SecretID was cleared despite keyring failure: got %q, want %q", preserved.SecretID, mixedSecretID)
	}

	// Reachable keyring deletes both primary and historical entries even with --secret-store=file.
	out.Reset()
	mixedRT := &Runtime{Stdout: &out, Stderr: io.Discard, SecretStore: mixedStore}
	if err := (&LogoutCmd{}).Run(&CLI{State: mixedFile, SecretStore: "file", Format: "json"}, mixedRT); err != nil {
		t.Fatal(err)
	}
	if _, err := mixedStore.Get(mixedSecretID); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("primary keyring secret still present after mixed-mode logout: %v", err)
	}
	if _, err := mixedStore.Get(mixedSecretID + "/prev/0"); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("historical keyring secret still present after mixed-mode logout: %v", err)
	}
	clearedMixed, err := state.Load(mixedFile)
	if err != nil {
		t.Fatal(err)
	}
	if clearedMixed.SecretID != "" || clearedMixed.CurrentToken != nil {
		t.Fatalf("unexpected state after mixed-mode logout: %#v", clearedMixed)
	}
}

type failingSecretStore struct{ err error }

func (f failingSecretStore) Get(string) (string, error) { return "", f.err }
func (f failingSecretStore) Set(string, string) error   { return f.err }
func (f failingSecretStore) Delete(string) error        { return f.err }

func TestNewLoggerLevelsAndFormats(t *testing.T) {
	levelCases := []struct {
		level     string
		wantDebug bool
		wantInfo  bool
		wantWarn  bool
		wantError bool
	}{
		{level: "debug", wantDebug: true, wantInfo: true, wantWarn: true, wantError: true},
		{level: "info", wantDebug: false, wantInfo: true, wantWarn: true, wantError: true},
		{level: "warn", wantDebug: false, wantInfo: false, wantWarn: true, wantError: true},
		{level: "error", wantDebug: false, wantInfo: false, wantWarn: false, wantError: true},
		{level: "unknown", wantDebug: false, wantInfo: true, wantWarn: true, wantError: true},
	}

	for _, tc := range levelCases {
		for _, format := range []string{"text", "json"} {
			var buf bytes.Buffer
			logger := newLogger(&buf, tc.level, format)
			logger.Debug("msg-debug")
			logger.Info("msg-info")
			logger.Warn("msg-warn")
			logger.Error("msg-error")

			out := buf.String()
			if strings.Contains(out, "msg-debug") != tc.wantDebug {
				t.Fatalf("level=%s format=%s debug mismatch:\n%s", tc.level, format, out)
			}
			if strings.Contains(out, "msg-info") != tc.wantInfo {
				t.Fatalf("level=%s format=%s info mismatch:\n%s", tc.level, format, out)
			}
			if strings.Contains(out, "msg-warn") != tc.wantWarn {
				t.Fatalf("level=%s format=%s warn mismatch:\n%s", tc.level, format, out)
			}
			if strings.Contains(out, "msg-error") != tc.wantError {
				t.Fatalf("level=%s format=%s error mismatch:\n%s", tc.level, format, out)
			}

			lines := strings.Split(strings.TrimSpace(out), "\n")
			if format == "json" {
				var entry map[string]any
				if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
					t.Fatalf("level=%s json format invalid JSON %q: %v", tc.level, lines[0], err)
				}
				if entry["msg"] == nil || entry["level"] == nil {
					t.Fatalf("json log entry missing fields: %#v", entry)
				}
			} else if !strings.Contains(lines[0], "level=") || !strings.Contains(lines[0], "msg=") {
				t.Fatalf("text log entry unexpected format: %q", lines[0])
			}
		}
	}
}
