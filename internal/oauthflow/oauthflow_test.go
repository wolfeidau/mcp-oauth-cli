package oauthflow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestProtectedResourceMetadataURLs(t *testing.T) {
	got, err := protectedResourceMetadataURLs("https://example.com/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("candidate count = %d, want 2", len(got))
	}
	if got[0].metadataURL != "https://example.com/.well-known/oauth-protected-resource/mcp" {
		t.Fatalf("first metadata URL = %q", got[0].metadataURL)
	}
	if got[0].resourceURL != "https://example.com/mcp" {
		t.Fatalf("first resource URL = %q", got[0].resourceURL)
	}
	if got[1].metadataURL != "https://example.com/.well-known/oauth-protected-resource" {
		t.Fatalf("second metadata URL = %q", got[1].metadataURL)
	}
	if got[1].resourceURL != "https://example.com" {
		t.Fatalf("second resource URL = %q", got[1].resourceURL)
	}

	root, err := protectedResourceMetadataURLs("https://example.com/?foo=bar#frag")
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 1 {
		t.Fatalf("root candidate count = %d, want 1", len(root))
	}
	if root[0].metadataURL != "https://example.com/.well-known/oauth-protected-resource" {
		t.Fatalf("root metadata URL = %q", root[0].metadataURL)
	}
	if root[0].resourceURL != "https://example.com" {
		t.Fatalf("root resource URL = %q", root[0].resourceURL)
	}

	withQuery, err := protectedResourceMetadataURLs("https://example.com/mcp?x=1#sec")
	if err != nil {
		t.Fatal(err)
	}
	if withQuery[0].metadataURL != "https://example.com/.well-known/oauth-protected-resource/mcp" {
		t.Fatalf("metadata URL kept query/fragment: %q", withQuery[0].metadataURL)
	}

	if _, err := protectedResourceMetadataURLs("not-a-url"); err == nil {
		t.Fatal("expected error for invalid URL")
	}
}

func TestCodeReceiverHandleRedirectAndGetAuthorizationCode(t *testing.T) {
	st := &state.State{}
	receiver := &codeReceiver{
		callbackPath: "/",
		authChan:     make(chan *auth.AuthorizationResult, 1),
		errChan:      make(chan error, 1),
		st:           st,
	}

	// Non-callback paths like /favicon.ico must be ignored with 404.
	favRec := httptest.NewRecorder()
	receiver.handleRedirect(favRec, httptest.NewRequest(http.MethodGet, "http://localhost:3142/favicon.ico", nil))
	if favRec.Code != http.StatusNotFound {
		t.Fatalf("/favicon.ico status = %d, want 404", favRec.Code)
	}

	// Valid callback with RFC 9207 iss parameter.
	rec := httptest.NewRecorder()
	receiver.handleRedirect(rec, httptest.NewRequest(http.MethodGet, "http://localhost:3142/?code=abc&state=xyz&iss=https%3A%2F%2Fauth.example.com", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("callback status = %d, want 200", rec.Code)
	}

	// Duplicate callback must not block or overwrite the first result.
	dupRec := httptest.NewRecorder()
	receiver.handleRedirect(dupRec, httptest.NewRequest(http.MethodGet, "http://localhost:3142/?code=other&state=other", nil))
	if dupRec.Code != http.StatusOK {
		t.Fatalf("duplicate callback status = %d, want 200", dupRec.Code)
	}

	got, err := receiver.getAuthorizationCode(context.Background(), &auth.AuthorizationArgs{URL: "https://auth.example.com/authorize"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Code != "abc" || got.State != "xyz" || got.Iss != "https://auth.example.com" {
		t.Fatalf("authorization result = %#v", got)
	}
	if st.Authorization == nil || st.Authorization.Code != "abc" || st.Authorization.State != "xyz" || st.Authorization.AuthURL != "https://auth.example.com/authorize" {
		t.Fatalf("saved authorization = %#v", st.Authorization)
	}
}

func TestCodeReceiverHandleRedirectOAuthError(t *testing.T) {
	receiver := &codeReceiver{
		callbackPath: "/callback",
		authChan:     make(chan *auth.AuthorizationResult, 1),
		errChan:      make(chan error, 1),
		st:           &state.State{},
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://localhost:3142/callback?error=access_denied&error_description=user+denied", nil)
	receiver.handleRedirect(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("error callback status = %d, want 400", rec.Code)
	}

	_, err := receiver.getAuthorizationCode(context.Background(), &auth.AuthorizationArgs{URL: "https://auth.example.com/authorize"})
	if err == nil || !strings.Contains(err.Error(), "access_denied") || !strings.Contains(err.Error(), "user denied") {
		t.Fatalf("expected OAuth error, got %v", err)
	}
}

func TestRefreshWithTokenAuthMethodsAndGetBody(t *testing.T) {
	tests := []struct {
		name           string
		client         *state.ClientState
		wantAuthHeader string
		wantClientID   string
		wantSecret     string
	}{
		{
			name: "basic auth RFC 6749 URL encoding",
			client: &state.ClientState{
				ClientID:                "id:with+chars",
				ClientSecret:            "sec/ret=1",
				TokenEndpointAuthMethod: "client_secret_basic",
			},
			wantAuthHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape("id:with+chars")+":"+url.QueryEscape("sec/ret=1"))),
		},
		{
			name: "client_secret_post sets form and GetBody",
			client: &state.ClientState{
				ClientID:                "client-post",
				ClientSecret:            "secret-post",
				TokenEndpointAuthMethod: "client_secret_post",
			},
			wantClientID: "client-post",
			wantSecret:   "secret-post",
		},
		{
			name: "public client with empty method defaults to none",
			client: &state.ClientState{
				ClientID: "public-client",
			},
			wantClientID: "public-client",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := &state.State{
				Discovery: &state.DiscoveryState{
					ServerURL: "https://mcp.example.com/mcp",
					AuthServer: &oauthex.AuthServerMeta{
						Issuer:        "https://auth.example.com",
						TokenEndpoint: "https://auth.example.com/token",
					},
				},
				Client: tt.client,
			}

			httpClient := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					if got := req.Header.Get("Authorization"); got != tt.wantAuthHeader {
						t.Fatalf("Authorization = %q, want %q", got, tt.wantAuthHeader)
					}
					bodyBytes, err := io.ReadAll(req.Body)
					if err != nil {
						t.Fatal(err)
					}
					if req.GetBody == nil {
						t.Fatal("req.GetBody is nil")
					}
					replayBody, err := req.GetBody()
					if err != nil {
						t.Fatal(err)
					}
					replayBytes, err := io.ReadAll(replayBody)
					if err != nil {
						t.Fatal(err)
					}
					if string(replayBytes) != string(bodyBytes) {
						t.Fatalf("GetBody mismatch: %q vs %q", string(replayBytes), string(bodyBytes))
					}
					vals, err := url.ParseQuery(string(bodyBytes))
					if err != nil {
						t.Fatal(err)
					}
					if vals.Get("client_id") != tt.wantClientID {
						t.Fatalf("form client_id = %q, want %q", vals.Get("client_id"), tt.wantClientID)
					}
					if vals.Get("client_secret") != tt.wantSecret {
						t.Fatalf("form client_secret = %q, want %q", vals.Get("client_secret"), tt.wantSecret)
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"access_token":"new-access","token_type":"Bearer","expires_in":3600}`)),
					}, nil
				}),
			}

			tok, err := RefreshWithToken(context.Background(), st, "old-refresh", httpClient)
			if err != nil {
				t.Fatal(err)
			}
			if tok.AccessToken != "new-access" || tok.RefreshToken != "old-refresh" {
				t.Fatalf("unexpected token: %#v", tok)
			}
		})
	}
}

func TestRefreshWithTokenValidationAndLimits(t *testing.T) {
	baseState := func(tokenEndpoint string) *state.State {
		return &state.State{
			Discovery: &state.DiscoveryState{
				AuthServer: &oauthex.AuthServerMeta{TokenEndpoint: tokenEndpoint},
			},
			Client: &state.ClientState{ClientID: "c1", TokenEndpointAuthMethod: "none"},
		}
	}

	if _, err := RefreshWithToken(context.Background(), baseState(""), "r1", nil); err == nil {
		t.Fatal("expected error for missing token_endpoint")
	}

	cases := []struct {
		name       string
		statusCode int
		body       string
		wantSubstr string
	}{
		{
			name:       "http 200 oauth error payload",
			statusCode: http.StatusOK,
			body:       `{"error":"invalid_grant","error_description":"token revoked"}`,
			wantSubstr: "invalid_grant: token revoked",
		},
		{
			name:       "http 200 missing access_token",
			statusCode: http.StatusOK,
			body:       `{"token_type":"Bearer"}`,
			wantSubstr: "missing access_token",
		},
		{
			name:       "non-2xx huge error body truncated",
			statusCode: http.StatusBadGateway,
			body:       strings.Repeat("x", maxErrorBodyBytes+500),
			wantSubstr: "...(truncated)",
		},
		{
			name:       "oversized response rejected",
			statusCode: http.StatusOK,
			body:       strings.Repeat("a", maxTokenResponseBytes+10),
			wantSubstr: "exceeded",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpClient := &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: tc.statusCode,
						Body:       io.NopCloser(strings.NewReader(tc.body)),
					}, nil
				}),
			}
			_, err := RefreshWithToken(context.Background(), baseState("https://auth.example.com/token"), "r1", httpClient)
			if err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantSubstr)
			}
		})
	}
}

func TestOpenBrowserRejectsNonHTTPSchemes(t *testing.T) {
	for _, raw := range []string{"file:///etc/passwd", "javascript:alert(1)", "ftp://example.com", "https://", ""} {
		if err := openBrowser(raw); err == nil {
			t.Fatalf("openBrowser(%q) succeeded, want error", raw)
		}
	}
}

type nilTokenHandler struct{}

func (nilTokenHandler) TokenSource(context.Context) (oauth2.TokenSource, error) {
	return oauth2.StaticTokenSource(nil), nil
}

func (nilTokenHandler) Authorize(context.Context, *http.Request, *http.Response) error {
	return nil
}

func TestTokenFromSourceGuards(t *testing.T) {
	if _, err := TokenFromSource(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil handler")
	}
	if _, err := TokenFromSource(context.Background(), nilTokenHandler{}); err == nil {
		t.Fatal("expected error for nil token")
	}
}

func TestTokenAuthMethodFromStyle(t *testing.T) {
	if got := tokenAuthMethodFromStyle(oauth2.AuthStyleInHeader, "sec"); got != "client_secret_basic" {
		t.Fatalf("got %q", got)
	}
	if got := tokenAuthMethodFromStyle(oauth2.AuthStyleInParams, "sec"); got != "client_secret_post" {
		t.Fatalf("got %q", got)
	}
	if got := tokenAuthMethodFromStyle(oauth2.AuthStyleInParams, ""); got != "none" {
		t.Fatalf("got %q", got)
	}
	if got := tokenAuthMethodFromStyle(oauth2.AuthStyleAutoDetect, ""); got != "none" {
		t.Fatalf("got %q", got)
	}
	if got := tokenAuthMethodFromStyle(oauth2.AuthStyleAutoDetect, "sec"); got != "client_secret_basic" {
		t.Fatalf("got %q", got)
	}
}

func TestDiscoverFallbackAndErrors(t *testing.T) {
	if _, err := Discover(context.Background(), "", nil); err == nil {
		t.Fatal("expected error for empty server URL")
	}

	// Path-scoped PRM returns 404; root PRM succeeds; auth server metadata returns 404 -> fallback endpoints.
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case "https://mcp.example.com/.well-known/oauth-protected-resource/mcp":
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("not found"))}, nil
			case "https://mcp.example.com/.well-known/oauth-protected-resource":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"resource":"https://mcp.example.com","authorization_servers":["https://auth.example.com/"]}`)),
				}, nil
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("not found"))}, nil
			}
		}),
	}

	res, err := Discover(context.Background(), "https://mcp.example.com/mcp", client)
	if err != nil {
		t.Fatal(err)
	}
	if res.MetadataURL != "https://mcp.example.com/.well-known/oauth-protected-resource" {
		t.Fatalf("MetadataURL = %q", res.MetadataURL)
	}
	if res.AuthServer == nil || res.AuthServer.TokenEndpoint != "https://auth.example.com/token" {
		t.Fatalf("fallback AuthServer = %#v", res.AuthServer)
	}

	// Empty authorization_servers must fail.
	noASClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"resource":"https://mcp.example.com","authorization_servers":[]}`)),
			}, nil
		}),
	}
	if _, err := Discover(context.Background(), "https://mcp.example.com", noASClient); err == nil {
		t.Fatal("expected error when authorization_servers is empty")
	}
}

func TestRegisterPreregisteredAndDynamic(t *testing.T) {
	if err := Register(context.Background(), &state.State{}, RegisterOptions{}, nil); err == nil {
		t.Fatal("expected error when auth server metadata is missing")
	}

	st := &state.State{
		Discovery: &state.DiscoveryState{
			AuthServer: &oauthex.AuthServerMeta{Issuer: "https://auth.example.com"},
		},
	}
	if err := Register(context.Background(), st, RegisterOptions{
		ClientID:                "pre-id",
		ClientSecret:            "pre-secret",
		TokenEndpointAuthMethod: "client_secret_post",
	}, nil); err != nil {
		t.Fatal(err)
	}
	if st.RedirectURL != "http://localhost:3142" {
		t.Fatalf("default RedirectURL = %q", st.RedirectURL)
	}
	if st.Client == nil || st.Client.Mode != "preregistered" || st.Client.ClientID != "pre-id" {
		t.Fatalf("unexpected preregistered client: %#v", st.Client)
	}

	// Dynamic registration without registration_endpoint must fail with --client-id guidance.
	stNoReg := &state.State{
		Discovery: &state.DiscoveryState{
			AuthServer: &oauthex.AuthServerMeta{Issuer: "https://auth.example.com"},
		},
	}
	if err := Register(context.Background(), stNoReg, RegisterOptions{}, nil); err == nil || !strings.Contains(err.Error(), "--client-id") {
		t.Fatalf("missing registration_endpoint error = %v, want substring %q", err, "--client-id")
	}

	// Dynamic registration succeeds and records client state.
	var gotBody oauthex.ClientRegistrationMetadata
	dynClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if err := json.NewDecoder(req.Body).Decode(&gotBody); err != nil {
				t.Fatal(err)
			}
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"client_id":"dyn-id","client_secret":"dyn-sec","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["http://localhost:4000"]}`)),
			}, nil
		}),
	}
	stDyn := &state.State{
		Discovery: &state.DiscoveryState{
			AuthServer: &oauthex.AuthServerMeta{
				Issuer:               "https://auth.example.com",
				RegistrationEndpoint: "https://auth.example.com/register",
			},
		},
	}
	if err := Register(context.Background(), stDyn, RegisterOptions{
		RedirectURL: "http://localhost:4000",
		Scopes:      []string{"mcp:read", "offline_access"},
	}, dynClient); err != nil {
		t.Fatal(err)
	}
	if gotBody.ClientName != "mcp-oauth-cli" || gotBody.Scope != "mcp:read offline_access" || !slices.Equal(gotBody.RedirectURIs, []string{"http://localhost:4000"}) {
		t.Fatalf("unexpected DCR payload: %#v", gotBody)
	}
	if stDyn.Client == nil ||
		stDyn.Client.Mode != "dynamic" ||
		stDyn.Client.ClientID != "dyn-id" ||
		stDyn.Client.ClientSecret != "dyn-sec" ||
		stDyn.Client.TokenEndpointAuthMethod != "client_secret_basic" ||
		stDyn.Client.Registration == nil ||
		stDyn.Client.Registration.ClientID != "dyn-id" {
		t.Fatalf("unexpected dynamic client state: %#v", stDyn.Client)
	}
}

func TestVerifyPKCES256(t *testing.T) {
	if VerifyPKCES256(nil) {
		t.Fatal("nil metadata should return false")
	}
	if VerifyPKCES256(&oauthex.AuthServerMeta{CodeChallengeMethodsSupported: []string{"plain"}}) {
		t.Fatal("plain only should return false")
	}
	if !VerifyPKCES256(&oauthex.AuthServerMeta{CodeChallengeMethodsSupported: []string{"plain", "s256"}}) {
		t.Fatal("case-insensitive s256 should return true")
	}
}

func TestRefreshAndResourceIndicator(t *testing.T) {
	if resourceIndicator(nil) != "" {
		t.Fatal("nil state resourceIndicator should be empty")
	}
	st := &state.State{
		Discovery: &state.DiscoveryState{
			ServerURL: "https://mcp.example.com/mcp",
			Protected: &state.ProtectedResourceState{
				Metadata: &oauthex.ProtectedResourceMetadata{Resource: "https://mcp.example.com/resource"},
			},
			AuthServer: &oauthex.AuthServerMeta{TokenEndpoint: "https://auth.example.com/token"},
		},
		Client: &state.ClientState{ClientID: "c1", TokenEndpointAuthMethod: "none"},
	}
	if got := resourceIndicator(st); got != "https://mcp.example.com/resource" {
		t.Fatalf("resourceIndicator = %q", got)
	}
	if _, err := Refresh(context.Background(), st, nil); err == nil {
		t.Fatal("expected error when current token is missing")
	}
	st.CurrentToken = &state.TokenState{AccessToken: "a1"}
	if _, err := Refresh(context.Background(), st, nil); err == nil {
		t.Fatal("expected error when refresh token is missing")
	}
	st.CurrentToken.RefreshToken = "r1"
	httpClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"access_token":"a2","refresh_token":"r2","token_type":"Bearer","expires_in":120}`)),
			}, nil
		}),
	}
	tok, err := Refresh(context.Background(), st, httpClient)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "a2" || tok.RefreshToken != "r2" || tok.Expiry.IsZero() {
		t.Fatalf("unexpected refreshed token: %#v", tok)
	}
}

type staticHandler struct {
	tok *oauth2.Token
	err error
}

func (h staticHandler) TokenSource(context.Context) (oauth2.TokenSource, error) {
	if h.err != nil {
		return nil, h.err
	}
	if h.tok == nil {
		return nil, nil
	}
	return oauth2.StaticTokenSource(h.tok), nil
}

func (staticHandler) Authorize(context.Context, *http.Request, *http.Response) error {
	return nil
}

func TestTokenFromSourceSuccessAndErrors(t *testing.T) {
	if _, err := TokenFromSource(context.Background(), staticHandler{err: errors.New("ts err")}); err == nil {
		t.Fatal("expected TokenSource error")
	}
	if _, err := TokenFromSource(context.Background(), staticHandler{}); err == nil {
		t.Fatal("expected nil TokenSource error")
	}
	tok := (&oauth2.Token{
		AccessToken:  "acc-1",
		RefreshToken: "ref-1",
		TokenType:    "Bearer",
	}).WithExtra(map[string]any{"scope": "mcp:read"})

	got, err := TokenFromSource(context.Background(), staticHandler{tok: tok})
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != "acc-1" || got.RefreshToken != "ref-1" || got.Scope != "mcp:read" || len(got.Raw) == 0 {
		t.Fatalf("unexpected TokenState: %#v", got)
	}
}

func TestCodeReceiverContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	receiver := &codeReceiver{
		authChan: make(chan *auth.AuthorizationResult, 1),
		errChan:  make(chan error, 1),
		st:       &state.State{},
	}
	if _, err := receiver.getAuthorizationCode(ctx, &auth.AuthorizationArgs{URL: "https://auth.example.com/auth"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
