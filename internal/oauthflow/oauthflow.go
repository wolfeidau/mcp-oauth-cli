package oauthflow

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

const (
	defaultHTTPTimeout    = 30 * time.Second
	maxTokenResponseBytes = 1 << 20 // 1 MiB, matching golang.org/x/oauth2
	maxErrorBodyBytes     = 1024    // 1 KiB cap for persisted error bodies
)

type DiscoverResult struct {
	MetadataURL string
	Protected   *oauthex.ProtectedResourceMetadata
	AuthServer  *oauthex.AuthServerMeta
}

type RegisterOptions struct {
	RedirectURL             string
	ClientName              string
	Scopes                  []string
	ClientID                string
	ClientSecret            string
	TokenEndpointAuthMethod string
}

type AuthorizeOptions struct {
	CallbackPort int
	OpenBrowser  bool
	Out          io.Writer
	Logger       *slog.Logger
}

func Discover(ctx context.Context, serverURL string, client *http.Client) (*DiscoverResult, error) {
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	candidates, err := protectedResourceMetadataURLs("", serverURL)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, candidate := range candidates {
		prm, err := oauthex.GetProtectedResourceMetadata(ctx, candidate.metadataURL, candidate.resourceURL, client)
		if err != nil {
			lastErr = err
			continue
		}
		if prm == nil {
			continue
		}
		if len(prm.AuthorizationServers) == 0 {
			return nil, errors.New("protected resource metadata has no authorization_servers")
		}
		asm, err := auth.GetAuthServerMetadata(ctx, prm.AuthorizationServers[0], client)
		if err != nil {
			return nil, err
		}
		if asm == nil {
			asm = fallbackAuthServerMetadata(prm.AuthorizationServers[0])
		}
		return &DiscoverResult{MetadataURL: candidate.metadataURL, Protected: prm, AuthServer: asm}, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("protected resource metadata discovery failed: %w", lastErr)
	}
	return nil, errors.New("protected resource metadata discovery failed")
}

func Register(ctx context.Context, st *state.State, opts RegisterOptions, client *http.Client) error {
	if err := st.RequireAuthServer(); err != nil {
		return err
	}
	if opts.RedirectURL != "" {
		st.RedirectURL = opts.RedirectURL
	}
	if st.RedirectURL == "" {
		st.RedirectURL = "http://localhost:3142"
	}
	if opts.ClientID != "" {
		st.Client = &state.ClientState{
			Mode:                    "preregistered",
			ClientID:                opts.ClientID,
			ClientSecret:            opts.ClientSecret,
			TokenEndpointAuthMethod: opts.TokenEndpointAuthMethod,
		}
		return nil
	}
	if st.Discovery.AuthServer.RegistrationEndpoint == "" {
		return errors.New("authorization server has no registration_endpoint; pass --client-id for a pre-registered client")
	}
	meta := &oauthex.ClientRegistrationMetadata{
		RedirectURIs:  []string{st.RedirectURL},
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"},
		ClientName:    opts.ClientName,
		Scope:         strings.Join(opts.Scopes, " "),
	}
	if meta.ClientName == "" {
		meta.ClientName = "mcp-oauth-cli"
	}
	reg, err := oauthex.RegisterClient(ctx, st.Discovery.AuthServer.RegistrationEndpoint, meta, client)
	if err != nil {
		return err
	}
	st.Client = &state.ClientState{
		Mode:                    "dynamic",
		ClientID:                reg.ClientID,
		ClientSecret:            reg.ClientSecret,
		TokenEndpointAuthMethod: reg.TokenEndpointAuthMethod,
		Registration:            reg,
	}
	return nil
}

func BuildAuthorizationHandler(ctx context.Context, st *state.State, opts AuthorizeOptions, client *http.Client) (*auth.AuthorizationCodeHandler, func(), error) {
	if err := st.RequireServer(); err != nil {
		return nil, nil, err
	}
	receiver, resolvedRedirectURL, closeFn, err := newCodeReceiver(opts.CallbackPort, st.RedirectURL, st, opts)
	if err != nil {
		return nil, nil, err
	}
	if st.RedirectURL == "" {
		st.RedirectURL = resolvedRedirectURL
	}
	cfg := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL:              st.RedirectURL,
		AuthorizationCodeFetcher: receiver.getAuthorizationCode,
		RequestRefreshToken:      true,
		Client:                   client,
		NewTokenSource: func(tsCtx context.Context, oauthCfg *oauth2.Config, tok *oauth2.Token) (oauth2.TokenSource, error) {
			if (st.Client == nil || st.Client.ClientID == "") && oauthCfg != nil && oauthCfg.ClientID != "" {
				st.Client = &state.ClientState{
					Mode:                    "dynamic",
					ClientID:                oauthCfg.ClientID,
					ClientSecret:            oauthCfg.ClientSecret,
					TokenEndpointAuthMethod: tokenAuthMethodFromStyle(oauthCfg.Endpoint.AuthStyle, oauthCfg.ClientSecret),
				}
			}
			return oauthCfg.TokenSource(tsCtx, tok), nil
		},
	}
	if st.Client != nil && st.Client.ClientID != "" {
		cfg.PreregisteredClient = &oauthex.ClientCredentials{ClientID: st.Client.ClientID}
		if st.Client.ClientSecret != "" {
			cfg.PreregisteredClient.ClientSecretAuth = &oauthex.ClientSecretAuth{ClientSecret: st.Client.ClientSecret}
		}
	} else {
		cfg.DynamicClientRegistrationConfig = &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				RedirectURIs:  []string{st.RedirectURL},
				GrantTypes:    []string{"authorization_code", "refresh_token"},
				ResponseTypes: []string{"code"},
				ClientName:    "mcp-oauth-cli",
			},
		}
	}
	handler, err := auth.NewAuthorizationCodeHandler(cfg)
	if err != nil {
		closeFn()
		return nil, nil, err
	}
	_ = ctx
	return handler, closeFn, nil
}

func tokenAuthMethodFromStyle(style oauth2.AuthStyle, clientSecret string) string {
	switch style {
	case oauth2.AuthStyleInHeader:
		return "client_secret_basic"
	case oauth2.AuthStyleInParams:
		if clientSecret == "" {
			return "none"
		}
		return "client_secret_post"
	default:
		if clientSecret == "" {
			return "none"
		}
		return "client_secret_basic"
	}
}

func TokenFromSource(ctx context.Context, handler auth.OAuthHandler) (*state.TokenState, error) {
	if handler == nil {
		return nil, errors.New("oauth handler is nil")
	}
	ts, err := handler.TokenSource(ctx)
	if err != nil {
		return nil, err
	}
	if ts == nil {
		return nil, errors.New("oauth handler has no token source")
	}
	tok, err := ts.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, errors.New("oauth token source returned nil token")
	}
	return tokenStateFromOAuth(tok, nil), nil
}

func Refresh(ctx context.Context, st *state.State, client *http.Client) (*state.TokenState, error) {
	if err := st.RequireToken(); err != nil {
		return nil, err
	}
	if st.CurrentToken.RefreshToken == "" {
		return nil, errors.New("refresh token is missing; token rotation cannot be exercised")
	}
	return RefreshWithToken(ctx, st, st.CurrentToken.RefreshToken, client)
}

func RefreshWithToken(ctx context.Context, st *state.State, refreshToken string, client *http.Client) (*state.TokenState, error) {
	if err := st.RequireAuthServer(); err != nil {
		return nil, err
	}
	if st.Discovery.AuthServer.TokenEndpoint == "" {
		return nil, errors.New("authorization server metadata is missing token_endpoint")
	}
	if err := st.RequireClient(); err != nil {
		return nil, err
	}
	if refreshToken == "" {
		return nil, errors.New("refresh token is missing")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	if st.Discovery.Protected != nil && st.Discovery.Protected.Metadata != nil && st.Discovery.Protected.Metadata.Resource != "" {
		form.Set("resource", st.Discovery.Protected.Metadata.Resource)
	} else if st.Discovery.ServerURL != "" {
		form.Set("resource", st.Discovery.ServerURL)
	}
	basicAuthHeader := prepareClientAuth(form, st.Client)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, st.Discovery.AuthServer.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basicAuthHeader != "" {
		req.Header.Set("Authorization", basicAuthHeader)
	}
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxTokenResponseBytes {
		return nil, fmt.Errorf("refresh response exceeded %d bytes", maxTokenResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		errBody := string(body)
		if len(errBody) > maxErrorBodyBytes {
			errBody = errBody[:maxErrorBodyBytes] + "...(truncated)"
		}
		return nil, fmt.Errorf("refresh failed: status=%d body=%s", resp.StatusCode, errBody)
	}
	var parsed tokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	if parsed.Error != "" {
		if parsed.ErrorDescription != "" {
			return nil, fmt.Errorf("refresh failed: %s: %s", parsed.Error, parsed.ErrorDescription)
		}
		return nil, fmt.Errorf("refresh failed: %s", parsed.Error)
	}
	if parsed.AccessToken == "" {
		return nil, errors.New("refresh response missing access_token")
	}
	tok := parsed.toTokenState(body)
	if tok.RefreshToken == "" {
		tok.RefreshToken = refreshToken
	}
	return tok, nil
}

func VerifyPKCES256(asm *oauthex.AuthServerMeta) bool {
	if asm == nil {
		return false
	}
	for _, method := range asm.CodeChallengeMethodsSupported {
		if strings.EqualFold(method, "S256") {
			return true
		}
	}
	return false
}

func CodeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type metadataCandidate struct {
	metadataURL string
	resourceURL string
}

func protectedResourceMetadataURLs(metadataURL, resourceURL string) ([]metadataCandidate, error) {
	var urls []metadataCandidate
	if metadataURL != "" {
		urls = append(urls, metadataCandidate{metadataURL: metadataURL, resourceURL: resourceURL})
	}
	ru, err := url.Parse(resourceURL)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL %q: %w", resourceURL, err)
	}
	if ru.Scheme == "" || ru.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q: scheme and host are required", resourceURL)
	}
	mu := *ru
	mu.RawPath = ""
	mu.RawQuery = ""
	mu.Fragment = ""

	trimmedPath := strings.TrimLeft(ru.Path, "/")
	if trimmedPath != "" {
		mu.Path = "/.well-known/oauth-protected-resource/" + trimmedPath
		urls = append(urls, metadataCandidate{metadataURL: mu.String(), resourceURL: resourceURL})
	}

	rootResource := *ru
	rootResource.Path = ""
	rootResource.RawPath = ""
	rootResource.RawQuery = ""
	rootResource.Fragment = ""
	mu.Path = "/.well-known/oauth-protected-resource"
	urls = append(urls, metadataCandidate{metadataURL: mu.String(), resourceURL: rootResource.String()})
	return urls, nil
}

func fallbackAuthServerMetadata(issuer string) *oauthex.AuthServerMeta {
	return &oauthex.AuthServerMeta{
		Issuer:                issuer,
		AuthorizationEndpoint: strings.TrimRight(issuer, "/") + "/authorize",
		TokenEndpoint:         strings.TrimRight(issuer, "/") + "/token",
		RegistrationEndpoint:  strings.TrimRight(issuer, "/") + "/register",
	}
}

type codeReceiver struct {
	callbackPath string
	authChan     chan *auth.AuthorizationResult
	errChan      chan error
	once         sync.Once
	server       *http.Server
	st           *state.State
	opts         AuthorizeOptions
}

func newCodeReceiver(port int, redirectURL string, st *state.State, opts AuthorizeOptions) (*codeReceiver, string, func(), error) {
	callbackPath := "/"
	if redirectURL != "" {
		parsed, err := url.Parse(redirectURL)
		if err != nil {
			return nil, "", nil, fmt.Errorf("invalid redirect URL %q: %w", redirectURL, err)
		}
		if parsed.Path != "" {
			callbackPath = parsed.Path
		}
	}
	receiver := &codeReceiver{
		callbackPath: callbackPath,
		authChan:     make(chan *auth.AuthorizationResult, 1),
		errChan:      make(chan error, 1),
		st:           st,
		opts:         opts,
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return nil, "", nil, err
	}
	boundAddr := listener.Addr().String()
	if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
		boundAddr = fmt.Sprintf("localhost:%d", tcpAddr.Port)
	}
	resolvedRedirectURL := redirectURL
	if resolvedRedirectURL == "" {
		resolvedRedirectURL = "http://" + boundAddr
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", receiver.handleRedirect)
	receiver.server = &http.Server{
		Addr:              boundAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := receiver.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			receiver.deliverErr(err)
		}
	}()
	closeFn := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = receiver.server.Shutdown(ctx)
	}
	return receiver, resolvedRedirectURL, closeFn, nil
}

func (r *codeReceiver) deliverAuth(result *auth.AuthorizationResult) bool {
	delivered := false
	r.once.Do(func() {
		r.authChan <- result
		delivered = true
	})
	return delivered
}

func (r *codeReceiver) deliverErr(err error) bool {
	delivered := false
	r.once.Do(func() {
		r.errChan <- err
		delivered = true
	})
	return delivered
}

func (r *codeReceiver) handleRedirect(w http.ResponseWriter, req *http.Request) {
	expectedPath := r.callbackPath
	if expectedPath == "" {
		expectedPath = "/"
	}
	if req.URL.Path != expectedPath {
		http.NotFound(w, req)
		return
	}
	query := req.URL.Query()
	if errCode := query.Get("error"); errCode != "" {
		errDesc := query.Get("error_description")
		var authErr error
		if errDesc != "" {
			authErr = fmt.Errorf("authorization failed: %s: %s", errCode, errDesc)
		} else {
			authErr = fmt.Errorf("authorization failed: %s", errCode)
		}
		r.deliverErr(authErr)
		http.Error(w, "Authorization failed. You can close this window.", http.StatusBadRequest)
		return
	}
	result := &auth.AuthorizationResult{
		Code:  query.Get("code"),
		State: query.Get("state"),
		Iss:   query.Get("iss"),
	}
	if !r.deliverAuth(result) {
		_, _ = fmt.Fprint(w, "Authorization already completed. You can close this window.")
		return
	}
	_, _ = fmt.Fprint(w, "Authentication successful. You can close this window.")
}

func (r *codeReceiver) getAuthorizationCode(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
	r.st.Authorization = &state.AuthorizationState{AuthURL: args.URL}
	if r.opts.Out != nil {
		_, _ = fmt.Fprintf(r.opts.Out, "Open this URL to authorize:\n%s\n", args.URL)
	}
	if r.opts.OpenBrowser {
		if err := openBrowser(args.URL); err != nil && r.opts.Logger != nil {
			r.opts.Logger.Warn("failed to open browser", slog.String("error", err.Error()))
		}
	}
	select {
	case authRes := <-r.authChan:
		r.st.Authorization = &state.AuthorizationState{
			AuthURL:    args.URL,
			Code:       authRes.Code,
			State:      authRes.State,
			ReceivedAt: time.Now().UTC(),
		}
		return authRes, nil
	case err := <-r.errChan:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func openBrowser(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid authorization URL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("refusing to open non-HTTP(S) URL scheme %q", parsed.Scheme)
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	return cmd.Start()
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int64  `json:"expires_in"`
	Scope            string `json:"scope"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func (r tokenResponse) toTokenState(raw []byte) *state.TokenState {
	expiry := time.Time{}
	if r.ExpiresIn > 0 {
		expiry = time.Now().Add(time.Duration(r.ExpiresIn) * time.Second).UTC()
	}
	return &state.TokenState{
		AccessToken:  r.AccessToken,
		TokenType:    r.TokenType,
		RefreshToken: r.RefreshToken,
		Expiry:       expiry,
		Scope:        r.Scope,
		Raw:          append([]byte(nil), raw...),
	}
}

func tokenStateFromOAuth(tok *oauth2.Token, raw []byte) *state.TokenState {
	if tok == nil {
		return nil
	}
	scope, _ := tok.Extra("scope").(string)
	if len(raw) == 0 {
		raw, _ = json.Marshal(tok)
	}
	return &state.TokenState{
		AccessToken:  tok.AccessToken,
		TokenType:    tok.TokenType,
		RefreshToken: tok.RefreshToken,
		Expiry:       tok.Expiry,
		Scope:        scope,
		Raw:          raw,
	}
}

func prepareClientAuth(form url.Values, client *state.ClientState) string {
	method := client.TokenEndpointAuthMethod
	if method == "" {
		if client.ClientSecret == "" {
			method = "none"
		} else {
			method = "client_secret_basic"
		}
	}
	switch method {
	case "client_secret_post", "none":
		form.Set("client_id", client.ClientID)
		if method != "none" && client.ClientSecret != "" {
			form.Set("client_secret", client.ClientSecret)
		}
		return ""
	default:
		// RFC 6749 Section 2.3.1 requires form-URL-encoding client credentials before base64.
		encoded := url.QueryEscape(client.ClientID) + ":" + url.QueryEscape(client.ClientSecret)
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(encoded))
	}
}
