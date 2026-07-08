package oauthflow

import (
	"bytes"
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
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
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
	var lastErr error
	for _, candidate := range protectedResourceMetadataURLs("", serverURL) {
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
	if st.RedirectURL == "" {
		st.RedirectURL = fmt.Sprintf("http://localhost:%d", opts.CallbackPort)
	}
	receiver, closeFn, err := newCodeReceiver(opts.CallbackPort, st, opts)
	if err != nil {
		return nil, nil, err
	}
	cfg := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL:              st.RedirectURL,
		AuthorizationCodeFetcher: receiver.getAuthorizationCode,
		Client:                   client,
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

func TokenFromSource(ctx context.Context, handler auth.OAuthHandler) (*state.TokenState, error) {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, st.Discovery.AuthServer.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	applyClientAuth(req, form, st.Client)
	if req.Body == nil {
		req.Body = io.NopCloser(strings.NewReader(form.Encode()))
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("refresh failed: status=%d body=%s", resp.StatusCode, string(body))
	}
	var parsed tokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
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

func protectedResourceMetadataURLs(metadataURL, resourceURL string) []metadataCandidate {
	var urls []metadataCandidate
	if metadataURL != "" {
		urls = append(urls, metadataCandidate{metadataURL: metadataURL, resourceURL: resourceURL})
	}
	ru, err := url.Parse(resourceURL)
	if err != nil {
		return urls
	}
	mu := *ru
	mu.Path = "/.well-known/oauth-protected-resource/" + strings.TrimLeft(ru.Path, "/")
	urls = append(urls, metadataCandidate{metadataURL: mu.String(), resourceURL: resourceURL})
	mu.Path = "/.well-known/oauth-protected-resource"
	ru.Path = ""
	urls = append(urls, metadataCandidate{metadataURL: mu.String(), resourceURL: ru.String()})
	return urls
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
	authChan chan *auth.AuthorizationResult
	errChan  chan error
	server   *http.Server
	st       *state.State
	opts     AuthorizeOptions
}

func newCodeReceiver(port int, st *state.State, opts AuthorizeOptions) (*codeReceiver, func(), error) {
	receiver := &codeReceiver{
		authChan: make(chan *auth.AuthorizationResult, 1),
		errChan:  make(chan error, 1),
		st:       st,
		opts:     opts,
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", receiver.handleRedirect)
	receiver.server = &http.Server{Addr: fmt.Sprintf("localhost:%d", port), Handler: mux}
	go func() {
		if err := receiver.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			receiver.errChan <- err
		}
	}()
	closeFn := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = receiver.server.Shutdown(ctx)
	}
	return receiver, closeFn, nil
}

func (r *codeReceiver) handleRedirect(w http.ResponseWriter, req *http.Request) {
	result := &auth.AuthorizationResult{
		Code:  req.URL.Query().Get("code"),
		State: req.URL.Query().Get("state"),
	}
	r.st.Authorization = &state.AuthorizationState{
		Code:       result.Code,
		State:      result.State,
		ReceivedAt: time.Now().UTC(),
	}
	r.authChan <- result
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
		if r.st.Authorization != nil {
			r.st.Authorization.AuthURL = args.URL
		}
		return authRes, nil
	case err := <-r.errChan:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func openBrowser(rawURL string) error {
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
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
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

func applyClientAuth(req *http.Request, form url.Values, client *state.ClientState) {
	if client == nil {
		req.Body = io.NopCloser(strings.NewReader(form.Encode()))
		return
	}
	method := client.TokenEndpointAuthMethod
	if method == "" {
		method = "client_secret_basic"
	}
	switch method {
	case "client_secret_post", "none":
		form.Set("client_id", client.ClientID)
		if method != "none" && client.ClientSecret != "" {
			form.Set("client_secret", client.ClientSecret)
		}
		req.Body = io.NopCloser(strings.NewReader(form.Encode()))
		req.ContentLength = int64(len(form.Encode()))
	default:
		req.SetBasicAuth(client.ClientID, client.ClientSecret)
		body := form.Encode()
		req.Body = io.NopCloser(bytes.NewBufferString(body))
		req.ContentLength = int64(len(body))
	}
}
