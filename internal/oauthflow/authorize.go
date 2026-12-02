package oauthflow

import (
	"context"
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
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type AuthorizeOptions struct {
	CallbackPort int
	OpenBrowser  bool
	Out          io.Writer
	Logger       *slog.Logger
}

func BuildAuthorizationHandler(st *state.State, opts AuthorizeOptions, client *http.Client) (*auth.AuthorizationCodeHandler, func(), error) {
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
			Metadata: newRegistrationMetadata(st.RedirectURL, "", nil),
		}
	}
	handler, err := auth.NewAuthorizationCodeHandler(cfg)
	if err != nil {
		closeFn()
		return nil, nil, err
	}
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
	return tokenStateFromOAuth(tok), nil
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
	resolvedRedirectURL := redirectURL
	if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
		boundAddr = fmt.Sprintf("localhost:%d", tcpAddr.Port)
		if resolvedRedirectURL == "" {
			resolvedRedirectURL = defaultRedirectURL(tcpAddr.Port)
		}
	} else if resolvedRedirectURL == "" {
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

func (r *codeReceiver) deliverErr(err error) {
	r.once.Do(func() {
		r.errChan <- err
	})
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
	target := parsed.String()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target) //nolint:gosec // scheme validated as http/https above
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target) //nolint:gosec // scheme validated as http/https above
	default:
		cmd = exec.Command("xdg-open", target) //nolint:gosec // scheme validated as http/https above
	}
	return cmd.Start()
}

func tokenStateFromOAuth(tok *oauth2.Token) *state.TokenState {
	if tok == nil {
		return nil
	}
	scope, _ := tok.Extra("scope").(string)
	raw, _ := json.Marshal(tok) //nolint:gosec // intentional serialization for 0600 state file
	return &state.TokenState{
		AccessToken:  tok.AccessToken,
		TokenType:    tok.TokenType,
		RefreshToken: tok.RefreshToken,
		Expiry:       tok.Expiry,
		Scope:        scope,
		Raw:          raw,
	}
}
