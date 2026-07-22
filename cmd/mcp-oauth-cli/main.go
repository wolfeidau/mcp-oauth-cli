package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/alecthomas/kong"

	"github.com/wolfeidau/mcp-oauth-cli/internal/app"
	"github.com/wolfeidau/mcp-oauth-cli/internal/mcptest"
	"github.com/wolfeidau/mcp-oauth-cli/internal/oauthflow"
	"github.com/wolfeidau/mcp-oauth-cli/internal/report"
	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

var version = "0.1.0"

type CLI struct {
	LogLevel  string `enum:"debug,info,warn,error" default:"info" help:"Log level."`
	LogFormat string `enum:"text,json" default:"text" help:"Log format."`
	State     string `type:"path" default:".mcp-oauth-cli/state.json" help:"Path to the saved inspection state."`
	Format    string `enum:"text,json" default:"text" help:"Command output format."`

	Discover              DiscoverCmd              `cmd:"" help:"Discover MCP OAuth metadata."`
	Register              RegisterCmd              `cmd:"" help:"Register or save OAuth client credentials."`
	Authorize             AuthorizeCmd             `cmd:"" help:"Run authorization code flow with PKCE."`
	Token                 TokenCmd                 `cmd:"" help:"Inspect, refresh, or export tokens."`
	Call                  CallCmd                  `cmd:"" help:"Call an MCP method with the saved token."`
	Rotate                RotateCmd                `cmd:"" help:"Exercise refresh-token rotation with MCP calls."`
	CheckOldRefreshTokens CheckOldRefreshTokensCmd `cmd:"" name:"check-old-refresh-tokens" help:"Check whether historical refresh tokens are still usable."`
	Show                  ShowCmd                  `cmd:"" help:"Show the saved state summary."`
}

type Runtime struct {
	Stdout  io.Writer
	Stderr  io.Writer
	Logger  *slog.Logger
	Client  *http.Client
	Version string
}

type DiscoverCmd struct {
	Server string `required:"" help:"Streamable HTTP MCP server URL."`
	Out    string `type:"path" help:"Write state to this path instead of --state."`
}

func (c *DiscoverCmd) Run(cli *CLI, rt *Runtime) error {
	path := statePath(cli, c.Out)
	st, err := state.Load(path)
	if err != nil {
		return err
	}
	res, err := oauthflow.Discover(context.Background(), c.Server, rt.Client)
	if err != nil {
		return err
	}
	st.Discovery = &state.DiscoveryState{
		ServerURL:  c.Server,
		Protected:  &state.ProtectedResourceState{MetadataURL: res.MetadataURL, Metadata: res.Protected},
		AuthServer: res.AuthServer,
	}
	if err := state.Save(path, st); err != nil {
		return err
	}
	rt.Logger.Info("discovered oauth metadata", slog.String("server", c.Server), slog.String("state", path))
	return writeOutput(cli, rt.Stdout, map[string]any{
		"state":          path,
		"metadata_url":   res.MetadataURL,
		"issuer":         res.AuthServer.Issuer,
		"pkce_s256":      oauthflow.VerifyPKCES256(res.AuthServer),
		"token_endpoint": res.AuthServer.TokenEndpoint,
	})
}

type RegisterCmd struct {
	RedirectURL             string   `help:"OAuth redirect URL. Defaults to localhost callback."`
	ClientName              string   `default:"oauth2-mcp-tester" help:"Client name for dynamic registration."`
	Scope                   []string `help:"OAuth scopes requested during dynamic registration."`
	ClientID                string   `env:"OAUTH_CLIENT_ID" help:"Pre-registered OAuth client ID."`
	ClientSecret            string   `env:"OAUTH_CLIENT_SECRET" help:"Pre-registered OAuth client secret."`
	TokenEndpointAuthMethod string   `enum:"client_secret_basic,client_secret_post,none" default:"client_secret_basic" help:"Token endpoint auth method for pre-registered clients."`
}

func (c *RegisterCmd) Run(cli *CLI, rt *Runtime) error {
	st, err := state.Load(cli.State)
	if err != nil {
		return err
	}
	if err := oauthflow.Register(context.Background(), st, oauthflow.RegisterOptions{
		RedirectURL:             c.RedirectURL,
		ClientName:              c.ClientName,
		Scopes:                  c.Scope,
		ClientID:                c.ClientID,
		ClientSecret:            c.ClientSecret,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
	}, rt.Client); err != nil {
		return err
	}
	if err := state.Save(cli.State, st); err != nil {
		return err
	}
	rt.Logger.Info("saved client registration", slog.String("mode", st.Client.Mode), slog.String("client_id", st.Client.ClientID))
	return writeOutput(cli, rt.Stdout, map[string]any{
		"mode":                  st.Client.Mode,
		"client_id":             st.Client.ClientID,
		"has_client_secret":     st.Client.ClientSecret != "",
		"token_endpoint_auth":   st.Client.TokenEndpointAuthMethod,
		"redirect_url":          st.RedirectURL,
		"registration_endpoint": valueOrEmpty(st.Discovery.AuthServer, func() string { return st.Discovery.AuthServer.RegistrationEndpoint }),
	})
}

type AuthorizeCmd struct {
	CallbackPort  int  `default:"3142" help:"Local callback listener port."`
	Open          bool `help:"Open the authorization URL in the default browser."`
	DumpSensitive bool `help:"Print full token values instead of fingerprints."`
}

func (c *AuthorizeCmd) Run(cli *CLI, rt *Runtime) error {
	st, err := state.Load(cli.State)
	if err != nil {
		return err
	}
	handler, closeFn, err := oauthflow.BuildAuthorizationHandler(context.Background(), st, oauthflow.AuthorizeOptions{
		CallbackPort: c.CallbackPort,
		OpenBrowser:  c.Open,
		Out:          rt.Stdout,
		Logger:       rt.Logger,
	}, rt.Client)
	if err != nil {
		return err
	}
	defer closeFn()
	session, err := mcptest.ConnectWithHandler(context.Background(), st.Discovery.ServerURL, handler, rt.Client, rt.Version, rt.Logger)
	if err != nil {
		return err
	}
	defer func() {
		_ = session.Close()
	}()
	tools, err := mcptest.ListTools(context.Background(), session)
	if err != nil {
		return err
	}
	instructions := mcptest.ServerInstructions(session)
	tok, err := oauthflow.TokenFromSource(context.Background(), handler)
	if err != nil {
		return err
	}
	state.SetToken(st, *tok)
	state.SetTools(st, tools)
	if instructions != "" {
		state.SetServerInstructions(st, instructions)
	}
	if err := state.Save(cli.State, st); err != nil {
		return err
	}
	report.TokenSummary(rt.Stdout, st.CurrentToken, c.DumpSensitive)
	return nil
}

type TokenCmd struct {
	Refresh       bool `help:"Refresh the saved token using the refresh token."`
	Export        bool `help:"Export token data."`
	DumpSensitive bool `help:"Print full token values instead of fingerprints."`
}

func (c *TokenCmd) Run(cli *CLI, rt *Runtime) error {
	st, err := state.Load(cli.State)
	if err != nil {
		return err
	}
	if c.Refresh {
		tok, err := oauthflow.Refresh(context.Background(), st, rt.Client)
		if err != nil {
			return err
		}
		state.SetToken(st, *tok)
		if err := state.Save(cli.State, st); err != nil {
			return err
		}
	}
	if c.Export || cli.Format == "json" {
		if c.DumpSensitive {
			return report.JSON(rt.Stdout, st.CurrentToken)
		}
		return report.JSON(rt.Stdout, redactedToken(st.CurrentToken))
	}
	report.TokenSummary(rt.Stdout, st.CurrentToken, c.DumpSensitive)
	return nil
}

type CallCmd struct {
	Method string `arg:"" default:"tools/list" enum:"ping,tools/list,resources/list,prompts/list" help:"MCP method to call."`
}

func (c *CallCmd) Run(cli *CLI, rt *Runtime) error {
	st, err := state.Load(cli.State)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if tokenNeedsRefresh(st.CurrentToken, time.Now()) {
		if err := refreshSavedToken(ctx, st, rt.Client); err != nil {
			return err
		}
	}
	res, callErr := mcptest.Call(ctx, st, c.Method, rt.Client, rt.Version, rt.Logger)
	if mcptest.IsSavedTokenRejected(callErr) && st.CurrentToken != nil && st.CurrentToken.RefreshToken != "" {
		if err := refreshSavedToken(ctx, st, rt.Client); err != nil {
			return fmt.Errorf("%w; refresh failed: %v", callErr, err)
		}
		res, callErr = mcptest.Call(ctx, st, c.Method, rt.Client, rt.Version, rt.Logger)
	}
	mcptest.AppendCall(st, c.Method, res, callErr)
	if err := state.Save(cli.State, st); err != nil {
		return err
	}
	if callErr != nil {
		return callErr
	}
	return writeOutput(cli, rt.Stdout, map[string]any{"method": res.Method, "summary": res.Summary})
}

type RotateCmd struct {
	Iterations int           `default:"3" help:"Number of refresh/call iterations."`
	Delay      time.Duration `default:"1s" help:"Delay between iterations."`
	Method     string        `default:"tools/list" enum:"ping,tools/list,resources/list,prompts/list" help:"MCP method used to validate tokens."`
}

func (c *RotateCmd) Run(cli *CLI, rt *Runtime) error {
	st, err := state.Load(cli.State)
	if err != nil {
		return err
	}
	if c.Iterations < 1 {
		return fmt.Errorf("iterations must be greater than zero")
	}
	for i := 1; i <= c.Iterations; i++ {
		before := ""
		if st.CurrentToken != nil {
			before = st.CurrentToken.AccessFingerprint
		}
		_, callErr := mcptest.Call(context.Background(), st, c.Method, rt.Client, rt.Version, rt.Logger)
		if callErr != nil {
			st.RotationAttempts = append(st.RotationAttempts, state.RotationAttempt{
				Iteration: i, BeforeFingerprint: before, Error: callErr.Error(), CreatedAt: time.Now().UTC(),
			})
			_ = state.Save(cli.State, st)
			return callErr
		}
		tok, err := oauthflow.Refresh(context.Background(), st, rt.Client)
		after := before
		rotated := false
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		} else {
			state.SetToken(st, *tok)
			after = st.CurrentToken.AccessFingerprint
			rotated = before != "" && after != "" && before != after
			_, err = mcptest.Call(context.Background(), st, c.Method, rt.Client, rt.Version, rt.Logger)
			if err != nil {
				errMsg = err.Error()
			}
		}
		st.RotationAttempts = append(st.RotationAttempts, state.RotationAttempt{
			Iteration: i, BeforeFingerprint: before, AfterFingerprint: after, Rotated: rotated, Error: errMsg, CreatedAt: time.Now().UTC(),
		})
		if err := state.Save(cli.State, st); err != nil {
			return err
		}
		if errMsg != "" {
			return fmt.Errorf("rotation iteration %d failed: %s", i, errMsg)
		}
		if i < c.Iterations {
			time.Sleep(c.Delay)
		}
	}
	return report.JSON(rt.Stdout, st.RotationAttempts)
}

type CheckOldRefreshTokensCmd struct {
	Limit          int  `help:"Maximum number of historical refresh tokens to test. Zero tests all."`
	IncludeCurrent bool `help:"Also test the current refresh token after historical tokens."`
}

func (c *CheckOldRefreshTokensCmd) Run(cli *CLI, rt *Runtime) error {
	st, err := state.Load(cli.State)
	if err != nil {
		return err
	}
	if len(st.PreviousTokens) == 0 && !c.IncludeCurrent {
		return fmt.Errorf("no historical tokens saved; refresh or rotate first, or pass --include-current")
	}
	checks := make([]state.OldRefreshTokenCheck, 0, len(st.PreviousTokens)+1)
	tested := 0
	for idx, tok := range st.PreviousTokens {
		if tok.RefreshToken == "" {
			continue
		}
		if c.Limit > 0 && tested >= c.Limit {
			break
		}
		checks = append(checks, checkRefreshToken(context.Background(), st, idx, tok, rt.Client))
		tested++
	}
	if c.IncludeCurrent && st.CurrentToken != nil && st.CurrentToken.RefreshToken != "" {
		checks = append(checks, checkRefreshToken(context.Background(), st, -1, *st.CurrentToken, rt.Client))
	}
	st.OldRefreshChecks = append(st.OldRefreshChecks, checks...)
	if err := state.Save(cli.State, st); err != nil {
		return err
	}
	return report.JSON(rt.Stdout, checks)
}

type ShowCmd struct {
	DumpSensitive bool `help:"Print full token values instead of fingerprints."`
}

func (c *ShowCmd) Run(cli *CLI, rt *Runtime) error {
	st, err := state.Load(cli.State)
	if err != nil {
		return err
	}
	if cli.Format == "json" {
		if c.DumpSensitive {
			return report.JSON(rt.Stdout, st)
		}
		return report.JSON(rt.Stdout, redactedState(st))
	}
	report.StateSummary(rt.Stdout, st)
	return nil
}

func main() {
	var cli CLI
	parser := kong.Must(&cli,
		kong.Name(app.Name),
		kong.Description("Inspect MCP OAuth flows and test token rotation."),
		kong.Bind(&cli),
	)
	ctx, err := parser.Parse(os.Args[1:])
	parser.FatalIfErrorf(err)
	logger := newLogger(os.Stderr, cli.LogLevel, cli.LogFormat)
	rt := &Runtime{
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Logger:  logger,
		Client:  clientWithUserAgent(http.DefaultClient, app.UserAgent(version)),
		Version: version,
	}
	err = ctx.Run(rt)
	ctx.FatalIfErrorf(err)
}

type userAgentTransport struct {
	userAgent string
	base      http.RoundTripper
}

func (t userAgentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	if t.userAgent == "" || req.Header.Get("User-Agent") != "" {
		return base.RoundTrip(req)
	}
	cloned := req.Clone(req.Context())
	cloned.Header = req.Header.Clone()
	cloned.Header.Set("User-Agent", t.userAgent)
	return base.RoundTrip(cloned)
}

func clientWithUserAgent(client *http.Client, userAgent string) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	withHeader := *client
	withHeader.Transport = userAgentTransport{
		userAgent: userAgent,
		base:      client.Transport,
	}
	return &withHeader
}

func tokenNeedsRefresh(tok *state.TokenState, now time.Time) bool {
	if tok == nil || tok.RefreshToken == "" || tok.Expiry.IsZero() {
		return false
	}
	return !tok.Expiry.After(now.Add(time.Minute))
}

func refreshSavedToken(ctx context.Context, st *state.State, client *http.Client) error {
	tok, err := oauthflow.Refresh(ctx, st, client)
	if err != nil {
		return err
	}
	state.SetToken(st, *tok)
	return nil
}

func newLogger(w io.Writer, level, format string) *slog.Logger {
	var slogLevel slog.Level
	switch level {
	case "debug":
		slogLevel = slog.LevelDebug
	case "warn":
		slogLevel = slog.LevelWarn
	case "error":
		slogLevel = slog.LevelError
	default:
		slogLevel = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: slogLevel}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

func statePath(cli *CLI, override string) string {
	if override != "" {
		return override
	}
	return cli.State
}

func writeOutput(cli *CLI, w io.Writer, value any) error {
	if cli.Format == "json" {
		return report.JSON(w, value)
	}
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			_, _ = fmt.Fprintf(w, "%s: %v\n", key, item)
		}
	default:
		_, _ = fmt.Fprintln(w, value)
	}
	return nil
}

func redactedToken(tok *state.TokenState) any {
	if tok == nil {
		return nil
	}
	return map[string]any{
		"access_token":        state.Redacted(tok.AccessToken),
		"refresh_token":       state.Redacted(tok.RefreshToken),
		"token_type":          tok.TokenType,
		"expiry":              tok.Expiry,
		"scope":               tok.Scope,
		"access_fingerprint":  tok.AccessFingerprint,
		"refresh_fingerprint": tok.RefreshFingerprint,
		"received_at":         tok.ReceivedAt,
	}
}

func redactedState(st *state.State) *state.State {
	cp := *st
	if st.Client != nil {
		client := *st.Client
		if client.ClientSecret != "" {
			client.ClientSecret = state.Redacted(client.ClientSecret)
		}
		cp.Client = &client
	}
	if st.CurrentToken != nil {
		token := *st.CurrentToken
		token.AccessToken = state.Redacted(token.AccessToken)
		token.RefreshToken = state.Redacted(token.RefreshToken)
		token.Raw = nil
		cp.CurrentToken = &token
	}
	cp.PreviousTokens = nil
	return &cp
}

func checkRefreshToken(ctx context.Context, st *state.State, historyIndex int, tok state.TokenState, client *http.Client) state.OldRefreshTokenCheck {
	check := state.OldRefreshTokenCheck{
		HistoryIndex:       historyIndex,
		OriginalReceivedAt: tok.ReceivedAt,
		RefreshFingerprint: tokenRefreshFingerprint(tok),
		CheckedAt:          time.Now().UTC(),
	}
	refreshed, err := oauthflow.RefreshWithToken(ctx, st, tok.RefreshToken, client)
	if err != nil {
		check.Error = err.Error()
		return check
	}
	check.Usable = true
	check.NewAccessFingerprint = state.Fingerprint(refreshed.AccessToken)
	check.NewRefreshFingerprint = state.Fingerprint(refreshed.RefreshToken)
	check.RefreshTokenRotated = check.NewRefreshFingerprint != "" && check.NewRefreshFingerprint != check.RefreshFingerprint
	check.RefreshTokenReused = check.NewRefreshFingerprint != "" && check.NewRefreshFingerprint == check.RefreshFingerprint
	return check
}

func tokenRefreshFingerprint(tok state.TokenState) string {
	if tok.RefreshFingerprint != "" {
		return tok.RefreshFingerprint
	}
	return state.Fingerprint(tok.RefreshToken)
}

func valueOrEmpty[T any](value *T, fn func() string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(fn())
}
