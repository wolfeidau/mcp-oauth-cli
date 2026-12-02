package main

import (
	"context"
	"log/slog"
	"strings"

	"github.com/wolfeidau/mcp-oauth-cli/internal/mcptest"
	"github.com/wolfeidau/mcp-oauth-cli/internal/oauthflow"
	"github.com/wolfeidau/mcp-oauth-cli/internal/report"
	"github.com/wolfeidau/mcp-oauth-cli/internal/secretstore"
	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type DiscoverCmd struct {
	Server string `required:"" help:"Streamable HTTP MCP server URL."`
	Out    string `type:"path" help:"Write state to this path instead of --state."`
}

func (c *DiscoverCmd) Run(ctx context.Context, cli *CLI, rt *Runtime) error {
	path := cli.State
	if c.Out != "" {
		path = c.Out
	}
	st, err := state.Load(path)
	if err != nil {
		return err
	}
	res, err := oauthflow.Discover(ctx, c.Server, rt.Client)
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
	ClientName              string   `default:"${default_client_name}" help:"Client name for dynamic registration."`
	Scope                   []string `help:"OAuth scopes requested during dynamic registration."`
	ClientID                string   `env:"OAUTH_CLIENT_ID" help:"Pre-registered OAuth client ID."`
	ClientSecret            string   `env:"OAUTH_CLIENT_SECRET" help:"Pre-registered OAuth client secret."`
	TokenEndpointAuthMethod string   `enum:"client_secret_basic,client_secret_post,none" default:"client_secret_basic" help:"Token endpoint auth method for pre-registered clients."`
}

func (c *RegisterCmd) Run(ctx context.Context, cli *CLI, rt *Runtime) error {
	st, err := rt.loadState(cli, cli.State, true)
	if err != nil {
		return err
	}
	if err := oauthflow.Register(ctx, st, oauthflow.RegisterOptions{
		RedirectURL:             c.RedirectURL,
		ClientName:              c.ClientName,
		Scopes:                  c.Scope,
		ClientID:                c.ClientID,
		ClientSecret:            c.ClientSecret,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
	}, rt.Client); err != nil {
		return err
	}
	if err := rt.saveState(cli, cli.State, st); err != nil {
		return err
	}
	rt.Logger.Info("saved client registration", slog.String("mode", st.Client.Mode), slog.String("client_id", st.Client.ClientID))
	return writeOutput(cli, rt.Stdout, map[string]any{
		"mode":                  st.Client.Mode,
		"client_id":             st.Client.ClientID,
		"has_client_secret":     st.Client.ClientSecret != "",
		"token_endpoint_auth":   st.Client.TokenEndpointAuthMethod,
		"redirect_url":          st.RedirectURL,
		"registration_endpoint": strings.TrimSpace(st.Discovery.AuthServer.RegistrationEndpoint),
	})
}

type AuthorizeCmd struct {
	CallbackPort  int  `default:"${default_callback_port}" help:"Local callback listener port."`
	Open          bool `help:"Open the authorization URL in the default browser."`
	DumpSensitive bool `help:"Print full token values instead of fingerprints."`
}

func (c *AuthorizeCmd) Run(ctx context.Context, cli *CLI, rt *Runtime) error {
	st, err := rt.loadState(cli, cli.State, true)
	if err != nil {
		return err
	}
	handler, closeFn, err := oauthflow.BuildAuthorizationHandler(st, oauthflow.AuthorizeOptions{
		CallbackPort: c.CallbackPort,
		OpenBrowser:  c.Open,
		Out:          rt.stderr(),
		Logger:       rt.Logger,
	}, rt.Client)
	if err != nil {
		return err
	}
	defer closeFn()
	session, err := rt.mcpClient().ConnectWithHandler(ctx, st.Discovery.ServerURL, handler)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := session.Close(); closeErr != nil && rt.Logger != nil {
			rt.Logger.Debug("failed to close MCP session", slog.String("error", closeErr.Error()))
		}
	}()
	tools, err := mcptest.ListTools(ctx, session)
	if err != nil {
		return err
	}
	instructions := mcptest.ServerInstructions(session)
	tok, err := oauthflow.TokenFromSource(ctx, handler)
	if err != nil {
		return err
	}
	state.SetToken(st, *tok)
	state.SetTools(st, tools)
	if instructions != "" {
		state.SetServerInstructions(st, instructions)
	}
	if err := rt.saveState(cli, cli.State, st); err != nil {
		return err
	}
	if cli.Format == "json" {
		if c.DumpSensitive {
			return report.JSON(rt.Stdout, st.CurrentToken)
		}
		return report.JSON(rt.Stdout, state.RedactToken(st.CurrentToken))
	}
	report.TokenSummary(rt.Stdout, st.CurrentToken, c.DumpSensitive)
	return nil
}

type ShowCmd struct {
	DumpSensitive bool `help:"Print full token values instead of fingerprints."`
}

func (c *ShowCmd) Run(cli *CLI, rt *Runtime) error {
	var (
		st  *state.State
		err error
	)
	if c.DumpSensitive {
		st, err = rt.loadStateWithHistory(cli, cli.State)
	} else {
		st, err = rt.loadState(cli, cli.State, false)
	}
	if err != nil {
		return err
	}
	if cli.Format == "json" {
		if c.DumpSensitive {
			return report.JSON(rt.Stdout, st)
		}
		return report.JSON(rt.Stdout, state.RedactState(st))
	}
	report.StateSummary(rt.Stdout, st, c.DumpSensitive)
	return nil
}

type LogoutCmd struct{}

func (c *LogoutCmd) Run(cli *CLI, rt *Runtime) error {
	st, err := state.Load(cli.State)
	if err != nil {
		return err
	}
	var store secretstore.Store
	clearedKeyring := false
	if st.SecretID != "" {
		store = rt.keyringStore()
		clearedKeyring = true
	}
	if err := state.ClearSecrets(cli.State, st, store); err != nil {
		return err
	}
	return writeOutput(cli, rt.Stdout, map[string]any{
		"state":           cli.State,
		"secret_store":    cli.SecretStore,
		"cleared_keyring": clearedKeyring,
	})
}
