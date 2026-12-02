package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/alecthomas/kong"

	"github.com/wolfeidau/mcp-oauth-cli/internal/app"
	"github.com/wolfeidau/mcp-oauth-cli/internal/mcptest"
	"github.com/wolfeidau/mcp-oauth-cli/internal/oauthflow"
	"github.com/wolfeidau/mcp-oauth-cli/internal/secretstore"
	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

const defaultHTTPTimeout = 30 * time.Second

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

type CLI struct {
	Version     kong.VersionFlag `name:"version" help:"Print version and exit."`
	LogLevel    string           `enum:"debug,info,warn,error" default:"info" help:"Log level."`
	LogFormat   string           `enum:"text,json" default:"text" help:"Log format."`
	State       string           `type:"path" default:"${default_state}" help:"Path to the saved inspection state."`
	SecretStore string           `name:"secret-store" env:"MCP_OAUTH_CLI_SECRET_STORE" enum:"keyring,file" default:"keyring" help:"Where to store OAuth tokens and client secrets."`
	Format      string           `enum:"text,json" default:"text" help:"Command output format."`

	Discover              DiscoverCmd              `cmd:"" help:"Discover MCP OAuth metadata."`
	Register              RegisterCmd              `cmd:"" help:"Register or save OAuth client credentials."`
	Authorize             AuthorizeCmd             `cmd:"" help:"Run authorization code flow with PKCE."`
	Token                 TokenCmd                 `cmd:"" help:"Inspect, refresh, or export tokens."`
	Call                  CallCmd                  `cmd:"" help:"Call an MCP method with the saved token."`
	Rotate                RotateCmd                `cmd:"" help:"Exercise refresh-token rotation with MCP calls."`
	CheckOldRefreshTokens CheckOldRefreshTokensCmd `cmd:"" name:"check-old-refresh-tokens" help:"Check whether historical refresh tokens are still usable."`
	Show                  ShowCmd                  `cmd:"" help:"Show the saved state summary."`
	Logout                LogoutCmd                `cmd:"" help:"Delete saved tokens and secrets from the secret store and state."`
}

type Runtime struct {
	Stdout      io.Writer
	Stderr      io.Writer
	Logger      *slog.Logger
	Client      *http.Client
	Version     string
	SecretStore secretstore.Store
}

func (rt *Runtime) keyringStore() secretstore.Store {
	if rt != nil && rt.SecretStore != nil {
		return rt.SecretStore
	}
	return secretstore.NewKeyring()
}

func (rt *Runtime) storeFor(cli *CLI) secretstore.Store {
	if cli != nil && cli.SecretStore == "file" {
		return nil
	}
	return rt.keyringStore()
}

func (rt *Runtime) loadState(cli *CLI, path string, includeSecrets bool) (*state.State, error) {
	if !includeSecrets {
		return state.Load(path)
	}
	return state.LoadWithSecrets(path, rt.storeFor(cli))
}

func (rt *Runtime) loadStateWithHistory(cli *CLI, path string) (*state.State, error) {
	return state.LoadWithHistorySecrets(path, rt.storeFor(cli))
}

func (rt *Runtime) saveState(cli *CLI, path string, st *state.State) error {
	return state.SaveWithSecrets(path, st, rt.storeFor(cli))
}

func (rt *Runtime) stderr() io.Writer {
	if rt != nil && rt.Stderr != nil {
		return rt.Stderr
	}
	return os.Stderr
}

func (rt *Runtime) mcpClient() *mcptest.Client {
	if rt == nil {
		return &mcptest.Client{}
	}
	return &mcptest.Client{
		HTTPClient: rt.Client,
		Version:    rt.Version,
		Logger:     rt.Logger,
	}
}

func versionString(version, commit, date string) string {
	if version == "" {
		version = "dev"
	}
	if commit == "" {
		commit = "none"
	}
	if date == "" {
		date = "unknown"
	}
	return fmt.Sprintf("%s (%s, %s)", version, commit, date)
}

func cliVars() kong.Vars {
	return kong.Vars{
		"version":               versionString(version, commit, date),
		"default_state":         state.DefaultPath,
		"default_client_name":   app.Name,
		"default_callback_port": strconv.Itoa(oauthflow.DefaultCallbackPort),
	}
}

func newParser(cli *CLI, opts ...kong.Option) (*kong.Kong, error) {
	baseOpts := []kong.Option{
		kong.Name(app.Name),
		kong.Description("Inspect MCP OAuth flows and test token rotation."),
		cliVars(),
		kong.Bind(cli),
	}
	baseOpts = append(baseOpts, opts...)
	return kong.New(cli, baseOpts...)
}

func main() {
	var cli CLI
	parser, err := newParser(&cli)
	if err != nil {
		panic(err)
	}
	kctx, err := parser.Parse(os.Args[1:])
	parser.FatalIfErrorf(err)
	runCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	kctx.BindTo(runCtx, (*context.Context)(nil))
	logger := newLogger(os.Stderr, cli.LogLevel, cli.LogFormat)
	rt := &Runtime{
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Logger:  logger,
		Client:  clientWithUserAgent(&http.Client{Timeout: defaultHTTPTimeout}, app.UserAgent(version)),
		Version: version,
	}
	err = kctx.Run(rt)
	kctx.FatalIfErrorf(err)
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
