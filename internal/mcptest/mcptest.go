package mcptest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"

	"github.com/wolfeidau/mcp-oauth-cli/internal/app"
	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type StaticOAuthHandler struct {
	Token *oauth2.Token
}

var ErrSavedTokenRejected = errors.New("saved token was rejected; refresh or re-authorize")

var _ auth.OAuthHandler = (*StaticOAuthHandler)(nil)

func (h *StaticOAuthHandler) TokenSource(context.Context) (oauth2.TokenSource, error) {
	if h == nil || h.Token == nil {
		return nil, nil
	}
	return oauth2.StaticTokenSource(h.Token), nil
}

func (*StaticOAuthHandler) Authorize(_ context.Context, _ *http.Request, resp *http.Response) error {
	if resp != nil && resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
	return ErrSavedTokenRejected
}

func IsSavedTokenRejected(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrSavedTokenRejected) || strings.Contains(err.Error(), ErrSavedTokenRejected.Error())
}

type CallResult struct {
	Method       string
	Summary      string
	Tools        []*mcp.Tool
	Instructions string
}

type Client struct {
	HTTPClient *http.Client
	Version    string
	Logger     *slog.Logger
}

func (c *Client) ConnectWithHandler(ctx context.Context, serverURL string, handler auth.OAuthHandler) (*mcp.ClientSession, error) {
	var httpClient *http.Client
	var version string
	var logger *slog.Logger
	if c != nil {
		httpClient = c.HTTPClient
		version = c.Version
		logger = c.Logger
	}
	transport := &mcp.StreamableClientTransport{
		Endpoint:             serverURL,
		HTTPClient:           httpClient,
		OAuthHandler:         handler,
		DisableStandaloneSSE: true,
	}
	var opts *mcp.ClientOptions
	if logger != nil {
		opts = &mcp.ClientOptions{Logger: logger}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: app.Name, Version: version}, opts)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, err
	}
	return session, nil
}

func (c *Client) Call(ctx context.Context, st *state.State, method string) (*CallResult, error) {
	if err := st.RequireServer(); err != nil {
		return nil, err
	}
	if err := st.RequireToken(); err != nil {
		return nil, err
	}
	session, err := c.ConnectWithHandler(ctx, st.Discovery.ServerURL, &StaticOAuthHandler{Token: oauthToken(st.CurrentToken)})
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := session.Close(); closeErr != nil && c != nil && c.Logger != nil {
			c.Logger.Debug("failed to close MCP session", slog.String("error", closeErr.Error()))
		}
	}()
	instructions := ServerInstructions(session)
	res, err := call(ctx, session, method)
	if err != nil {
		return nil, err
	}
	res.Instructions = instructions
	return res, nil
}

func call(ctx context.Context, session *mcp.ClientSession, method string) (*CallResult, error) {
	switch method {
	case "ping":
		if err := session.Ping(ctx, nil); err != nil {
			return nil, err
		}
		return &CallResult{Method: method, Summary: "ping ok"}, nil
	case "tools/list":
		tools, err := ListTools(ctx, session)
		if err != nil {
			return nil, err
		}
		return &CallResult{Method: method, Summary: fmt.Sprintf("%d tools", len(tools)), Tools: tools}, nil
	case "resources/list":
		count := 0
		for _, err := range session.Resources(ctx, nil) {
			if err != nil {
				return nil, err
			}
			count++
		}
		return &CallResult{Method: method, Summary: fmt.Sprintf("%d resources", count)}, nil
	case "prompts/list":
		count := 0
		for _, err := range session.Prompts(ctx, nil) {
			if err != nil {
				return nil, err
			}
			count++
		}
		return &CallResult{Method: method, Summary: fmt.Sprintf("%d prompts", count)}, nil
	default:
		return nil, fmt.Errorf("unsupported MCP method %q", method)
	}
}

func ServerInstructions(session *mcp.ClientSession) string {
	if session == nil {
		return ""
	}
	res := session.InitializeResult()
	if res == nil {
		return ""
	}
	return res.Instructions
}

func ListTools(ctx context.Context, session *mcp.ClientSession) ([]*mcp.Tool, error) {
	var tools []*mcp.Tool
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		tools = append(tools, tool)
	}
	return tools, nil
}

func AppendCall(st *state.State, method string, res *CallResult, err error) {
	if st == nil {
		return
	}
	rec := state.CallRecord{Method: method, CreatedAt: time.Now().UTC()}
	if err != nil {
		rec.Error = err.Error()
	} else {
		rec.OK = true
		if res != nil {
			rec.Summary = res.Summary
			if method == "tools/list" {
				state.SetTools(st, res.Tools)
			}
			if res.Instructions != "" {
				state.SetServerInstructions(st, res.Instructions)
			}
		}
	}
	st.Calls = append(st.Calls, rec)
}

func oauthToken(tok *state.TokenState) *oauth2.Token {
	if tok == nil {
		return nil
	}
	return &oauth2.Token{
		AccessToken:  tok.AccessToken,
		TokenType:    tok.TokenType,
		RefreshToken: tok.RefreshToken,
		Expiry:       tok.Expiry,
	}
}
