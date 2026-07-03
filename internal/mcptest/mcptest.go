package mcptest

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type StaticOAuthHandler struct {
	Token *oauth2.Token
}

var _ auth.OAuthHandler = (*StaticOAuthHandler)(nil)

func (h *StaticOAuthHandler) TokenSource(context.Context) (oauth2.TokenSource, error) {
	if h == nil || h.Token == nil {
		return nil, nil
	}
	return oauth2.StaticTokenSource(h.Token), nil
}

func (*StaticOAuthHandler) Authorize(context.Context, *http.Request, *http.Response) error {
	return fmt.Errorf("saved token was rejected; refresh or re-authorize")
}

type CallResult struct {
	Method  string
	Summary string
}

func ConnectWithHandler(ctx context.Context, serverURL string, handler auth.OAuthHandler, logger *slog.Logger) (*mcp.ClientSession, error) {
	transport := &mcp.StreamableClientTransport{
		Endpoint:             serverURL,
		OAuthHandler:         handler,
		DisableStandaloneSSE: true,
	}
	_ = logger
	client := mcp.NewClient(&mcp.Implementation{Name: "mcp-oauth-cli", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, err
	}
	return session, nil
}

func Call(ctx context.Context, st *state.State, method string, logger *slog.Logger) (*CallResult, error) {
	if err := st.RequireServer(); err != nil {
		return nil, err
	}
	if err := st.RequireToken(); err != nil {
		return nil, err
	}
	session, err := ConnectWithHandler(ctx, st.ServerURL, &StaticOAuthHandler{Token: oauthToken(st.Token)}, logger)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = session.Close()
	}()
	switch method {
	case "ping":
		if err := session.Ping(ctx, nil); err != nil {
			return nil, err
		}
		return &CallResult{Method: method, Summary: "ping ok"}, nil
	case "tools/list":
		res, err := session.ListTools(ctx, nil)
		if err != nil {
			return nil, err
		}
		return &CallResult{Method: method, Summary: fmt.Sprintf("%d tools", len(res.Tools))}, nil
	case "resources/list":
		res, err := session.ListResources(ctx, nil)
		if err != nil {
			return nil, err
		}
		return &CallResult{Method: method, Summary: fmt.Sprintf("%d resources", len(res.Resources))}, nil
	case "prompts/list":
		res, err := session.ListPrompts(ctx, nil)
		if err != nil {
			return nil, err
		}
		return &CallResult{Method: method, Summary: fmt.Sprintf("%d prompts", len(res.Prompts))}, nil
	default:
		return nil, fmt.Errorf("unsupported MCP method %q", method)
	}
}

func AppendCall(st *state.State, method string, res *CallResult, err error) {
	rec := state.CallRecord{Method: method, CreatedAt: time.Now().UTC()}
	if err != nil {
		rec.Error = err.Error()
	} else {
		rec.OK = true
		rec.Summary = res.Summary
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
