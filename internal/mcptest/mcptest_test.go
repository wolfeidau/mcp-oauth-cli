package mcptest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type trackingReadCloser struct {
	io.Reader
	closed bool
}

func (r *trackingReadCloser) Close() error {
	r.closed = true
	return nil
}

func TestStaticOAuthHandler(t *testing.T) {
	var nilHandler *StaticOAuthHandler
	ts, err := nilHandler.TokenSource(context.Background())
	if err != nil || ts != nil {
		t.Fatalf("nil handler TokenSource = (%v, %v), want (nil, nil)", ts, err)
	}

	empty := &StaticOAuthHandler{}
	ts, err = empty.TokenSource(context.Background())
	if err != nil || ts != nil {
		t.Fatalf("empty handler TokenSource = (%v, %v), want (nil, nil)", ts, err)
	}

	wantTok := &oauth2.Token{AccessToken: "tok-1", TokenType: "Bearer"}
	valid := &StaticOAuthHandler{Token: wantTok}
	ts, err = valid.TokenSource(context.Background())
	if err != nil || ts == nil {
		t.Fatalf("valid handler TokenSource = (%v, %v)", ts, err)
	}
	gotTok, err := ts.Token()
	if err != nil || gotTok.AccessToken != "tok-1" {
		t.Fatalf("Token() = (%#v, %v)", gotTok, err)
	}

	body := &trackingReadCloser{Reader: strings.NewReader("unauthorized")}
	resp := &http.Response{StatusCode: http.StatusUnauthorized, Body: body}
	err = empty.Authorize(context.Background(), nil, resp)
	if !errors.Is(err, ErrSavedTokenRejected) {
		t.Fatalf("Authorize error = %v, want %v", err, ErrSavedTokenRejected)
	}
	if !body.closed {
		t.Fatal("Authorize did not close response body")
	}
}

func TestIsSavedTokenRejected(t *testing.T) {
	if IsSavedTokenRejected(nil) {
		t.Fatal("nil error should not match")
	}
	if !IsSavedTokenRejected(ErrSavedTokenRejected) {
		t.Fatal("sentinel error should match")
	}
	if !IsSavedTokenRejected(fmt.Errorf("wrapped: %w", ErrSavedTokenRejected)) {
		t.Fatal("wrapped sentinel should match")
	}
	if !IsSavedTokenRejected(errors.New("prefix: " + ErrSavedTokenRejected.Error())) {
		t.Fatal("string match fallback should match")
	}
	if IsSavedTokenRejected(errors.New("other error")) {
		t.Fatal("unrelated error should not match")
	}
}

func TestCallMethodsAndPagination(t *testing.T) {
	ctx := context.Background()
	server := mcp.NewServer(&mcp.Implementation{Name: "test-server", Version: "1.0.0"}, &mcp.ServerOptions{
		PageSize:     1,
		Instructions: "Use the echo tool first.",
	})
	mcp.AddTool(server, &mcp.Tool{Name: "echo", Description: "Echo input"}, func(_ context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	server.AddResource(&mcp.Resource{URI: "file:///a", Name: "a"}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{}, nil
	})
	server.AddResource(&mcp.Resource{URI: "file:///b", Name: "b"}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{}, nil
	})
	server.AddPrompt(&mcp.Prompt{Name: "p1"}, func(_ context.Context, _ *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{}, nil
	})
	server.AddPrompt(&mcp.Prompt{Name: "p2"}, func(_ context.Context, _ *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{}, nil
	})

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = serverSession.Close() }()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientSession.Close() }()

	if got := ServerInstructions(clientSession); got != "Use the echo tool first." {
		t.Fatalf("ServerInstructions = %q", got)
	}

	for _, tc := range []struct {
		method      string
		wantSummary string
		wantTools   int
	}{
		{method: "tools/list", wantSummary: "1 tools", wantTools: 1},
		{method: "resources/list", wantSummary: "2 resources"},
		{method: "prompts/list", wantSummary: "2 prompts"},
	} {
		res, err := call(ctx, clientSession, tc.method)
		if err != nil {
			t.Fatalf("call(%s): %v", tc.method, err)
		}
		if res.Summary != tc.wantSummary {
			t.Fatalf("call(%s) summary = %q, want %q", tc.method, res.Summary, tc.wantSummary)
		}
		if len(res.Tools) != tc.wantTools {
			t.Fatalf("call(%s) tools = %d, want %d", tc.method, len(res.Tools), tc.wantTools)
		}
	}

	// MCP 2026-07-28 removes ping; call("ping") propagates the protocol error.
	if _, err := call(ctx, clientSession, "ping"); err == nil {
		t.Fatal("expected ping error on protocol 2026-07-28")
	}

	if _, err := call(ctx, clientSession, "unknown/method"); err == nil {
		t.Fatal("expected error for unsupported method")
	}
}

func TestAppendCallAndPreconditions(t *testing.T) {
	if got := ServerInstructions(nil); got != "" {
		t.Fatalf("ServerInstructions(nil) = %q, want empty", got)
	}
	AppendCall(nil, "ping", nil, nil)

	st := &state.State{}
	AppendCall(st, "tools/list", &CallResult{
		Method:       "tools/list",
		Summary:      "1 tools",
		Tools:        []*mcp.Tool{{Name: "weather"}},
		Instructions: "Always check weather.",
	}, nil)
	if len(st.Calls) != 1 || !st.Calls[0].OK || len(st.Tools) != 1 || st.ServerInstructions != "Always check weather." {
		t.Fatalf("unexpected state after tools/list AppendCall: %#v", st)
	}

	AppendCall(st, "ping", &CallResult{Method: "ping", Summary: "ping ok"}, nil)
	if len(st.Tools) != 1 {
		t.Fatalf("ping AppendCall overwrote tools: %#v", st.Tools)
	}

	AppendCall(st, "ping", nil, nil)
	if len(st.Calls) != 3 || !st.Calls[2].OK || st.Calls[2].Summary != "" {
		t.Fatalf("AppendCall with nil res and nil err failed: %#v", st.Calls)
	}

	AppendCall(st, "ping", nil, errors.New("boom"))
	if len(st.Calls) != 4 || st.Calls[3].OK || st.Calls[3].Error != "boom" {
		t.Fatalf("unexpected error CallRecord: %#v", st.Calls[3])
	}

	c := &Client{}
	err := func() error {
		_, err := c.Call(context.Background(), &state.State{
			CurrentToken: &state.TokenState{AccessToken: "a1"},
		}, "ping")
		return err
	}()
	if err == nil || !strings.Contains(err.Error(), "server URL is missing") {
		t.Fatalf("missing server error = %v, want substring %q", err, "server URL is missing")
	}
	_, err = c.Call(context.Background(), &state.State{
		Discovery: &state.DiscoveryState{ServerURL: "https://mcp.example.com/mcp"},
	}, "ping")
	if err == nil || !strings.Contains(err.Error(), "access token is missing") {
		t.Fatalf("missing token error = %v, want substring %q", err, "access token is missing")
	}

	if oauthToken(nil) != nil {
		t.Fatal("oauthToken(nil) should return nil")
	}
	exp := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	converted := oauthToken(&state.TokenState{
		AccessToken:  "acc",
		TokenType:    "Bearer",
		RefreshToken: "ref",
		Expiry:       exp,
	})
	if converted.AccessToken != "acc" || converted.RefreshToken != "ref" || !converted.Expiry.Equal(exp) {
		t.Fatalf("unexpected oauthToken conversion: %#v", converted)
	}
}
