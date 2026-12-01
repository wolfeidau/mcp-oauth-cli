package mcptest

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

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

func TestStaticOAuthHandlerAuthorizeClosesResponseBody(t *testing.T) {
	body := &trackingReadCloser{Reader: strings.NewReader("unauthorized")}
	resp := &http.Response{StatusCode: http.StatusUnauthorized, Body: body}

	err := (&StaticOAuthHandler{}).Authorize(context.Background(), nil, resp)
	if !errors.Is(err, ErrSavedTokenRejected) {
		t.Fatalf("Authorize error = %v, want %v", err, ErrSavedTokenRejected)
	}
	if !body.closed {
		t.Fatal("Authorize did not close response body")
	}
}

func TestCallPaginatesResourcesAndPrompts(t *testing.T) {
	ctx := context.Background()
	server := mcp.NewServer(&mcp.Implementation{Name: "test-server", Version: "1.0.0"}, &mcp.ServerOptions{
		PageSize: 1,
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

	res, err := call(ctx, clientSession, "resources/list")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary != "2 resources" {
		t.Fatalf("resources/list summary = %q, want %q", res.Summary, "2 resources")
	}

	res, err = call(ctx, clientSession, "prompts/list")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary != "2 prompts" {
		t.Fatalf("prompts/list summary = %q, want %q", res.Summary, "2 prompts")
	}
}

func TestNilGuards(t *testing.T) {
	if got := ServerInstructions(nil); got != "" {
		t.Fatalf("ServerInstructions(nil) = %q, want empty", got)
	}
	AppendCall(nil, "ping", nil, nil)
	st := &state.State{}
	AppendCall(st, "ping", nil, nil)
	if len(st.Calls) != 1 || !st.Calls[0].OK {
		t.Fatalf("AppendCall with nil res failed: %#v", st.Calls)
	}
}
