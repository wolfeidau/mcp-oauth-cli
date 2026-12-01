package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

func TestClientWithUserAgentAddsHeader(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		got = req.Header.Get("User-Agent")
	}))
	defer server.Close()

	client := clientWithUserAgent(server.Client(), "mcp-oauth-cli/9.9.9")
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if got != "mcp-oauth-cli/9.9.9" {
		t.Fatalf("User-Agent = %q, want %q", got, "mcp-oauth-cli/9.9.9")
	}
}

func TestClientWithUserAgentPreservesExplicitHeader(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		got = req.Header.Get("User-Agent")
	}))
	defer server.Close()

	client := clientWithUserAgent(server.Client(), "mcp-oauth-cli/9.9.9")
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "custom-client/1.2.3")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if got != "custom-client/1.2.3" {
		t.Fatalf("User-Agent = %q, want %q", got, "custom-client/1.2.3")
	}
}

func TestTokenNeedsRefresh(t *testing.T) {
	now := time.Date(2026, 7, 6, 3, 55, 0, 0, time.UTC)

	tests := []struct {
		name string
		tok  *state.TokenState
		want bool
	}{
		{
			name: "expired token with refresh token",
			tok:  &state.TokenState{RefreshToken: "refresh", Expiry: now.Add(-time.Minute)},
			want: true,
		},
		{
			name: "token expiring inside skew",
			tok:  &state.TokenState{RefreshToken: "refresh", Expiry: now.Add(30 * time.Second)},
			want: true,
		},
		{
			name: "valid token outside skew",
			tok:  &state.TokenState{RefreshToken: "refresh", Expiry: now.Add(2 * time.Minute)},
			want: false,
		},
		{
			name: "missing refresh token",
			tok:  &state.TokenState{Expiry: now.Add(-time.Minute)},
			want: false,
		},
		{
			name: "missing expiry",
			tok:  &state.TokenState{RefreshToken: "refresh"},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tokenNeedsRefresh(tt.tok, now); got != tt.want {
				t.Fatalf("tokenNeedsRefresh() = %v, want %v", got, tt.want)
			}
		})
	}
}
