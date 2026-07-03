package oauthflow

import (
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

func TestCodeChallenge(t *testing.T) {
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const want = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	if got := CodeChallenge(verifier); got != want {
		t.Fatalf("CodeChallenge() = %q, want %q", got, want)
	}
}

func TestProtectedResourceMetadataURLs(t *testing.T) {
	got := protectedResourceMetadataURLs("", "https://example.com/mcp")
	if len(got) != 2 {
		t.Fatalf("candidate count = %d, want 2", len(got))
	}
	if got[0].metadataURL != "https://example.com/.well-known/oauth-protected-resource/mcp" {
		t.Fatalf("first metadata URL = %q", got[0].metadataURL)
	}
	if got[0].resourceURL != "https://example.com/mcp" {
		t.Fatalf("first resource URL = %q", got[0].resourceURL)
	}
	if got[1].metadataURL != "https://example.com/.well-known/oauth-protected-resource" {
		t.Fatalf("second metadata URL = %q", got[1].metadataURL)
	}
	if got[1].resourceURL != "https://example.com" {
		t.Fatalf("second resource URL = %q", got[1].resourceURL)
	}
}

func TestCodeReceiverHandleRedirect(t *testing.T) {
	st := &state.State{}
	receiver := &codeReceiver{
		authChan: make(chan *auth.AuthorizationResult, 1),
		st:       st,
	}
	req := httptest.NewRequest("GET", "http://localhost:3142/?code=abc&state=xyz", nil)
	rec := httptest.NewRecorder()

	receiver.handleRedirect(rec, req)

	got := <-receiver.authChan
	if got.Code != "abc" || got.State != "xyz" {
		t.Fatalf("authorization result = %#v", got)
	}
	if st.Authorization == nil {
		t.Fatal("authorization state was not saved")
	}
	if st.Authorization.Code != "abc" || st.Authorization.State != "xyz" {
		t.Fatalf("saved authorization = %#v", st.Authorization)
	}
}
