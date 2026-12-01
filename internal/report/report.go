package report

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

func JSON(w io.Writer, value any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func TokenSummary(w io.Writer, tok *state.TokenState, dumpSensitive bool) {
	if tok == nil {
		_, _ = fmt.Fprintln(w, "No token saved.")
		return
	}
	_, _ = fmt.Fprintf(w, "access_token: %s\n", secret(tok.AccessToken, tok.EffectiveAccessFingerprint(), dumpSensitive))
	_, _ = fmt.Fprintf(w, "refresh_token: %s\n", secret(tok.RefreshToken, tok.EffectiveRefreshFingerprint(), dumpSensitive))
	_, _ = fmt.Fprintf(w, "token_type: %s\n", tok.TokenType)
	if !tok.Expiry.IsZero() {
		_, _ = fmt.Fprintf(w, "expiry: %s\n", tok.Expiry.Format(time.RFC3339))
	}
	if tok.Scope != "" {
		_, _ = fmt.Fprintf(w, "scope: %s\n", tok.Scope)
	}
}

func StateSummary(w io.Writer, st *state.State, dumpSensitive bool) {
	if st == nil {
		return
	}
	if st.Discovery != nil {
		_, _ = fmt.Fprintf(w, "server: %s\n", st.Discovery.ServerURL)
	}
	if st.Discovery != nil && st.Discovery.Protected != nil {
		_, _ = fmt.Fprintf(w, "protected_resource_metadata: %s\n", st.Discovery.Protected.MetadataURL)
	}
	if st.Discovery != nil && st.Discovery.AuthServer != nil {
		_, _ = fmt.Fprintf(w, "issuer: %s\n", st.Discovery.AuthServer.Issuer)
		_, _ = fmt.Fprintf(w, "authorization_endpoint: %s\n", st.Discovery.AuthServer.AuthorizationEndpoint)
		_, _ = fmt.Fprintf(w, "token_endpoint: %s\n", st.Discovery.AuthServer.TokenEndpoint)
		_, _ = fmt.Fprintf(w, "registration_endpoint: %s\n", st.Discovery.AuthServer.RegistrationEndpoint)
	}
	if st.Client != nil {
		_, _ = fmt.Fprintf(w, "client: %s (%s)\n", st.Client.ClientID, st.Client.Mode)
	}
	if st.CurrentToken != nil {
		TokenSummary(w, st.CurrentToken, dumpSensitive)
	}
}

func secret(value, fingerprint string, dumpSensitive bool) string {
	if value == "" {
		return ""
	}
	if dumpSensitive {
		return value
	}
	if fingerprint != "" {
		return "sha256:" + fingerprint
	}
	return state.Redacted(value)
}
