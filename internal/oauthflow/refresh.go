package oauthflow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

const (
	defaultHTTPTimeout    = 30 * time.Second
	maxTokenResponseBytes = 1 << 20 // 1 MiB, matching golang.org/x/oauth2
	maxErrorBodyBytes     = 1024    // 1 KiB cap for persisted error bodies
)

func Refresh(ctx context.Context, st *state.State, client *http.Client) (*state.TokenState, error) {
	if err := st.RequireToken(); err != nil {
		return nil, err
	}
	if st.CurrentToken.RefreshToken == "" {
		return nil, errors.New("refresh token is missing; token rotation cannot be exercised")
	}
	return RefreshWithToken(ctx, st, st.CurrentToken.RefreshToken, client)
}

func RefreshWithToken(ctx context.Context, st *state.State, refreshToken string, client *http.Client) (*state.TokenState, error) {
	req, err := buildRefreshRequest(ctx, st, refreshToken)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxTokenResponseBytes {
		return nil, fmt.Errorf("refresh response exceeded %d bytes", maxTokenResponseBytes)
	}
	return parseTokenResponse(resp.StatusCode, body, refreshToken)
}

func resourceIndicator(st *state.State) string {
	if st == nil || st.Discovery == nil {
		return ""
	}
	if st.Discovery.Protected != nil && st.Discovery.Protected.Metadata != nil && st.Discovery.Protected.Metadata.Resource != "" {
		return st.Discovery.Protected.Metadata.Resource
	}
	return st.Discovery.ServerURL
}

func buildRefreshRequest(ctx context.Context, st *state.State, refreshToken string) (*http.Request, error) {
	if err := st.RequireAuthServer(); err != nil {
		return nil, err
	}
	if st.Discovery.AuthServer.TokenEndpoint == "" {
		return nil, errors.New("authorization server metadata is missing token_endpoint")
	}
	if err := st.RequireClient(); err != nil {
		return nil, err
	}
	if refreshToken == "" {
		return nil, errors.New("refresh token is missing")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	if resource := resourceIndicator(st); resource != "" {
		form.Set("resource", resource)
	}
	basicAuthHeader := prepareClientAuth(form, st.Client)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, st.Discovery.AuthServer.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basicAuthHeader != "" {
		req.Header.Set("Authorization", basicAuthHeader)
	}
	return req, nil
}

func parseTokenResponse(statusCode int, body []byte, fallbackRefreshToken string) (*state.TokenState, error) {
	if statusCode < 200 || statusCode > 299 {
		errBody := string(body)
		if len(errBody) > maxErrorBodyBytes {
			errBody = errBody[:maxErrorBodyBytes] + "...(truncated)"
		}
		return nil, fmt.Errorf("refresh failed: status=%d body=%s", statusCode, errBody)
	}
	var parsed tokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	if parsed.Error != "" {
		if parsed.ErrorDescription != "" {
			return nil, fmt.Errorf("refresh failed: %s: %s", parsed.Error, parsed.ErrorDescription)
		}
		return nil, fmt.Errorf("refresh failed: %s", parsed.Error)
	}
	if parsed.AccessToken == "" {
		return nil, errors.New("refresh response missing access_token")
	}
	tok := parsed.toTokenState(body)
	if tok.RefreshToken == "" {
		tok.RefreshToken = fallbackRefreshToken
	}
	return tok, nil
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int64  `json:"expires_in"`
	Scope            string `json:"scope"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func (r tokenResponse) toTokenState(raw []byte) *state.TokenState {
	expiry := time.Time{}
	if r.ExpiresIn > 0 {
		expiry = time.Now().Add(time.Duration(r.ExpiresIn) * time.Second).UTC()
	}
	return &state.TokenState{
		AccessToken:  r.AccessToken,
		TokenType:    r.TokenType,
		RefreshToken: r.RefreshToken,
		Expiry:       expiry,
		Scope:        r.Scope,
		Raw:          append([]byte(nil), raw...),
	}
}

func prepareClientAuth(form url.Values, client *state.ClientState) string {
	method := client.TokenEndpointAuthMethod
	if method == "" {
		if client.ClientSecret == "" {
			method = "none"
		} else {
			method = "client_secret_basic"
		}
	}
	switch method {
	case "client_secret_post", "none":
		form.Set("client_id", client.ClientID)
		if method != "none" && client.ClientSecret != "" {
			form.Set("client_secret", client.ClientSecret)
		}
		return ""
	default:
		// RFC 6749 Section 2.3.1 requires form-URL-encoding client credentials before base64.
		encoded := url.QueryEscape(client.ClientID) + ":" + url.QueryEscape(client.ClientSecret)
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(encoded))
	}
}
