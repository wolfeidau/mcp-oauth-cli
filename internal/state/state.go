package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const DefaultPath = ".mcp-oauth-cli/state.json"

type State struct {
	RedirectURL          string                 `json:"redirect_url,omitempty"`
	Discovery            *DiscoveryState        `json:"discovery,omitempty"`
	Client               *ClientState           `json:"client,omitempty"`
	Authorization        *AuthorizationState    `json:"authorization,omitempty"`
	CurrentToken         *TokenState            `json:"current_token,omitempty"`
	PreviousTokens       []TokenState           `json:"previous_tokens,omitempty"`
	Tools                []*mcp.Tool            `json:"tools,omitempty"`
	ToolsListedAt        time.Time              `json:"tools_listed_at,omitempty"`
	ServerInstructions   string                 `json:"server_instructions,omitempty"`
	ServerInstructionsAt time.Time              `json:"server_instructions_at,omitempty"`
	Calls                []CallRecord           `json:"calls,omitempty"`
	RotationAttempts     []RotationAttempt      `json:"rotation_attempts,omitempty"`
	OldRefreshChecks     []OldRefreshTokenCheck `json:"old_refresh_checks,omitempty"`
}

type legacyState struct {
	RedirectURL          string                  `json:"redirect_url,omitempty"`
	Discovery            *DiscoveryState         `json:"discovery,omitempty"`
	ServerURL            string                  `json:"server_url,omitempty"`
	Protected            *ProtectedResourceState `json:"protected_resource,omitempty"`
	AuthServer           *oauthex.AuthServerMeta `json:"auth_server,omitempty"`
	Client               *ClientState            `json:"client,omitempty"`
	Authorization        *AuthorizationState     `json:"authorization,omitempty"`
	CurrentToken         *TokenState             `json:"current_token,omitempty"`
	Token                *TokenState             `json:"token,omitempty"`
	PreviousTokens       []TokenState            `json:"previous_tokens,omitempty"`
	TokenHistory         []TokenState            `json:"token_history,omitempty"`
	Tools                []*mcp.Tool             `json:"tools,omitempty"`
	ToolsListedAt        time.Time               `json:"tools_listed_at,omitempty"`
	ServerInstructions   string                  `json:"server_instructions,omitempty"`
	ServerInstructionsAt time.Time               `json:"server_instructions_at,omitempty"`
	Calls                []CallRecord            `json:"calls,omitempty"`
	RotationAttempts     []RotationAttempt       `json:"rotation_attempts,omitempty"`
	OldRefreshChecks     []OldRefreshTokenCheck  `json:"old_refresh_checks,omitempty"`
}

func (s *State) UnmarshalJSON(data []byte) error {
	var legacy legacyState
	if err := json.Unmarshal(data, &legacy); err != nil {
		return err
	}
	s.RedirectURL = legacy.RedirectURL
	s.Discovery = legacy.Discovery
	if s.Discovery == nil && (legacy.ServerURL != "" || legacy.Protected != nil || legacy.AuthServer != nil) {
		s.Discovery = &DiscoveryState{
			ServerURL:  legacy.ServerURL,
			Protected:  legacy.Protected,
			AuthServer: legacy.AuthServer,
		}
	}
	s.Client = legacy.Client
	s.Authorization = legacy.Authorization
	s.CurrentToken = legacy.CurrentToken
	if s.CurrentToken == nil {
		s.CurrentToken = legacy.Token
	}
	s.PreviousTokens = legacy.PreviousTokens
	if len(s.PreviousTokens) == 0 {
		s.PreviousTokens = legacy.TokenHistory
	}
	s.Tools = legacy.Tools
	s.ToolsListedAt = legacy.ToolsListedAt
	s.ServerInstructions = legacy.ServerInstructions
	s.ServerInstructionsAt = legacy.ServerInstructionsAt
	s.Calls = legacy.Calls
	s.RotationAttempts = legacy.RotationAttempts
	s.OldRefreshChecks = legacy.OldRefreshChecks
	return nil
}

type DiscoveryState struct {
	ServerURL  string                  `json:"server_url,omitempty"`
	Protected  *ProtectedResourceState `json:"protected_resource,omitempty"`
	AuthServer *oauthex.AuthServerMeta `json:"auth_server,omitempty"`
}

type ProtectedResourceState struct {
	MetadataURL string                             `json:"metadata_url,omitempty"`
	Metadata    *oauthex.ProtectedResourceMetadata `json:"metadata,omitempty"`
}

type ClientState struct {
	Mode                    string                              `json:"mode,omitempty"`
	ClientID                string                              `json:"client_id,omitempty"`
	ClientSecret            string                              `json:"client_secret,omitempty"`
	TokenEndpointAuthMethod string                              `json:"token_endpoint_auth_method,omitempty"`
	Registration            *oauthex.ClientRegistrationResponse `json:"registration,omitempty"`
}

type AuthorizationState struct {
	AuthURL    string    `json:"auth_url,omitempty"`
	Code       string    `json:"code,omitempty"`
	State      string    `json:"state,omitempty"`
	ReceivedAt time.Time `json:"received_at,omitempty"`
}

type TokenState struct {
	AccessToken        string          `json:"access_token,omitempty"`
	TokenType          string          `json:"token_type,omitempty"`
	RefreshToken       string          `json:"refresh_token,omitempty"`
	Expiry             time.Time       `json:"expiry,omitempty"`
	Scope              string          `json:"scope,omitempty"`
	AccessFingerprint  string          `json:"access_fingerprint,omitempty"`
	RefreshFingerprint string          `json:"refresh_fingerprint,omitempty"`
	ReceivedAt         time.Time       `json:"received_at,omitempty"`
	Raw                json.RawMessage `json:"raw,omitempty"`
}

type CallRecord struct {
	Method    string    `json:"method"`
	OK        bool      `json:"ok"`
	Summary   string    `json:"summary,omitempty"`
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type RotationAttempt struct {
	Iteration         int       `json:"iteration"`
	BeforeFingerprint string    `json:"before_fingerprint,omitempty"`
	AfterFingerprint  string    `json:"after_fingerprint,omitempty"`
	Rotated           bool      `json:"rotated"`
	Error             string    `json:"error,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

type OldRefreshTokenCheck struct {
	HistoryIndex          int       `json:"history_index"`
	OriginalReceivedAt    time.Time `json:"original_received_at,omitempty"`
	RefreshFingerprint    string    `json:"refresh_fingerprint,omitempty"`
	Usable                bool      `json:"usable"`
	NewAccessFingerprint  string    `json:"new_access_fingerprint,omitempty"`
	NewRefreshFingerprint string    `json:"new_refresh_fingerprint,omitempty"`
	RefreshTokenRotated   bool      `json:"refresh_token_rotated"`
	RefreshTokenReused    bool      `json:"refresh_token_reused"`
	Error                 string    `json:"error,omitempty"`
	CheckedAt             time.Time `json:"checked_at"`
}

func Load(path string) (*State, error) {
	if path == "" {
		path = DefaultPath
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func Save(path string, st *State) error {
	if path == "" {
		path = DefaultPath
	}
	if st == nil {
		return errors.New("state is nil")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *State) RequireServer() error {
	if s == nil || s.Discovery == nil || s.Discovery.ServerURL == "" {
		return errors.New("server URL is missing; run discover first")
	}
	return nil
}

func (s *State) RequireAuthServer() error {
	if s == nil || s.Discovery == nil || s.Discovery.AuthServer == nil {
		return errors.New("authorization server metadata is missing; run discover first")
	}
	return nil
}

func (s *State) RequireClient() error {
	if s == nil || s.Client == nil || s.Client.ClientID == "" {
		return errors.New("client registration is missing; run register first")
	}
	return nil
}

func (s *State) RequireToken() error {
	if s == nil || s.CurrentToken == nil || s.CurrentToken.AccessToken == "" {
		return errors.New("access token is missing; run authorize first")
	}
	return nil
}

func SetToken(st *State, tok TokenState) {
	if st == nil {
		return
	}
	tok.ReceivedAt = time.Now().UTC()
	tok.AccessFingerprint = Fingerprint(tok.AccessToken)
	tok.RefreshFingerprint = Fingerprint(tok.RefreshToken)
	if st.CurrentToken != nil {
		st.PreviousTokens = append(st.PreviousTokens, *st.CurrentToken)
	}
	st.CurrentToken = &tok
}

func SetTools(st *State, tools []*mcp.Tool) {
	if st == nil {
		return
	}
	st.Tools = tools
	st.ToolsListedAt = time.Now().UTC()
}

func SetServerInstructions(st *State, instructions string) {
	if st == nil {
		return
	}
	st.ServerInstructions = instructions
	st.ServerInstructionsAt = time.Now().UTC()
}

func Fingerprint(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:16]
}

func Redacted(secret string) string {
	fp := Fingerprint(secret)
	if fp == "" {
		return ""
	}
	return fmt.Sprintf("sha256:%s", fp)
}
