package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/wolfeidau/mcp-oauth-cli/internal/secretstore"
)

type SecretBundle struct {
	ClientSecret             string         `json:"client_secret,omitempty"`
	RegistrationClientSecret string         `json:"registration_client_secret,omitempty"`
	CurrentToken             *TokenSecrets  `json:"current_token,omitempty"`
	PreviousTokens           []TokenSecrets `json:"previous_tokens,omitempty"`
}

type TokenSecrets struct {
	AccessToken  string          `json:"access_token,omitempty"`
	RefreshToken string          `json:"refresh_token,omitempty"`
	Raw          json.RawMessage `json:"raw,omitempty"`
}

func (b *SecretBundle) hasSecrets() bool {
	if b == nil {
		return false
	}
	if b.ClientSecret != "" || b.RegistrationClientSecret != "" {
		return true
	}
	if b.CurrentToken != nil && b.CurrentToken.hasSecrets() {
		return true
	}
	for _, tok := range b.PreviousTokens {
		if tok.hasSecrets() {
			return true
		}
	}
	return false
}

func (t TokenSecrets) hasSecrets() bool {
	return t.AccessToken != "" || t.RefreshToken != "" || len(t.Raw) > 0
}

// LoadWithSecrets loads the state file and, when store is non-nil and SecretID
// is set, hydrates raw tokens and client secrets from store.
func LoadWithSecrets(path string, store secretstore.Store) (*State, error) {
	st, err := Load(path)
	if err != nil {
		return nil, err
	}
	if store == nil || st.SecretID == "" {
		return st, nil
	}
	raw, err := store.Get(st.SecretID)
	if err != nil {
		if errors.Is(err, secretstore.ErrNotFound) {
			return st, nil
		}
		return nil, err
	}
	var bundle SecretBundle
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		return nil, fmt.Errorf("decode stored secrets for %q: %w", st.SecretID, err)
	}
	applySecrets(st, &bundle)
	return st, nil
}

// SaveWithSecrets writes state to disk. When store is non-nil, raw tokens and
// client secrets are stored in store under st.SecretID and stripped from the
// JSON file on disk while preserving metadata and SHA-256 fingerprints.
func SaveWithSecrets(path string, st *State, store secretstore.Store) error {
	if st == nil {
		return errors.New("state is nil")
	}
	if store == nil {
		return Save(path, st)
	}
	bundle := extractSecrets(st)
	if bundle.hasSecrets() {
		if st.SecretID == "" {
			id, err := newSecretID(st)
			if err != nil {
				return err
			}
			st.SecretID = id
		}
		data, err := json.Marshal(bundle) //nolint:gosec // marshaling secret bundle specifically for OS keyring storage
		if err != nil {
			return fmt.Errorf("encode secrets: %w", err)
		}
		if err := store.Set(st.SecretID, string(data)); err != nil {
			return err
		}
	} else if st.SecretID != "" {
		if err := store.Delete(st.SecretID); err != nil && !errors.Is(err, secretstore.ErrNotFound) {
			return err
		}
		st.SecretID = ""
	}
	return Save(path, scrubForDisk(st))
}

// ClearSecrets removes stored secrets from store (if present) and clears tokens,
// client secrets, and authorization codes from st before saving to disk.
func ClearSecrets(path string, st *State, store secretstore.Store) error {
	if st == nil {
		return errors.New("state is nil")
	}
	if store != nil && st.SecretID != "" {
		if err := store.Delete(st.SecretID); err != nil && !errors.Is(err, secretstore.ErrNotFound) {
			return err
		}
	}
	st.SecretID = ""
	st.CurrentToken = nil
	st.PreviousTokens = nil
	st.Authorization = nil
	if st.Client != nil {
		st.Client.ClientSecret = ""
		if st.Client.Registration != nil {
			st.Client.Registration.ClientSecret = ""
		}
	}
	return Save(path, st)
}

func extractSecrets(st *State) *SecretBundle {
	bundle := &SecretBundle{}
	if st.Client != nil {
		bundle.ClientSecret = st.Client.ClientSecret
		if st.Client.Registration != nil {
			bundle.RegistrationClientSecret = st.Client.Registration.ClientSecret
		}
	}
	if st.CurrentToken != nil {
		ts := TokenSecrets{
			AccessToken:  st.CurrentToken.AccessToken,
			RefreshToken: st.CurrentToken.RefreshToken,
			Raw:          st.CurrentToken.Raw,
		}
		if ts.hasSecrets() {
			bundle.CurrentToken = &ts
		}
	}
	if len(st.PreviousTokens) > 0 {
		prev := make([]TokenSecrets, len(st.PreviousTokens))
		anyPrev := false
		for i, tok := range st.PreviousTokens {
			prev[i] = TokenSecrets{
				AccessToken:  tok.AccessToken,
				RefreshToken: tok.RefreshToken,
				Raw:          tok.Raw,
			}
			if prev[i].hasSecrets() {
				anyPrev = true
			}
		}
		if anyPrev {
			bundle.PreviousTokens = prev
		}
	}
	return bundle
}

func applySecrets(st *State, bundle *SecretBundle) {
	if st == nil || bundle == nil {
		return
	}
	if st.Client != nil {
		if bundle.ClientSecret != "" {
			st.Client.ClientSecret = bundle.ClientSecret
		}
		if st.Client.Registration != nil && bundle.RegistrationClientSecret != "" {
			st.Client.Registration.ClientSecret = bundle.RegistrationClientSecret
		}
	}
	if st.CurrentToken != nil && bundle.CurrentToken != nil {
		st.CurrentToken.AccessToken = bundle.CurrentToken.AccessToken
		st.CurrentToken.RefreshToken = bundle.CurrentToken.RefreshToken
		st.CurrentToken.Raw = bundle.CurrentToken.Raw
	}
	for i := range st.PreviousTokens {
		if i >= len(bundle.PreviousTokens) {
			break
		}
		st.PreviousTokens[i].AccessToken = bundle.PreviousTokens[i].AccessToken
		st.PreviousTokens[i].RefreshToken = bundle.PreviousTokens[i].RefreshToken
		st.PreviousTokens[i].Raw = bundle.PreviousTokens[i].Raw
	}
}

func scrubForDisk(st *State) *State {
	cp := *st
	if st.Client != nil {
		client := *st.Client
		client.ClientSecret = ""
		if client.Registration != nil {
			reg := *client.Registration
			reg.ClientSecret = ""
			client.Registration = &reg
		}
		cp.Client = &client
	}
	if st.Authorization != nil {
		authz := *st.Authorization
		authz.Code = ""
		cp.Authorization = &authz
	}
	if st.CurrentToken != nil {
		tok := scrubToken(*st.CurrentToken)
		cp.CurrentToken = &tok
	}
	if len(st.PreviousTokens) > 0 {
		prev := make([]TokenState, len(st.PreviousTokens))
		for i, tok := range st.PreviousTokens {
			prev[i] = scrubToken(tok)
		}
		cp.PreviousTokens = prev
	}
	return &cp
}

func scrubToken(tok TokenState) TokenState {
	tok.AccessFingerprint = tok.EffectiveAccessFingerprint()
	tok.RefreshFingerprint = tok.EffectiveRefreshFingerprint()
	tok.AccessToken = ""
	tok.RefreshToken = ""
	tok.Raw = nil
	return tok
}

func newSecretID(st *State) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate secret id: %w", err)
	}
	id := hex.EncodeToString(raw[:])
	if st != nil && st.Discovery != nil && st.Discovery.ServerURL != "" {
		if parsed, err := url.Parse(st.Discovery.ServerURL); err == nil && parsed.Host != "" {
			return parsed.Host + "/" + id, nil
		}
	}
	return id, nil
}
