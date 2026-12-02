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
	ClientSecret             string        `json:"client_secret,omitempty"`
	RegistrationClientSecret string        `json:"registration_client_secret,omitempty"`
	CurrentToken             *TokenSecrets `json:"current_token,omitempty"`
}

type TokenSecrets struct {
	AccessToken  string `json:"access_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

func (b *SecretBundle) hasSecrets() bool {
	if b == nil {
		return false
	}
	if b.ClientSecret != "" || b.RegistrationClientSecret != "" {
		return true
	}
	return b.CurrentToken != nil && b.CurrentToken.hasSecrets()
}

func (t TokenSecrets) hasSecrets() bool {
	return t.AccessToken != "" || t.RefreshToken != ""
}

func prevSecretAccount(secretID string, index int) string {
	return fmt.Sprintf("%s/prev/%d", secretID, index)
}

// LoadWithSecrets loads the state file and, when store is non-nil and SecretID
// is set, hydrates the current token and client secrets from store.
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
	applyPrimarySecrets(st, &bundle)
	return st, nil
}

// LoadWithHistorySecrets loads the state file, current secrets, and per-entry
// historical refresh tokens stored under <secret_id>/prev/<index>.
func LoadWithHistorySecrets(path string, store secretstore.Store) (*State, error) {
	st, err := LoadWithSecrets(path, store)
	if err != nil {
		return nil, err
	}
	if store == nil || st.SecretID == "" {
		return st, nil
	}
	for i := range st.PreviousTokens {
		if st.PreviousTokens[i].RefreshToken != "" || st.PreviousTokens[i].RefreshFingerprint == "" {
			continue
		}
		raw, err := store.Get(prevSecretAccount(st.SecretID, i))
		if err != nil {
			if errors.Is(err, secretstore.ErrNotFound) {
				continue
			}
			return nil, err
		}
		var ts TokenSecrets
		if err := json.Unmarshal([]byte(raw), &ts); err != nil {
			return nil, fmt.Errorf("decode historical secret %d for %q: %w", i, st.SecretID, err)
		}
		st.PreviousTokens[i].RefreshToken = ts.RefreshToken
	}
	return st, nil
}

// SaveWithSecrets writes state to disk. When store is non-nil, current token
// and client secrets are stored under st.SecretID, historical refresh tokens
// are stored in separate <secret_id>/prev/<index> entries so the primary item
// stays bounded in size, and raw secrets are stripped from disk while
// preserving metadata and SHA-256 fingerprints.
func SaveWithSecrets(path string, st *State, store secretstore.Store) error {
	if st == nil {
		return errors.New("state is nil")
	}
	if store == nil {
		return Save(path, st)
	}
	bundle := extractPrimarySecrets(st)
	hasHistoryInMem := hasInMemoryHistoryRefresh(st)
	hasAnyHistory := hasHistoryInMem || hasHistoryFingerprints(st)

	if bundle.hasSecrets() || hasHistoryInMem {
		if st.SecretID == "" {
			id, err := newSecretID(st)
			if err != nil {
				return err
			}
			st.SecretID = id
		}
	}

	if bundle.hasSecrets() {
		data, err := json.Marshal(bundle) //nolint:gosec // marshaling secret bundle specifically for OS keyring storage
		if err != nil {
			return fmt.Errorf("encode secrets: %w", err)
		}
		if err := store.Set(st.SecretID, string(data)); err != nil {
			return err
		}
	} else if st.SecretID != "" && !hasAnyHistory {
		if err := store.Delete(st.SecretID); err != nil && !errors.Is(err, secretstore.ErrNotFound) {
			return err
		}
		st.SecretID = ""
	}

	if st.SecretID != "" {
		for i, tok := range st.PreviousTokens {
			if tok.RefreshToken == "" {
				continue
			}
			data, err := json.Marshal(TokenSecrets{RefreshToken: tok.RefreshToken}) //nolint:gosec // marshaling historical refresh token specifically for OS keyring storage
			if err != nil {
				return fmt.Errorf("encode historical secret %d: %w", i, err)
			}
			if err := store.Set(prevSecretAccount(st.SecretID, i), string(data)); err != nil {
				return err
			}
		}
	}

	return Save(path, scrubForDisk(st))
}

// ClearSecrets removes stored secrets (primary and per-entry history) from
// store and clears tokens, client secrets, and authorization codes from st
// before saving to disk. If st.SecretID is set, store must be non-nil and
// keyring deletion must succeed before st.SecretID is cleared on disk.
func ClearSecrets(path string, st *State, store secretstore.Store) error {
	if st == nil {
		return errors.New("state is nil")
	}
	if st.SecretID != "" {
		if store == nil {
			return fmt.Errorf("cannot clear keyring secrets for %q without a keyring store", st.SecretID)
		}
		if err := store.Delete(st.SecretID); err != nil && !errors.Is(err, secretstore.ErrNotFound) {
			return err
		}
		for i := range st.PreviousTokens {
			if err := store.Delete(prevSecretAccount(st.SecretID, i)); err != nil && !errors.Is(err, secretstore.ErrNotFound) {
				return err
			}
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

func extractPrimarySecrets(st *State) *SecretBundle {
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
		}
		if ts.hasSecrets() {
			bundle.CurrentToken = &ts
		}
	}
	return bundle
}

func hasInMemoryHistoryRefresh(st *State) bool {
	for _, tok := range st.PreviousTokens {
		if tok.RefreshToken != "" {
			return true
		}
	}
	return false
}

func hasHistoryFingerprints(st *State) bool {
	for _, tok := range st.PreviousTokens {
		if tok.RefreshFingerprint != "" {
			return true
		}
	}
	return false
}

func applyPrimarySecrets(st *State, bundle *SecretBundle) {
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
