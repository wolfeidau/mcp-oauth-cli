package secretstore

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/zalando/go-keyring"
)

const (
	Service = "mcp-oauth-cli"

	gzipPrefix     = "gz1:"
	maxSecretBytes = 1 << 20 // 1 MiB safety cap on decompressed secret payloads
)

var ErrNotFound = errors.New("secret not found")

type Store interface {
	Get(account string) (string, error)
	Set(account, value string) error
	Delete(account string) error
}

type KeyringStore struct {
	service  string
	getFn    func(service, user string) (string, error)
	setFn    func(service, user, password string) error
	deleteFn func(service, user string) error
}

func NewKeyring() *KeyringStore {
	return &KeyringStore{
		service:  Service,
		getFn:    keyring.Get,
		setFn:    keyring.Set,
		deleteFn: keyring.Delete,
	}
}

func (s *KeyringStore) Get(account string) (string, error) {
	raw, err := s.getFn(s.service, account)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return "", ErrNotFound
		}
		return "", wrapKeyringError("read", err)
	}
	return decodePayload(raw)
}

func (s *KeyringStore) Set(account, value string) error {
	encoded, err := encodePayload(value)
	if err != nil {
		return fmt.Errorf("encode secret payload: %w", err)
	}
	if err := s.setFn(s.service, account, encoded); err != nil {
		return wrapKeyringError("write", err)
	}
	return nil
}

func (s *KeyringStore) Delete(account string) error {
	if err := s.deleteFn(s.service, account); err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return ErrNotFound
		}
		return wrapKeyringError("delete", err)
	}
	return nil
}

func wrapKeyringError(op string, err error) error {
	return fmt.Errorf(
		"failed to %s secret in system keyring: %w (if running on a headless system without a keyring daemon, pass --secret-store=file or set MCP_OAUTH_CLI_SECRET_STORE=file)",
		op, err,
	)
}

func encodePayload(value string) (string, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(value)); err != nil {
		_ = gz.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	encoded := gzipPrefix + base64.StdEncoding.EncodeToString(buf.Bytes())
	// Only use gzip+base64 when it actually shrinks the payload (or when the
	// raw value starts with gzipPrefix), so incompressible JWTs are not
	// expanded before go-keyring's own base64 framing.
	if len(encoded) < len(value) || strings.HasPrefix(value, gzipPrefix) {
		return encoded, nil
	}
	return value, nil
}

func decodePayload(raw string) (string, error) {
	if !strings.HasPrefix(raw, gzipPrefix) {
		return raw, nil
	}
	compressed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(raw, gzipPrefix))
	if err != nil {
		return "", fmt.Errorf("decode secret payload base64: %w", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", fmt.Errorf("open secret payload gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	data, err := io.ReadAll(io.LimitReader(gz, maxSecretBytes+1))
	if err != nil {
		return "", fmt.Errorf("read secret payload gzip: %w", err)
	}
	if len(data) > maxSecretBytes {
		return "", fmt.Errorf("secret payload exceeds maximum size (%d bytes)", maxSecretBytes)
	}
	return string(data), nil
}

type MemoryStore struct {
	mu    sync.Mutex
	items map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: make(map[string]string)}
}

func (m *MemoryStore) Get(account string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[account]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (m *MemoryStore) Set(account, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[account] = value
	return nil
}

func (m *MemoryStore) Delete(account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[account]; !ok {
		return ErrNotFound
	}
	delete(m.items, account)
	return nil
}
