package oauthflow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

type DiscoverResult struct {
	MetadataURL string
	Protected   *oauthex.ProtectedResourceMetadata
	AuthServer  *oauthex.AuthServerMeta
}

func Discover(ctx context.Context, serverURL string, client *http.Client) (*DiscoverResult, error) {
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	candidates, err := protectedResourceMetadataURLs(serverURL)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, candidate := range candidates {
		prm, err := oauthex.GetProtectedResourceMetadata(ctx, candidate.metadataURL, candidate.resourceURL, client)
		if err != nil {
			lastErr = err
			continue
		}
		if prm == nil {
			continue
		}
		if len(prm.AuthorizationServers) == 0 {
			return nil, errors.New("protected resource metadata has no authorization_servers")
		}
		asm, err := auth.GetAuthServerMetadata(ctx, prm.AuthorizationServers[0], client)
		if err != nil {
			return nil, err
		}
		if asm == nil {
			asm = fallbackAuthServerMetadata(prm.AuthorizationServers[0])
		}
		return &DiscoverResult{MetadataURL: candidate.metadataURL, Protected: prm, AuthServer: asm}, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("protected resource metadata discovery failed: %w", lastErr)
	}
	return nil, errors.New("protected resource metadata discovery failed")
}

func VerifyPKCES256(asm *oauthex.AuthServerMeta) bool {
	if asm == nil {
		return false
	}
	for _, method := range asm.CodeChallengeMethodsSupported {
		if strings.EqualFold(method, "S256") {
			return true
		}
	}
	return false
}

type metadataCandidate struct {
	metadataURL string
	resourceURL string
}

func protectedResourceMetadataURLs(resourceURL string) ([]metadataCandidate, error) {
	var urls []metadataCandidate
	ru, err := url.Parse(resourceURL)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL %q: %w", resourceURL, err)
	}
	if ru.Scheme == "" || ru.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q: scheme and host are required", resourceURL)
	}
	mu := *ru
	mu.RawPath = ""
	mu.RawQuery = ""
	mu.Fragment = ""

	trimmedPath := strings.TrimLeft(ru.Path, "/")
	if trimmedPath != "" {
		mu.Path = "/.well-known/oauth-protected-resource/" + trimmedPath
		urls = append(urls, metadataCandidate{metadataURL: mu.String(), resourceURL: resourceURL})
	}

	rootResource := *ru
	rootResource.Path = ""
	rootResource.RawPath = ""
	rootResource.RawQuery = ""
	rootResource.Fragment = ""
	mu.Path = "/.well-known/oauth-protected-resource"
	urls = append(urls, metadataCandidate{metadataURL: mu.String(), resourceURL: rootResource.String()})
	return urls, nil
}

func fallbackAuthServerMetadata(issuer string) *oauthex.AuthServerMeta {
	base := strings.TrimRight(issuer, "/")
	return &oauthex.AuthServerMeta{
		Issuer:                issuer,
		AuthorizationEndpoint: base + "/authorize",
		TokenEndpoint:         base + "/token",
		RegistrationEndpoint:  base + "/register",
	}
}
