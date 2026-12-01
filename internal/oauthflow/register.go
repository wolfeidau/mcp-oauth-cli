package oauthflow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/wolfeidau/mcp-oauth-cli/internal/app"
	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

const DefaultCallbackPort = 3142

type RegisterOptions struct {
	RedirectURL             string
	ClientName              string
	Scopes                  []string
	ClientID                string
	ClientSecret            string
	TokenEndpointAuthMethod string
}

func Register(ctx context.Context, st *state.State, opts RegisterOptions, client *http.Client) error {
	if err := st.RequireAuthServer(); err != nil {
		return err
	}
	if opts.RedirectURL != "" {
		st.RedirectURL = opts.RedirectURL
	}
	if st.RedirectURL == "" {
		st.RedirectURL = defaultRedirectURL(DefaultCallbackPort)
	}
	if opts.ClientID != "" {
		st.Client = &state.ClientState{
			Mode:                    "preregistered",
			ClientID:                opts.ClientID,
			ClientSecret:            opts.ClientSecret,
			TokenEndpointAuthMethod: opts.TokenEndpointAuthMethod,
		}
		return nil
	}
	if st.Discovery.AuthServer.RegistrationEndpoint == "" {
		return errors.New("authorization server has no registration_endpoint; pass --client-id for a pre-registered client")
	}
	meta := newRegistrationMetadata(st.RedirectURL, opts.ClientName, opts.Scopes)
	reg, err := oauthex.RegisterClient(ctx, st.Discovery.AuthServer.RegistrationEndpoint, meta, client)
	if err != nil {
		return err
	}
	st.Client = &state.ClientState{
		Mode:                    "dynamic",
		ClientID:                reg.ClientID,
		ClientSecret:            reg.ClientSecret,
		TokenEndpointAuthMethod: reg.TokenEndpointAuthMethod,
		Registration:            reg,
	}
	return nil
}

func defaultRedirectURL(port int) string {
	return fmt.Sprintf("http://localhost:%d", port)
}

func newRegistrationMetadata(redirectURL, clientName string, scopes []string) *oauthex.ClientRegistrationMetadata {
	if clientName == "" {
		clientName = app.Name
	}
	return &oauthex.ClientRegistrationMetadata{
		RedirectURIs:  []string{redirectURL},
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"},
		ClientName:    clientName,
		Scope:         strings.Join(scopes, " "),
	}
}
