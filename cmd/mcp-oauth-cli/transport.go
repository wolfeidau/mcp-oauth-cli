package main

import "net/http"

type userAgentTransport struct {
	userAgent string
	base      http.RoundTripper
}

func (t userAgentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	if t.userAgent == "" || req.Header.Get("User-Agent") != "" {
		return base.RoundTrip(req)
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set("User-Agent", t.userAgent)
	return base.RoundTrip(cloned)
}

func clientWithUserAgent(client *http.Client, userAgent string) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	withHeader := *client
	withHeader.Transport = userAgentTransport{
		userAgent: userAgent,
		base:      client.Transport,
	}
	return &withHeader
}
