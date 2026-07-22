# mcp-oauth-cli

`mcp-oauth-cli` is a Go CLI for acting as an MCP client against protected Streamable HTTP MCP servers, authenticating with OAuth, saving inspection state, and testing token refresh/rotation behavior.

It uses:

- `github.com/modelcontextprotocol/go-sdk/mcp` for the MCP client.
- `github.com/modelcontextprotocol/go-sdk/auth` for OAuth Authorization Code + PKCE handling.
- `github.com/alecthomas/kong` for the CLI.
- Standard library `log/slog` for structured logs.

## Install

From this repository:

```sh
go run ./cmd/mcp-oauth-cli --help
```

Or build a local binary:

```sh
go build -o mcp-oauth-cli ./cmd/mcp-oauth-cli
./mcp-oauth-cli --help
```

## State And Secrets

The CLI is designed as a step-by-step inspection tool. Commands read and write a JSON state bundle at:

```sh
.mcp-oauth-cli/state.json
```

Override it with `--state`:

```sh
mcp-oauth-cli --state ./tmp/state.json show
```

The state file is written with `0600` permissions and may contain sensitive values such as client secrets, authorization codes, access tokens, and refresh tokens. Human-readable output redacts token values by default and prints SHA-256 fingerprints. Use `--dump-sensitive` only when you explicitly want raw token values.

`.mcp-oauth-cli/` is ignored by git.

## Global Flags

These flags work with every command:

```sh
--state      Path to the saved inspection state. Default: .mcp-oauth-cli/state.json
--format     Output format: text or json. Default: text
--log-level  Log level: debug, info, warn, error. Default: info
--log-format Log format: text or json. Default: text
```

Command results are written to stdout. Logs are written to stderr.

## Typical Workflow

The normal flow is:

```sh
discover -> register -> authorize -> call -> token --refresh -> rotate
```

### 1. Discover OAuth Metadata

Discover protected resource metadata and authorization server metadata for a Streamable HTTP MCP endpoint:

```sh
mcp-oauth-cli discover --server https://example.com/mcp
```

This saves:

- MCP server URL.
- Protected resource metadata URL.
- Protected resource metadata.
- Authorization server metadata.
- Whether PKCE `S256` support is advertised.

Write to a different state file for this first step:

```sh
mcp-oauth-cli discover \
  --server https://example.com/mcp \
  --out ./state/example.json
```

Machine-readable output:

```sh
mcp-oauth-cli --format json discover --server https://example.com/mcp
```

### 2. Register A Client

If the authorization server supports Dynamic Client Registration:

```sh
mcp-oauth-cli register
```

Add scopes:

```sh
mcp-oauth-cli register --scope read --scope write
```

Set a redirect URL explicitly:

```sh
mcp-oauth-cli register --redirect-url http://localhost:3142
```

If the server requires pre-registered credentials:

```sh
mcp-oauth-cli register \
  --client-id "$OAUTH_CLIENT_ID" \
  --client-secret "$OAUTH_CLIENT_SECRET" \
  --token-endpoint-auth-method client_secret_basic
```

The `--client-id` and `--client-secret` flags can also come from environment variables:

```sh
export OAUTH_CLIENT_ID=...
export OAUTH_CLIENT_SECRET=...
mcp-oauth-cli register --token-endpoint-auth-method client_secret_basic
```

Supported token endpoint auth methods:

- `client_secret_basic`
- `client_secret_post`
- `none`

### 3. Authorize With PKCE

Start the Authorization Code + PKCE flow:

```sh
mcp-oauth-cli authorize
```

By default, this listens on `localhost:3142`, prints the authorization URL, waits for the callback, connects to the MCP server, calls `tools/list`, and saves the resulting token state, tool definitions, and server instructions.

Open the browser automatically:

```sh
mcp-oauth-cli authorize --open
```

Use a different callback port:

```sh
mcp-oauth-cli authorize --callback-port 8085
```

Print raw token values after authorization:

```sh
mcp-oauth-cli authorize --dump-sensitive
```

### 4. Inspect Tokens

Show a redacted token summary:

```sh
mcp-oauth-cli token
```

Export redacted token JSON:

```sh
mcp-oauth-cli --format json token
```

Export raw token JSON:

```sh
mcp-oauth-cli token --export --dump-sensitive
```

Refresh the saved token:

```sh
mcp-oauth-cli token --refresh
```

Refresh and print raw values:

```sh
mcp-oauth-cli token --refresh --dump-sensitive
```

If the server does not issue a refresh token, refresh and rotation commands will report that rotation cannot be exercised.

### 5. Call MCP Methods

Validate the saved token by making an MCP call:

```sh
mcp-oauth-cli call tools/list
```

Supported validation calls:

- `ping`
- `tools/list`
- `resources/list`
- `prompts/list`

Examples:

```sh
mcp-oauth-cli call ping
mcp-oauth-cli call resources/list
```

Each call is appended to the state bundle with success/failure details.
Successful `tools/list` calls also replace the saved `tools` definitions and update `tools_listed_at` in the state bundle.
Every successful call also connects to the server and, if it advertises `instructions` during initialization, saves them as `server_instructions` and updates `server_instructions_at`.

### 6. Test Token Rotation

Run repeated MCP calls and refresh attempts:

```sh
mcp-oauth-cli rotate --iterations 3 --delay 1s
```

Use a different validation method:

```sh
mcp-oauth-cli rotate \
  --iterations 5 \
  --delay 2s \
  --method tools/list
```

For each iteration the CLI records:

- Access token fingerprint before refresh.
- Access token fingerprint after refresh.
- Whether the access token changed.
- Any refresh or MCP validation error.

Rotation results are saved to the state bundle and printed as JSON.

### 7. Check Old Refresh Tokens

After you have refreshed or rotated at least once, the state bundle contains prior tokens in `previous_tokens`. Use `check-old-refresh-tokens` to test whether those historical refresh tokens are still accepted by the authorization server:

```sh
mcp-oauth-cli check-old-refresh-tokens
```

Limit how many historical refresh tokens are tested:

```sh
mcp-oauth-cli check-old-refresh-tokens --limit 1
```

Also test the current refresh token:

```sh
mcp-oauth-cli check-old-refresh-tokens --include-current
```

The command prints JSON and appends results to `old_refresh_checks` in the state bundle. Each result includes:

- Historical token index, where `-1` means the current token.
- Original refresh token fingerprint.
- Whether the token was usable.
- New access and refresh token fingerprints, if refresh succeeded.
- Whether the refresh token rotated or was reused.
- Any token endpoint error.

This command intentionally sends old refresh tokens to the real token endpoint. Some authorization servers revoke token families or rotate again when an old refresh token is reused, so run it against test tenants or disposable credentials when possible.

## Inspect Saved State

Show a human-readable summary:

```sh
mcp-oauth-cli show
```

Show redacted JSON:

```sh
mcp-oauth-cli --format json show
```

Show raw JSON, including secrets:

```sh
mcp-oauth-cli --format json show --dump-sensitive
```

You can also inspect the state file directly:

```sh
jq . .mcp-oauth-cli/state.json
```

Discovery metadata is grouped under `discovery`, the active token is under `current_token`, and older tokens are under `previous_tokens`.

## Full Example

```sh
SERVER_URL=https://example.com/mcp

go run ./cmd/mcp-oauth-cli discover --server "$SERVER_URL"
go run ./cmd/mcp-oauth-cli register --scope read
go run ./cmd/mcp-oauth-cli authorize --open
go run ./cmd/mcp-oauth-cli call tools/list
go run ./cmd/mcp-oauth-cli token --refresh
go run ./cmd/mcp-oauth-cli rotate --iterations 3 --delay 1s
go run ./cmd/mcp-oauth-cli --format json show
```

With a custom state path:

```sh
STATE=./tmp/example-state.json
SERVER_URL=https://example.com/mcp

go run ./cmd/mcp-oauth-cli --state "$STATE" discover --server "$SERVER_URL"
go run ./cmd/mcp-oauth-cli --state "$STATE" register
go run ./cmd/mcp-oauth-cli --state "$STATE" authorize
go run ./cmd/mcp-oauth-cli --state "$STATE" rotate --iterations 3
```

## Development

Run tests:

```sh
make test
```

Format code with `gofmt` and `gci`:

```sh
make fmt
```

Run lint checks:

```sh
make lint
```

Run everything manually:

```sh
go test ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest run
```

CI runs tests and `golangci-lint` on pushes and pull requests.

## Current Scope

This first version targets Streamable HTTP MCP servers. It focuses on Authorization Code + PKCE, dynamic or pre-registered clients, saved token inspection, refresh attempts, and MCP calls that validate whether the current token still works.

If an authorization server issues long-lived access tokens and does not issue refresh tokens, the tool can still authenticate and call the MCP server, but it cannot prove token rotation without server-side support for refresh or intentionally short token lifetimes.
