package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/wolfeidau/mcp-oauth-cli/internal/mcptest"
	"github.com/wolfeidau/mcp-oauth-cli/internal/oauthflow"
	"github.com/wolfeidau/mcp-oauth-cli/internal/report"
	"github.com/wolfeidau/mcp-oauth-cli/internal/state"
)

type TokenCmd struct {
	Refresh       bool `help:"Refresh the saved token using the refresh token."`
	Export        bool `help:"Export token data."`
	DumpSensitive bool `help:"Print full token values instead of fingerprints."`
}

func (c *TokenCmd) Run(ctx context.Context, cli *CLI, rt *Runtime) error {
	st, err := rt.loadState(cli, cli.State, c.Refresh || c.DumpSensitive)
	if err != nil {
		return err
	}
	if c.Refresh {
		if err := refreshSavedToken(ctx, st, rt.Client); err != nil {
			return err
		}
		if err := rt.saveState(cli, cli.State, st); err != nil {
			return err
		}
	}
	if c.Export || cli.Format == "json" {
		if c.DumpSensitive {
			return report.JSON(rt.Stdout, st.CurrentToken)
		}
		return report.JSON(rt.Stdout, state.RedactToken(st.CurrentToken))
	}
	report.TokenSummary(rt.Stdout, st.CurrentToken, c.DumpSensitive)
	return nil
}

type CallCmd struct {
	Method string `arg:"" default:"tools/list" enum:"ping,tools/list,resources/list,prompts/list" help:"MCP method to call."`
}

func (c *CallCmd) Run(ctx context.Context, cli *CLI, rt *Runtime) error {
	st, err := rt.loadState(cli, cli.State, true)
	if err != nil {
		return err
	}
	refreshed := false
	if tokenNeedsRefresh(st.CurrentToken, time.Now()) {
		if err := refreshSavedToken(ctx, st, rt.Client); err != nil {
			return err
		}
		refreshed = true
	}
	mcpClient := rt.mcpClient()
	res, callErr := mcpClient.Call(ctx, st, c.Method)
	if mcptest.IsSavedTokenRejected(callErr) && st.CurrentToken != nil && st.CurrentToken.RefreshToken != "" {
		if refreshErr := refreshSavedToken(ctx, st, rt.Client); refreshErr != nil {
			err := fmt.Errorf("%w; refresh failed: %w", callErr, refreshErr)
			if refreshed {
				if saveErr := rt.saveState(cli, cli.State, st); saveErr != nil {
					return errors.Join(err, saveErr)
				}
			}
			return err
		}
		res, callErr = mcpClient.Call(ctx, st, c.Method)
	}
	mcptest.AppendCall(st, c.Method, res, callErr)
	if saveErr := rt.saveState(cli, cli.State, st); saveErr != nil {
		if callErr != nil {
			return errors.Join(callErr, saveErr)
		}
		return saveErr
	}
	if callErr != nil {
		return callErr
	}
	return writeOutput(cli, rt.Stdout, map[string]any{"method": res.Method, "summary": res.Summary})
}

type RotateCmd struct {
	Iterations int           `default:"3" help:"Number of refresh/call iterations."`
	Delay      time.Duration `default:"1s" help:"Delay between iterations."`
	Method     string        `default:"tools/list" enum:"ping,tools/list,resources/list,prompts/list" help:"MCP method used to validate tokens."`
}

func (c *RotateCmd) Run(ctx context.Context, cli *CLI, rt *Runtime) error {
	st, err := rt.loadState(cli, cli.State, true)
	if err != nil {
		return err
	}
	if c.Iterations < 1 {
		return fmt.Errorf("iterations must be greater than zero")
	}
	mcpClient := rt.mcpClient()
	runAttempts := make([]state.RotationAttempt, 0, c.Iterations)
	for i := 1; i <= c.Iterations; i++ {
		before := st.CurrentToken.EffectiveAccessFingerprint()
		_, callErr := mcpClient.Call(ctx, st, c.Method)
		if callErr != nil {
			attempt := state.RotationAttempt{
				Iteration: i, BeforeFingerprint: before, Error: callErr.Error(), CreatedAt: time.Now().UTC(),
			}
			st.RotationAttempts = append(st.RotationAttempts, attempt)
			if saveErr := rt.saveState(cli, cli.State, st); saveErr != nil {
				return errors.Join(callErr, saveErr)
			}
			return callErr
		}
		stepErr := refreshSavedToken(ctx, st, rt.Client)
		after := before
		rotated := false
		if stepErr == nil {
			after = st.CurrentToken.EffectiveAccessFingerprint()
			rotated = before != "" && after != "" && before != after
			_, stepErr = mcpClient.Call(ctx, st, c.Method)
		}
		attempt := state.RotationAttempt{
			Iteration: i, BeforeFingerprint: before, AfterFingerprint: after, Rotated: rotated, CreatedAt: time.Now().UTC(),
		}
		if stepErr != nil {
			attempt.Error = stepErr.Error()
		}
		st.RotationAttempts = append(st.RotationAttempts, attempt)
		runAttempts = append(runAttempts, attempt)
		if saveErr := rt.saveState(cli, cli.State, st); saveErr != nil {
			if stepErr != nil {
				return errors.Join(fmt.Errorf("rotation iteration %d failed: %w", i, stepErr), saveErr)
			}
			return saveErr
		}
		if stepErr != nil {
			return fmt.Errorf("rotation iteration %d failed: %w", i, stepErr)
		}
		if i < c.Iterations && c.Delay > 0 {
			timer := time.NewTimer(c.Delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return report.JSON(rt.Stdout, runAttempts)
}

type CheckOldRefreshTokensCmd struct {
	Limit          int  `help:"Maximum number of historical refresh tokens to test. Zero tests all."`
	IncludeCurrent bool `help:"Also test the current refresh token after historical tokens."`
}

func (c *CheckOldRefreshTokensCmd) Run(ctx context.Context, cli *CLI, rt *Runtime) error {
	if c.Limit < 0 {
		return fmt.Errorf("limit must be zero or greater")
	}
	st, err := rt.loadStateWithHistory(cli, cli.State)
	if err != nil {
		return err
	}
	if len(st.PreviousTokens) == 0 && !c.IncludeCurrent {
		return fmt.Errorf("no historical tokens saved; refresh or rotate first, or pass --include-current")
	}
	checks := make([]state.OldRefreshTokenCheck, 0, len(st.PreviousTokens)+1)
	tested := 0
	for idx, tok := range st.PreviousTokens {
		if tok.RefreshToken == "" {
			continue
		}
		if c.Limit > 0 && tested >= c.Limit {
			break
		}
		checks = append(checks, checkRefreshToken(ctx, st, idx, tok, rt.Client))
		tested++
	}
	if c.IncludeCurrent && st.CurrentToken != nil && st.CurrentToken.RefreshToken != "" {
		checks = append(checks, checkRefreshToken(ctx, st, -1, *st.CurrentToken, rt.Client))
	}
	st.OldRefreshChecks = append(st.OldRefreshChecks, checks...)
	if err := rt.saveState(cli, cli.State, st); err != nil {
		return err
	}
	return report.JSON(rt.Stdout, checks)
}

func tokenNeedsRefresh(tok *state.TokenState, now time.Time) bool {
	if tok == nil || tok.RefreshToken == "" || tok.Expiry.IsZero() {
		return false
	}
	return !tok.Expiry.After(now.Add(time.Minute))
}

func refreshSavedToken(ctx context.Context, st *state.State, client *http.Client) error {
	tok, err := oauthflow.Refresh(ctx, st, client)
	if err != nil {
		return err
	}
	state.SetToken(st, *tok)
	return nil
}

func checkRefreshToken(ctx context.Context, st *state.State, historyIndex int, tok state.TokenState, client *http.Client) state.OldRefreshTokenCheck {
	check := state.OldRefreshTokenCheck{
		HistoryIndex:       historyIndex,
		OriginalReceivedAt: tok.ReceivedAt,
		RefreshFingerprint: tok.EffectiveRefreshFingerprint(),
		CheckedAt:          time.Now().UTC(),
	}
	refreshed, err := oauthflow.RefreshWithToken(ctx, st, tok.RefreshToken, client)
	if err != nil {
		check.Error = err.Error()
		return check
	}
	check.Usable = true
	check.NewAccessFingerprint = state.Fingerprint(refreshed.AccessToken)
	check.NewRefreshFingerprint = state.Fingerprint(refreshed.RefreshToken)
	check.RefreshTokenRotated = check.NewRefreshFingerprint != "" && check.NewRefreshFingerprint != check.RefreshFingerprint
	check.RefreshTokenReused = check.NewRefreshFingerprint != "" && check.NewRefreshFingerprint == check.RefreshFingerprint
	return check
}
