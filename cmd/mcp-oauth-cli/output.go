package main

import (
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/wolfeidau/mcp-oauth-cli/internal/report"
)

func writeOutput(cli *CLI, w io.Writer, value map[string]any) error {
	if cli.Format == "json" {
		return report.JSON(w, value)
	}
	for _, key := range slices.Sorted(maps.Keys(value)) {
		if _, err := fmt.Fprintf(w, "%s: %v\n", key, value[key]); err != nil {
			return err
		}
	}
	return nil
}
