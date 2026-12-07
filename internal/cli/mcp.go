package cli

import (
	"encoding/json"
	"os"
	"os/signal"
	"syscall"

	"github.com/pablocolson/k8shark/internal/mcp"
	"github.com/spf13/cobra"
)

func mcpCmd() *cobra.Command {
	var hubURL string
	var hubToken string
	var allowCapture bool
	var printConfig bool
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Run an MCP server exposing captured traffic to AI agents",
		Long: "Runs a Model Context Protocol server over stdio. It relays the hub's\n" +
			"REST API to an AI agent as read-only tools (stats, entries, summaries,\n" +
			"timelines, workers, namespaces, workloads). stdout carries the JSON-RPC\n" +
			"protocol; all logs go to stderr.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if hubToken == "" {
				hubToken = os.Getenv("K8SHARK_API_TOKEN")
			}

			if printConfig {
				if err := mcp.ValidateHubURL(hubURL, hubToken != ""); err != nil {
					return err
				}
				// Not serving: stdout is free for the ready-to-paste client
				// config block (.mcp.json / claude_desktop_config.json shape).
				server := map[string]any{
					"command": "k8shark",
					"args":    []string{"mcp", "--hub", hubURL},
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{"mcpServers": map[string]any{"k8shark": server}})
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			return mcp.New(hubURL, hubToken, allowCapture, log).ServeStdio(ctx)
		},
	}
	cmd.Flags().StringVar(&hubURL, "hub", "http://localhost:8898", "hub base URL")
	cmd.Flags().StringVar(&hubToken, "hub-token", "", "bearer token for the hub API (default $K8SHARK_API_TOKEN)")
	cmd.Flags().BoolVar(&allowCapture, "allow-capture", false, "register the PCAP export tool (export_pcap / start_pcap), which writes buffered traffic to a local .pcap file")
	cmd.Flags().BoolVar(&printConfig, "print-config", false, "print an MCP client config block without credentials (.mcp.json shape) and exit")
	return cmd
}
