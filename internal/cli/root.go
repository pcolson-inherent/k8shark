// Package cli implements the k8shark command tree. The same binary is the
// control-plane (tap/clean/proxy/console), the hub server (hub) and the node
// agent (worker); the sub-command chooses the role.
package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/pablocolson/k8shark/internal/config"
	"github.com/spf13/cobra"
)

var log *slog.Logger

func newLogger(w io.Writer, level, format string) (*slog.Logger, error) {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "info":
		l = slog.LevelInfo
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid --log-level %q: want debug, info, warn or error", level)
	}
	opts := &slog.HandlerOptions{Level: l}
	switch format {
	case "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	default:
		return nil, fmt.Errorf("invalid --log-format %q: want text or json", format)
	}
}

func rootCmd() *cobra.Command {
	var logLevel, logFormat string
	cmd := &cobra.Command{
		Use:   "k8shark",
		Short: "k8shark — cluster-wide network observability for Kubernetes",
		Long: "k8shark captures and reconstructs L7 traffic across a Kubernetes\n" +
			"cluster and streams it to a real-time dashboard.\n\n" +
			"Quick start:  k8shark tap",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			logger, err := newLogger(cmd.ErrOrStderr(), logLevel, logFormat)
			if err != nil {
				return err
			}
			log = logger
			slog.SetDefault(log)
			return nil
		},
		Version: config.Ver(),
	}
	cmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", "log level: debug|info|warn|error")
	cmd.PersistentFlags().StringVar(&logFormat, "log-format", "text", "log format on stderr: text|json")

	cmd.AddCommand(
		tapCmd(),
		cleanCmd(),
		proxyCmd(),
		consoleCmd(),
		versionCmd(),
		hubCmd(),
		workerCmd(),
		mcpCmd(),
	)
	return cmd
}

// reportedError marks a failure the command already reported itself through
// the structured logger, so Execute does not print a second diagnostic for
// the same error.
type reportedError struct{ err error }

func (e reportedError) Error() string { return e.err.Error() }
func (e reportedError) Unwrap() error { return e.err }

// markReported wraps err after the command has logged it, suppressing the
// single stderr diagnostic Execute prints for unreported failures.
func markReported(err error) error { return reportedError{err} }

func isReported(err error) bool {
	var re reportedError
	return errors.As(err, &re)
}

// Execute runs the root command. Every failure produces exactly one
// actionable diagnostic on stderr and a nonzero exit status; commands that
// already logged their failure mark it with markReported so it is not
// repeated. The error path never writes to stdout, keeping machine-readable
// commands (mcp --print-config, version) clean.
func Execute() error {
	return runRoot(rootCmd())
}

// runRoot executes root and reports one stderr diagnostic for failures the
// command did not already log.
func runRoot(root *cobra.Command) error {
	err := root.Execute()
	if err != nil && !isReported(err) {
		_, _ = fmt.Fprintln(root.ErrOrStderr(), "k8shark:", err)
	}
	return err
}
