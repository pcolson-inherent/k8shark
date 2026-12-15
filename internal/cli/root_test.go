package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestLogFormat(t *testing.T) {
	previousLog, previousDefault := log, slog.Default()
	t.Cleanup(func() {
		log = previousLog
		slog.SetDefault(previousDefault)
	})
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "default text"},
		{name: "JSON", args: []string{"--log-format=json"}},
		{name: "invalid", args: []string{"--log-format=yaml"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cmd := rootCmd()
			ran := false
			cmd.AddCommand(&cobra.Command{
				Use: "emit-log",
				Run: func(*cobra.Command, []string) {
					ran = true
					log.Info("not logged")
					log.Warn("logging enabled", "component", "test")
				},
			})
			cmd.SetArgs(append([]string{"emit-log", "--log-level=warn"}, tt.args...))
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			err := runRoot(cmd)
			if stdout.Len() != 0 {
				t.Fatalf("unexpected stdout: %s", &stdout)
			}
			switch tt.name {
			case "invalid":
				if err == nil || ran || !strings.Contains(stderr.String(), `invalid --log-format "yaml"`) {
					t.Fatalf("invalid format did not fail before running: ran=%t, err=%v, stderr=%s", ran, err, &stderr)
				}
			case "JSON":
				var record map[string]string
				if err != nil || json.Unmarshal(stderr.Bytes(), &record) != nil ||
					record["level"] != "WARN" || record["msg"] != "logging enabled" || record["component"] != "test" {
					t.Fatalf("expected one structured JSON warning: err=%v, stderr=%s", err, &stderr)
				}
			case "default text":
				if err != nil || !strings.Contains(stderr.String(), `level=WARN msg="logging enabled" component=test`) ||
					strings.Contains(stderr.String(), "not logged") {
					t.Fatalf("expected one text warning: err=%v, stderr=%s", err, &stderr)
				}
			}
		})
	}
}

func TestLogLevel(t *testing.T) {
	previousLog, previousDefault := log, slog.Default()
	t.Cleanup(func() {
		log = previousLog
		slog.SetDefault(previousDefault)
	})

	// newLogger accepts the four documented levels and rejects everything
	// else — including the empty string — instead of silently selecting info.
	for _, tt := range []struct {
		level   string
		wantErr string
	}{
		{level: "debug"},
		{level: "info"},
		{level: "warn"},
		{level: "error"},
		{level: "", wantErr: `invalid --log-level "": want debug, info, warn or error`},
		{level: "eror", wantErr: `invalid --log-level "eror": want debug, info, warn or error`},
		{level: "INFO", wantErr: `invalid --log-level "INFO": want debug, info, warn or error`},
		{level: "verbose", wantErr: `invalid --log-level "verbose": want debug, info, warn or error`},
	} {
		t.Run("newLogger "+tt.level, func(t *testing.T) {
			logger, err := newLogger(io.Discard, tt.level, "text")
			if tt.wantErr != "" {
				if err == nil || logger != nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("newLogger(%q) = (%v, %v), want error %q", tt.level, logger, err, tt.wantErr)
				}
				return
			}
			if err != nil || logger == nil {
				t.Fatalf("newLogger(%q): %v", tt.level, err)
			}
		})
	}

	// End to end: the flag selects verbosity before the command runs, and an
	// unsupported level fails with one stderr diagnostic without running the
	// command. omit exercises the flag default; the empty case passes
	// --log-level= with no value.
	for _, tt := range []struct {
		name    string
		flag    string
		omit    bool
		visible []string
		hidden  []string
		wantErr string
	}{
		{name: "default", omit: true, visible: []string{"msg=inf", "msg=wrn", "msg=err"}, hidden: []string{"msg=dbg"}},
		{name: "debug", flag: "debug", visible: []string{"msg=dbg", "msg=inf", "msg=wrn", "msg=err"}},
		{name: "info", flag: "info", visible: []string{"msg=inf", "msg=wrn", "msg=err"}, hidden: []string{"msg=dbg"}},
		{name: "warn", flag: "warn", visible: []string{"msg=wrn", "msg=err"}, hidden: []string{"msg=dbg", "msg=inf"}},
		{name: "error", flag: "error", visible: []string{"msg=err"}, hidden: []string{"msg=dbg", "msg=inf", "msg=wrn"}},
		{name: "empty", wantErr: `invalid --log-level "": want debug, info, warn or error`},
		{name: "misspelled", flag: "eror", wantErr: `invalid --log-level "eror": want debug, info, warn or error`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			root := rootCmd()
			ran := false
			root.AddCommand(&cobra.Command{
				Use: "emit-log",
				Run: func(*cobra.Command, []string) {
					ran = true
					log.Debug("dbg")
					log.Info("inf")
					log.Warn("wrn")
					log.Error("err")
				},
			})
			args := []string{"emit-log"}
			if !tt.omit {
				args = append(args, "--log-level="+tt.flag)
			}
			root.SetArgs(args)
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			err := runRoot(root)
			if tt.wantErr != "" {
				if err == nil || ran || !strings.Contains(stderr.String(), tt.wantErr) {
					t.Fatalf("--log-level=%q: ran=%t err=%v stderr=%q, want failure %q", tt.flag, ran, err, stderr.String(), tt.wantErr)
				}
				if stdout.Len() != 0 {
					t.Fatalf("stdout must stay clean: %q", stdout.String())
				}
				return
			}
			if err != nil || !ran {
				t.Fatalf("--log-level=%q: ran=%t err=%v", tt.flag, ran, err)
			}
			for _, msg := range tt.visible {
				if !strings.Contains(stderr.String(), msg) {
					t.Errorf("--log-level=%q: stderr is missing %s: %q", tt.flag, msg, stderr.String())
				}
			}
			for _, msg := range tt.hidden {
				if strings.Contains(stderr.String(), msg) {
					t.Errorf("--log-level=%q: stderr must not contain %s: %q", tt.flag, msg, stderr.String())
				}
			}
		})
	}
}

func TestRunReportsFailuresOnceOnStderr(t *testing.T) {
	previousLog, previousDefault := log, slog.Default()
	t.Cleanup(func() {
		log = previousLog
		slog.SetDefault(previousDefault)
	})
	for _, tt := range []struct {
		name    string
		args    []string
		wantErr string
		steps   []cleanCommandStep
	}{
		{
			name:    "unknown flag",
			args:    []string{"version", "--bogus"},
			wantErr: "unknown flag: --bogus",
		},
		{
			name:    "unknown command",
			args:    []string{"bogus"},
			wantErr: `unknown command "bogus"`,
		},
		{
			name:    "hub validation",
			args:    []string{"hub", "--buffer=-1"},
			wantErr: "--buffer and --buffer-bytes must be non-negative",
		},
		{
			name:    "clean validation",
			args:    []string{"clean", "--delete-namespace", "--keep-namespace"},
			wantErr: "cannot both be true",
		},
		{
			name:    "command failure",
			args:    []string{"clean", "--namespace", "monitoring", "--release", "audit-release"},
			wantErr: "exit status 23",
			steps: []cleanCommandStep{{
				Args:     []string{"helm", "uninstall", "audit-release", "--namespace", "monitoring"},
				ExitCode: 23,
			}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			expectCleanCommands(t, tt.steps...)
			var stdout, stderr bytes.Buffer
			root := rootCmd()
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			root.SetArgs(tt.args)
			err := runRoot(root)
			if err == nil {
				t.Fatalf("expected a failure, got nil (stderr=%q)", stderr.String())
			}
			if n := strings.Count(stderr.String(), tt.wantErr); n != 1 {
				t.Fatalf("stderr = %q, want exactly one %q diagnostic, got %d", stderr.String(), tt.wantErr, n)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout must stay clean for machine-readable output, got %q", stdout.String())
			}
		})
	}
}

func TestRunDoesNotRepeatAlreadyReportedErrors(t *testing.T) {
	previousLog, previousDefault := log, slog.Default()
	t.Cleanup(func() {
		log = previousLog
		slog.SetDefault(previousDefault)
	})
	var stdout, stderr bytes.Buffer
	root := rootCmd()
	root.AddCommand(&cobra.Command{
		Use: "fail-reported",
		RunE: func(*cobra.Command, []string) error {
			log.Error("worker failed", "err", "capture socket died")
			return markReported(errors.New("capture socket died"))
		},
	})
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"fail-reported"})
	if err := runRoot(root); err == nil {
		t.Fatal("expected a failure")
	}
	out := stderr.String()
	if !strings.Contains(out, "capture socket died") {
		t.Fatalf("the logged error is missing from stderr: %q", out)
	}
	if strings.Contains(out, "k8shark:") {
		t.Fatalf("an already-reported error must not be repeated on stderr: %q", out)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout must stay clean: %q", stdout.String())
	}
}

func TestWorkerLogsInvalidCaptureOptionsWithoutRepeating(t *testing.T) {
	previousLog, previousDefault := log, slog.Default()
	t.Cleanup(func() {
		log = previousLog
		slog.SetDefault(previousDefault)
	})
	var stdout, stderr bytes.Buffer
	root := rootCmd()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"worker", "--capture-profile=bogus"})
	err := runRoot(root)
	if err == nil {
		t.Fatal("expected a failure")
	}
	out := stderr.String()
	if !strings.Contains(out, "invalid capture options") || !strings.Contains(out, "capture-profile") {
		t.Fatalf("stderr = %q, want the logged capture-options error", out)
	}
	if strings.Contains(out, "k8shark:") {
		t.Fatalf("an already-reported error must not be repeated on stderr: %q", out)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout must stay clean: %q", stdout.String())
	}
}
