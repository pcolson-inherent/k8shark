//go:build unix

package k8s

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPortForward(t *testing.T) {
	for _, tt := range []struct {
		name      string
		script    string
		wantReady bool
		wantCode  int
		interrupt bool
	}{
		{name: "immediate failure", script: "exit 7", wantCode: 7},
		{name: "unexpected clean exit", script: "exit 0"},
		{
			name: "delayed readiness and later failure",
			script: `printf 'Forwarding from 127.0.0.1:41234'
/bin/sleep 0.1
: > "$TEST_MARKER"
printf ' -> 80\n'
while [ ! -f "$TEST_MARKER.ack" ]; do /bin/sleep 0.05; done
exit 9`,
			wantReady: true,
			wantCode:  9,
		},
		{
			name: "interrupt after readiness",
			script: `echo "$$" > "$TEST_MARKER"
printf 'Forwarding from [::1]:41234 -> 80\n'
exec /bin/sleep 60`,
			wantReady: true,
			interrupt: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "marker")
			t.Setenv("PATH", dir)
			t.Setenv("TEST_MARKER", marker)
			script := `#!/bin/sh
[ "$#" -eq 5 ] && [ "$1" = port-forward ] && [ "$2" = --namespace ] &&
[ "$3" = observe ] && [ "$4" = svc/k8shark-front ] && [ "$5" = 0:http ] || exit 99
` + tt.script + "\n"
			if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			deadline, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ctx, stop := signal.NotifyContext(deadline, os.Interrupt)
			defer stop()

			var readyCalls int
			err := PortForward(ctx, "observe", "k8shark-front", 0, "http", func(port int) {
				readyCalls++
				if port != 41234 {
					t.Errorf("ready port = %d, want 41234", port)
				}
				if _, err := os.Stat(marker); err != nil {
					t.Errorf("announced readiness before the fake listener was ready: %v", err)
				}
				if err := os.WriteFile(marker+".ack", nil, 0o600); err != nil {
					t.Error(err)
				}
				if tt.interrupt {
					if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
						t.Error(err)
					}
				}
			})
			if deadline.Err() != nil {
				t.Fatal("port-forward did not return promptly")
			}
			if readyCalls > 1 || (readyCalls == 1) != tt.wantReady {
				t.Errorf("ready callback called %d times, want readiness = %t", readyCalls, tt.wantReady)
			}
			switch {
			case tt.interrupt:
				if err != nil {
					t.Fatalf("interrupted port-forward returned %v", err)
				}
				rawPID, err := os.ReadFile(marker)
				if err != nil {
					t.Fatal(err)
				}
				pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
				if err != nil {
					t.Fatal(err)
				}
				if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
					t.Errorf("kubectl still exists after interrupt, signal 0 returned %v", err)
				}
			case tt.wantCode != 0:
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != tt.wantCode {
					t.Errorf("want kubectl exit code %d, got %v", tt.wantCode, err)
				}
			default:
				if err == nil || !strings.Contains(err.Error(), "exited unexpectedly") {
					t.Errorf("want unexpected exit error, got %v", err)
				}
			}
		})
	}
}
