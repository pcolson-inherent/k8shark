//go:build unix

package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDashboardCommandsPropagatePortForwardFailure(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	const kubectl = `#!/bin/sh
if [ "$1" = apply ]; then exit 0; fi
[ "$#" -eq 5 ] && [ "$1" = port-forward ] && [ "$2" = --namespace ] &&
[ "$3" = k8shark ] && [ "$4" = svc/k8shark-front ] && [ "$5" = 8899:http ] || exit 99
exit 7
`
	for name, script := range map[string]string{"helm": "#!/bin/sh\nexit 0\n", "kubectl": kubectl} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"proxy", "--no-browser"},
		{"tap", "--no-browser", "--no-auth", "--set", "front.port=8080"},
	} {
		t.Run(args[0], func(t *testing.T) {
			cmd := rootCmd()
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(t.Context())
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
				t.Fatalf("want kubectl exit code 7, got %v", err)
			}
		})
	}
}
