package k8s

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUninstallPropagatesMissingHelm(t *testing.T) {
	// An empty PATH ensures no installed cluster binary can be invoked.
	t.Setenv("PATH", t.TempDir())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, deleteNamespace := range []bool{false, true} {
		err := Uninstall(context.Background(), log, "audit-release", "monitoring", deleteNamespace)
		if !errors.Is(err, exec.ErrNotFound) || !strings.HasPrefix(err.Error(), "helm [uninstall audit-release --namespace monitoring]:") {
			t.Errorf("deleteNamespace=%t: want wrapped missing helm error, got %v", deleteNamespace, err)
		}
	}
}

func TestInstallPassesTokenViaPrivateFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	const token = "fixture-token"
	for name, script := range map[string]string{
		"kubectl": "#!/bin/sh\nexit 0\n",
		"helm": `#!/bin/sh
for arg do
    case "$arg" in
        *fixture-token*) exit 7 ;;
        hub.apiToken=*)
            file=${arg#hub.apiToken=}
            IFS= read -r token < "$file"
            test "$token" = fixture-token || exit 8
            printf '%s' "$file" > "$TOKEN_TEST_MARKER"
            echo "$token" >&2
            exit 9
            ;;
    esac
done
exit 10
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(dir, "marker")
	t.Setenv("TOKEN_TEST_MARKER", marker)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := Install(context.Background(), log, "fixture", "default", []string{"hub.apiToken=" + token})
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 9 || strings.Contains(err.Error(), token) {
		t.Fatalf("want safe Helm exit status, got %v", err)
	}
	path, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(string(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("want token file removed, got %v", err)
	}
}
