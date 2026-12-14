package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPPrintConfigOmitsToken(t *testing.T) {
	var out bytes.Buffer
	const token = "test-fixture-bearer"
	cmd := mcpCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--print-config", "--hub-token", token})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out.Bytes()) || bytes.Contains(out.Bytes(), []byte(token)) {
		t.Fatal("expected valid client configuration without the bearer token")
	}
}

func TestMCPPrintConfigFailureKeepsStdoutClean(t *testing.T) {
	var stdout, stderr bytes.Buffer
	root := rootCmd()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"mcp", "--print-config", "--hub", "not-a-url"})
	err := runRoot(root)
	if err == nil || !strings.Contains(stderr.String(), "hub URL must be") {
		t.Fatalf("bad hub URL: err=%v stderr=%q", err, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout must stay clean for machine-readable output, got %q", stdout.String())
	}
}
