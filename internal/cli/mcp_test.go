package cli

import (
	"bytes"
	"encoding/json"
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
