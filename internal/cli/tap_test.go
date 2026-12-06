package cli

import "testing"

func TestHasSetValue(t *testing.T) {
	cases := []struct {
		sets []string
		key  string
		want bool
	}{
		{nil, "hub.apiToken", false},
		{[]string{"worker.demo=true"}, "hub.apiToken", false},
		{[]string{"hub.apiToken=abc123"}, "hub.apiToken", true},
		{[]string{"worker.demo=true", "hub.apiToken=abc123"}, "hub.apiToken", true},
		// a value that merely contains the key as a substring must not match
		{[]string{"hub.apiTokenExtra=abc123"}, "hub.apiToken", false},
	}
	for _, c := range cases {
		if _, got := setValue(c.sets, c.key); got != c.want {
			t.Errorf("hasSetValue(%v, %q) = %v, want %v", c.sets, c.key, got, c.want)
		}
	}
}

func TestTapGeneratesDistinctTokens(t *testing.T) {
	sets, err := tapAuthSets(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	read, _ := setValue(sets, "hub.apiToken")
	worker, _ := setValue(sets, "hub.workerToken")
	admin, _ := setValue(sets, "hub.adminToken")
	if len(read) != 64 || len(worker) != 64 || len(admin) != 64 || read == worker || read == admin || worker == admin {
		t.Fatal("wanted three distinct generated tokens")
	}
	sets, err = tapAuthSets([]string{"hub.apiToken=provided"}, false)
	if err != nil || len(sets) != 3 || sets[0] != "hub.apiToken=provided" {
		t.Fatal("explicit read token should be kept while generating missing credentials")
	}
	sets, err = tapAuthSets(nil, true)
	if err != nil || len(sets) != 0 {
		t.Fatal("--no-auth should not generate credentials")
	}
}

func TestGenerateAPIToken(t *testing.T) {
	a, err := generateAPIToken()
	if err != nil {
		t.Fatalf("generateAPIToken: %v", err)
	}
	if len(a) != 64 {
		t.Errorf("len(token) = %d, want 64 (32 random bytes hex-encoded)", len(a))
	}
	b, err := generateAPIToken()
	if err != nil {
		t.Fatalf("generateAPIToken: %v", err)
	}
	if a == b {
		t.Error("two calls returned the same token")
	}
}
