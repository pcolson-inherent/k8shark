package probe

import (
	"strings"
	"testing"
	"time"
)

func TestParseAllowlistEntry(t *testing.T) {
	tests := []struct {
		entry string
		want  Target
		ok    bool
	}{
		{"default/web:80", Target{Namespace: "default", Service: "web", Port: 80}, true},
		{"kube-system/metrics:9090", Target{Namespace: "kube-system", Service: "metrics", Port: 9090}, true},
		{"default/web:65535", Target{Namespace: "default", Service: "web", Port: 65535}, true},
		{"default/web:1", Target{Namespace: "default", Service: "web", Port: 1}, true},
		{"", Target{}, false},
		{"default/web", Target{}, false},
		{"default/:80", Target{}, false},
		{"/web:80", Target{}, false},
		{"default/web:", Target{}, false},
		{"default/web:0", Target{}, false},
		{"default/web:65536", Target{}, false},
		{"default/web:-1", Target{}, false},
		{"default/web:+80", Target{}, false},
		{"default/web:http", Target{}, false},
		{"default/web:80/extra", Target{}, false},
		{"default/WEB:80", Target{}, false},
		{"default/web:80 ", Target{}, false},
		{"default/web :80", Target{}, false},
		{"default/web:8 0", Target{}, false},
		{"default/web.svc:80", Target{}, false},
		{"default/web:80:90", Target{}, false},
		{"web.default:80", Target{}, false},
		{"http://web.default:80", Target{}, false},
		{"10.0.0.1:80", Target{}, false},
	}
	for _, tt := range tests {
		got, err := parseAllowlistEntry(tt.entry)
		if tt.ok && err != nil {
			t.Errorf("parseAllowlistEntry(%q) = error %v, want %v", tt.entry, err, tt.want)
			continue
		}
		if !tt.ok && err == nil {
			t.Errorf("parseAllowlistEntry(%q) = %v, want error", tt.entry, got)
			continue
		}
		if tt.ok && got != tt.want {
			t.Errorf("parseAllowlistEntry(%q) = %v, want %v", tt.entry, got, tt.want)
		}
	}
}

func TestParseAllowlist(t *testing.T) {
	allow, err := parseAllowlist([]string{"default/web:80", "default/web:80", "kube-system/api:443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(allow) != 2 {
		t.Errorf("allowlist has %d entries, want 2 (duplicates collapse)", len(allow))
	}
	if _, err := parseAllowlist([]string{"default/web:80", "bogus"}); err == nil {
		t.Error("parseAllowlist accepted a malformed entry")
	}
}

func TestOptionsValidate(t *testing.T) {
	tests := []struct {
		name string
		opts Options
		ok   bool
	}{
		{"disabled zero value", Options{}, true},
		{"disabled with junk allowlist", Options{Allowlist: []string{"bogus"}}, true}, // disabled: never checked
		{"enabled empty allowlist", Options{Enabled: true}, false},
		{"enabled valid", Options{Enabled: true, Allowlist: []string{"default/web:80"}}, true},
		{"enabled malformed entry", Options{Enabled: true, Allowlist: []string{"default/web"}}, false},
		{"enabled bad domain", Options{Enabled: true, Allowlist: []string{"default/web:80"}, ClusterDomain: "Cluster.Local"}, false},
		{"enabled domain trailing dot", Options{Enabled: true, Allowlist: []string{"default/web:80"}, ClusterDomain: "cluster.local."}, true},
		{"enabled domain empty label", Options{Enabled: true, Allowlist: []string{"default/web:80"}, ClusterDomain: "cluster..local"}, false},
		{"enabled negative timeout", Options{Enabled: true, Allowlist: []string{"default/web:80"}, StageTimeout: -time.Second}, false},
		{"enabled negative run timeout", Options{Enabled: true, Allowlist: []string{"default/web:80"}, RunTimeout: -time.Second}, false},
		{"enabled negative cooldown", Options{Enabled: true, Allowlist: []string{"default/web:80"}, Cooldown: -time.Second}, false},
		{"stage timeout above run timeout", Options{Enabled: true, Allowlist: []string{"default/web:80"}, StageTimeout: 20 * time.Second, RunTimeout: 10 * time.Second}, false},
		{"stage timeout equal run timeout", Options{Enabled: true, Allowlist: []string{"default/web:80"}, StageTimeout: 10 * time.Second, RunTimeout: 10 * time.Second}, true},
		{"stage timeout above default run timeout", Options{Enabled: true, Allowlist: []string{"default/web:80"}, StageTimeout: DefaultRunTimeout + time.Second}, false},
		{"default stage timeout above run timeout", Options{Enabled: true, Allowlist: []string{"default/web:80"}, RunTimeout: DefaultStageTimeout - time.Second}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.opts.Validate()
			if tt.ok && err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
			if !tt.ok && err == nil {
				t.Error("Validate() = nil, want error")
			}
		})
	}
}

func TestOptionsNormalized(t *testing.T) {
	n := Options{Enabled: true, Allowlist: []string{"default/web:80"}, ClusterDomain: "cluster.local."}.normalized()
	if n.StageTimeout != DefaultStageTimeout || n.RunTimeout != DefaultRunTimeout || n.Cooldown != DefaultCooldown {
		t.Errorf("normalized bounds = %v/%v/%v, want defaults", n.StageTimeout, n.RunTimeout, n.Cooldown)
	}
	if n.ClusterDomain != "cluster.local" {
		t.Errorf("normalized domain = %q, want cluster.local", n.ClusterDomain)
	}
}

func TestValidateTarget(t *testing.T) {
	if err := ValidateTarget(Target{Namespace: "kube-system", Service: "web", Port: 80}); err != nil {
		t.Errorf("valid target rejected: %v", err)
	}
	bad := []Target{
		{Namespace: "", Service: "web", Port: 80},
		{Namespace: "Default", Service: "web", Port: 80},
		{Namespace: "de fault", Service: "web", Port: 80},
		{Namespace: "default", Service: "", Port: 80},
		{Namespace: "default", Service: "web.svc", Port: 80},
		{Namespace: "default", Service: "WEB", Port: 80},
		{Namespace: "default", Service: "web", Port: 0},
		{Namespace: "default", Service: "web", Port: -1},
		{Namespace: "default", Service: "web", Port: 65536},
	}
	for _, tt := range bad {
		if err := ValidateTarget(tt); err == nil {
			t.Errorf("ValidateTarget(%v) = nil, want error", tt)
		}
	}
}

func TestValidClusterIP(t *testing.T) {
	good := []string{"10.0.0.1", "192.168.1.10", "172.16.0.1", "fd00::1", "2001:db8::1"}
	bad := []string{
		"", "None", "not-an-ip",
		"0.0.0.0", "::", // unspecified
		"224.0.0.1", "ff02::1", // multicast
		"255.255.255.255", // broadcast
		"127.0.0.1", "::1", "::ffff:127.0.0.1",
		"169.254.1.1", "fe80::1",
		"10.0.0.1/24",  // CIDR, not an address
		"fe80::1%eth0", // zone
		"10.0.0.256",   // malformed octet
	}
	for _, ip := range good {
		if !validClusterIP(ip) {
			t.Errorf("validClusterIP(%q) = false, want true", ip)
		}
	}
	for _, ip := range bad {
		if validClusterIP(ip) {
			t.Errorf("validClusterIP(%q) = true, want false", ip)
		}
	}
}

func TestServiceFQDN(t *testing.T) {
	tgt := Target{Namespace: "default", Service: "web", Port: 80}
	if got := serviceFQDN(tgt, "cluster.local"); got != "web.default.svc.cluster.local" {
		t.Errorf("serviceFQDN = %q", got)
	}
	if got := serviceFQDN(tgt, ""); got != "" {
		t.Errorf("serviceFQDN with empty domain = %q, want empty", got)
	}
}

func TestTruncateDetail(t *testing.T) {
	short := "ok"
	if TruncateDetail(short) != short {
		t.Errorf("TruncateDetail(%q) = %q", short, TruncateDetail(short))
	}
	long := strings.Repeat("x", maxDetailRunes+50)
	got := TruncateDetail(long)
	if len([]rune(got)) != maxDetailRunes+3 {
		t.Errorf("truncated length = %d runes, want %d", len([]rune(got)), maxDetailRunes+3)
	}
	if !strings.HasSuffix(got, "...") {
		t.Errorf("truncated detail missing ellipsis: %q", got)
	}
}
