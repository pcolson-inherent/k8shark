// Package capturescope defines the lease exchanged by targeted workers and the hub.
package capturescope

import (
	"net/netip"
	"time"
)

const (
	LeaseDuration     = 15 * time.Second
	Path              = "/ws/worker/scope"
	MaxPods           = 50000
	MaxIPs            = 100000
	WorkerHeader      = "X-K8shark-Targeted-Capture"
	MaxResponseBytes  = 8 << 20
	GenerationHeader  = "X-K8shark-Scope-Generation"
	LeaseMillisHeader = "X-K8shark-Scope-Lease-Millis"
)

// Snapshot authorizes only the listed IPs for the remaining lease duration.
type Snapshot struct {
	Generation  string
	ValidMillis int64
	IPs         []netip.Addr
}
