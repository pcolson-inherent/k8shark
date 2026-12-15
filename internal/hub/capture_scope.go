package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/labels"

	"github.com/pablocolson/k8shark/internal/capturescope"
)

type captureScope struct {
	mu          sync.Mutex
	owners      map[netip.Addr]string
	ips         []netip.Addr // immutable for the generation
	generation  string
	expires     time.Time
	namespaces  map[string]bool
	podName     string
	podSelector labels.Selector
}

type captureTargetPreview struct {
	Namespaces   []string `json:"namespaces,omitempty"`
	PodName      string   `json:"podName,omitempty"`
	PodSelector  string   `json:"podSelector,omitempty"`
	EligiblePods *int     `json:"eligiblePods,omitempty"`
}

func (c *captureScope) preview() *captureTargetPreview {
	if c == nil {
		return nil
	}
	t := &captureTargetPreview{Namespaces: slices.Sorted(maps.Keys(c.namespaces)), PodName: c.podName}
	if c.podSelector != nil {
		t.PodSelector = c.podSelector.String()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().Before(c.expires) {
		pods := make(map[string]struct{})
		for _, uid := range c.owners {
			pods[uid] = struct{}{}
		}
		count := len(pods)
		t.EligiblePods = &count
	}
	return t
}

type scopePod struct {
	Metadata struct {
		Namespace, Name, UID string
		DeletionTimestamp    *time.Time
		Labels               map[string]string
	}
	Spec   struct{ HostNetwork bool }
	Status struct {
		Phase, PodIP string
		PodIPs       []struct{ IP string }
		HostIP       string
		HostIPs      []struct{ IP string }
	}
}

func (c *captureScope) list(ctx context.Context, r *resolver) (map[netip.Addr]string, error) {
	owners := make(map[netip.Addr]string)
	hostIPs := make(map[netip.Addr]bool)
	count := 0
	pages := 0
	for path := "/api/v1/pods?limit=500"; ; {
		var page struct {
			Metadata struct{ Continue, ResourceVersion string }
			Items    []scopePod
		}
		pages++
		if pages > capturescope.MaxPods/100 {
			return nil, errors.New("too many pod inventory pages")
		}
		if _, err := r.getScopeJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		count += len(page.Items)
		if page.Metadata.ResourceVersion == "" || count > capturescope.MaxPods {
			return nil, errors.New("invalid or oversized pod inventory")
		}
		for _, pod := range page.Items {
			addHost := func(raw string) {
				if ip, err := netip.ParseAddr(raw); err == nil {
					hostIPs[ip.Unmap()] = true
				}
			}
			addHost(pod.Status.HostIP)
			for _, host := range pod.Status.HostIPs {
				addHost(host.IP)
			}
			m := pod.Metadata
			selected := m.UID != "" && m.DeletionTimestamp == nil && pod.Status.Phase == "Running" &&
				!pod.Spec.HostNetwork && (len(c.namespaces) == 0 || c.namespaces[m.Namespace]) &&
				(c.podName == "" || c.podName == m.Name) &&
				(c.podSelector == nil || c.podSelector.Matches(labels.Set(m.Labels)))
			addresses := make(map[netip.Addr]bool)
			for _, addr := range append(pod.Status.PodIPs, struct{ IP string }{pod.Status.PodIP}) {
				if ip, err := netip.ParseAddr(addr.IP); err == nil && ip.IsGlobalUnicast() && ip.Zone() == "" {
					addresses[ip.Unmap()] = true
				}
			}
			for ip := range addresses {
				if _, exists := owners[ip]; exists || !selected {
					owners[ip] = ""
				} else {
					owners[ip] = m.UID
				}
				if pod.Spec.HostNetwork {
					hostIPs[ip] = true
				}
			}
		}
		if len(owners) > capturescope.MaxIPs || len(hostIPs) > capturescope.MaxIPs {
			return nil, errors.New("oversized pod address inventory")
		}
		if page.Metadata.Continue == "" {
			break
		}
		path = "/api/v1/pods?limit=500&continue=" + url.QueryEscape(page.Metadata.Continue)
	}
	for ip, uid := range owners {
		if uid == "" || hostIPs[ip] {
			delete(owners, ip)
		}
	}
	return owners, nil
}

func (c *captureScope) publish(owners map[netip.Addr]string, since time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := c.generation == "" || !since.Before(c.expires) || !maps.Equal(c.owners, owners)
	if changed {
		var id [16]byte
		_, _ = rand.Read(id[:])
		c.generation = hex.EncodeToString(id[:])
		c.ips = nil
		if len(owners) > 0 {
			c.ips = make([]netip.Addr, 0, len(owners))
			for ip := range owners {
				c.ips = append(c.ips, ip)
			}
		}
	}
	c.owners = owners
	c.expires = since.Add(capturescope.LeaseDuration)
	if owners == nil {
		c.expires = time.Time{}
	}
	return changed
}

// Unscoped workers do not need a capture generation for correlation.
func (s *Server) ingestGeneration(generation string) string {
	if s.scope == nil {
		return ""
	}
	return generation
}

func (c *captureScope) accepts(generation string) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return generation != "" && generation == c.generation && time.Now().Before(c.expires)
}

func (s *Server) refreshCaptureScope(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		start := time.Now()
		query, cancel := context.WithTimeout(ctx, 4*time.Second)
		owners, err := s.scope.list(query, s.resolver)
		cancel()
		changed := s.scope.publish(owners, start)
		if err != nil {
			s.log.Warn("capture scope inventory unavailable", "err", err)
		} else if changed {
			s.log.Info("capture scope updated", "eligibleIPs", len(owners))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) handleCaptureScope(w http.ResponseWriter, r *http.Request) {
	if s.scope == nil {
		http.NotFound(w, r)
		return
	}
	c := s.scope
	w.Header().Set("Cache-Control", "no-store")
	c.mu.Lock()
	reply := capturescope.Snapshot{Generation: c.generation, ValidMillis: time.Until(c.expires).Milliseconds(), IPs: c.ips}
	c.mu.Unlock()
	if reply.ValidMillis <= 0 {
		http.Error(w, "capture scope unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Header.Get(capturescope.GenerationHeader) == reply.Generation {
		w.Header().Set(capturescope.GenerationHeader, reply.Generation)
		w.Header().Set(capturescope.LeaseMillisHeader, strconv.FormatInt(reply.ValidMillis, 10))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

func (s *Server) initCaptureScope(opts Options) {
	if len(opts.CaptureNamespaces) == 0 && opts.CapturePod == "" && opts.CapturePodSelector == "" {
		return
	}
	s.scope = &captureScope{namespaces: make(map[string]bool), podName: opts.CapturePod}
	for _, ns := range opts.CaptureNamespaces {
		if !validNamespace(ns) {
			s.scopeErr = fmt.Errorf("invalid capture namespace %q", ns)
			return
		}
		s.scope.namespaces[ns] = true
	}
	if opts.CapturePod != "" && !explainName(opts.CapturePod) {
		s.scopeErr = errors.New("capture pod must be an exact pod name")
		return
	}
	if opts.CapturePodSelector != "" {
		selector, err := labels.Parse(opts.CapturePodSelector)
		if err != nil {
			s.scopeErr = fmt.Errorf("invalid capture pod selector: %w", err)
			return
		}
		if selector.Empty() {
			s.scopeErr = errors.New("capture pod selector must contain a label requirement")
			return
		}
		s.scope.podSelector = selector
	}
	if opts.Hubble.Relay != "" || opts.Isolation.Demo {
		s.scopeErr = errors.New("targeted capture is incompatible with Hubble and isolation demo")
	}
}
