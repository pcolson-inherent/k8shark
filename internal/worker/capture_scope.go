package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/internal/capturescope"
)

type scopeLease struct {
	generation     string
	epoch          uint64
	start, expires time.Time
	ips            map[netip.Addr]bool
}

type workerScope struct {
	mu      sync.Mutex // serializes lease replacement with queue changes and write registration
	writing *websocket.Conn
	lease   atomic.Pointer[scopeLease]
	closed  atomic.Bool
	changed chan struct{}
	url     string
	client  *http.Client
}

func newWorkerScope(s *sink) (*workerScope, error) {
	u, err := url.Parse(s.hubURL)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
		return nil, errors.New("targeted capture requires a ws or wss hub URL")
	}
	if u.Scheme == "wss" {
		u.Scheme = "https"
	} else {
		u.Scheme = "http"
	}
	u.Path += "/scope"
	u.RawPath, u.RawQuery, u.Fragment = "", "", ""
	transport := &http.Transport{
		Proxy:           s.dialer.Proxy,
		TLSClientConfig: s.dialer.TLSClientConfig,
	}
	return &workerScope{
		url: u.String(), changed: make(chan struct{}, 1),
		client: &http.Client{Transport: transport, Timeout: 2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (c *workerScope) poll(ctx context.Context, token string) (*scopeLease, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	old := c.lease.Load()
	canRenew := old != nil && old.generation != "" && start.Before(old.expires)
	if canRenew {
		req.Header.Set(capturescope.GenerationHeader, old.generation)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		generation := req.Header.Get(capturescope.GenerationHeader)
		millis, err := strconv.ParseInt(resp.Header.Get(capturescope.LeaseMillisHeader), 10, 64)
		if !canRenew || resp.Header.Get(capturescope.GenerationHeader) != generation ||
			!time.Now().Before(old.expires) || err != nil || millis <= 0 || millis > capturescope.LeaseDuration.Milliseconds() {
			return nil, errors.New("invalid capture scope renewal")
		}
		return &scopeLease{generation: generation, expires: start.Add(time.Duration(millis) * time.Millisecond), ips: old.ips}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hub returned HTTP %d", resp.StatusCode)
	}
	var reply capturescope.Snapshot
	body := &io.LimitedReader{R: resp.Body, N: capturescope.MaxResponseBytes + 1}
	dec := json.NewDecoder(body)
	if err := dec.Decode(&reply); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF || body.N == 0 || reply.Generation == "" || len(reply.Generation) > 128 ||
		reply.ValidMillis <= 0 || reply.ValidMillis > capturescope.LeaseDuration.Milliseconds() || len(reply.IPs) > capturescope.MaxIPs {
		return nil, errors.New("invalid capture scope snapshot")
	}
	next := &scopeLease{generation: reply.Generation, expires: start.Add(time.Duration(reply.ValidMillis) * time.Millisecond),
		ips: make(map[netip.Addr]bool, len(reply.IPs))}
	for _, ip := range reply.IPs {
		if !ip.IsGlobalUnicast() || ip.Zone() != "" {
			return nil, errors.New("invalid capture scope address")
		}
		next.ips[ip.Unmap()] = true
	}
	return next, nil
}

func (s *sink) installScope(next *scopeLease) bool {
	c := s.scope
	c.mu.Lock()
	if next != nil && c.closed.Load() {
		c.mu.Unlock()
		return false
	}
	now := time.Now()
	old := c.lease.Load()
	epoch := uint64(0)
	if old != nil {
		epoch = old.epoch
	}
	if next == nil || !now.Before(next.expires) {
		if old == nil || old.generation == "" {
			c.mu.Unlock()
			return false
		}
		next = &scopeLease{}
	}
	changed := old == nil || old.generation != next.generation || !now.Before(old.expires)
	if changed {
		epoch++
		next.start = now
	} else {
		next.start = old.start
	}
	next.epoch = epoch
	c.lease.Store(next)
	if !changed {
		c.mu.Unlock()
		return false
	}
	conn := c.writing
	c.writing = nil
	// No entries from the new epoch can reach the queue until it is purged.
	if batch := s.retry.Swap(nil); batch != nil {
		s.releaseRetry(batch)
	}
	s.dequeued(s.takeCarry())
	for len(s.ch) != 0 {
		select {
		case e := <-s.ch:
			s.dequeued(e)
		default: // the sender drained it concurrently
		}
	}
	c.mu.Unlock()
	select {
	case c.changed <- struct{}{}:
	default:
	}
	if conn != nil {
		// Close, unlike WriteMessage, is safe from a concurrent goroutine.
		_ = conn.Close()
	}
	return true
}

func (s *sink) closeScope() {
	s.scope.closed.Store(true)
	s.installScope(nil) // invalidate queued and in-flight work before flushing parsers
}

func (c *workerScope) run(ctx context.Context, s *sink) {
	defer c.client.CloseIdleConnections()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	var unavailable bool
	for {
		next, err := c.poll(ctx, s.hubToken)
		changed := s.installScope(next)
		if err != nil {
			if !unavailable {
				s.log.Warn("targeted capture blocked", "err", err)
			}
			unavailable = true
		} else {
			if changed {
				s.log.Info("targeted capture scope installed", "eligibleIPs", len(next.ips))
			}
			unavailable = false
		}
		select {
		case <-ctx.Done():
			s.installScope(nil)
			return
		case <-t.C:
		}
	}
}

func (l *scopeLease) allows(epoch uint64, now time.Time) bool {
	return l != nil && l.epoch == epoch && now.Before(l.expires)
}

func (c *workerScope) admitPacket(pkt gopacket.Packet) bool {
	lease := c.lease.Load()
	return !c.closed.Load() && lease != nil && time.Now().Before(lease.expires) && lease.matches(pkt)
}

func (l *scopeLease) matches(pkt gopacket.Packet) bool {
	if pkt.Metadata().Timestamp.Before(l.start) {
		return false
	}
	network := pkt.NetworkLayer()
	if network == nil {
		return false
	}
	flow := network.NetworkFlow()
	if flow.EndpointType() != layers.EndpointIPv4 && flow.EndpointType() != layers.EndpointIPv6 {
		return false
	}
	for _, endpoint := range [...]gopacket.Endpoint{flow.Src(), flow.Dst()} {
		ip, ok := netip.AddrFromSlice(endpoint.Raw())
		if ok && l.ips[ip.Unmap()] {
			return true
		}
	}
	return false
}
