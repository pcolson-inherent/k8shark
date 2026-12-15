//go:build linux

package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// eventHeaderSize is the byte offset of struct event's data[] field in
// bpf/tls.bpf.c — see that file's field-order comment. Kept in sync by hand
// since this package decodes ring buffer records itself rather than trusting
// bpf2go's -type codegen (whose exact generated field names we can't inspect
// without a working bpf target toolchain, which macOS's Apple clang lacks —
// see gen.go).
const (
	eventOffPID       = 0
	eventOffTID       = 4
	eventOffSSLCtx    = 8
	eventOffSAddr     = 16 // 16 bytes; only the first 4 are meaningful for AF_INET
	eventOffDAddr     = 32
	eventOffDataLen   = 48
	eventOffSPort     = 52
	eventOffDPort     = 54
	eventOffFamily    = 56
	eventOffDirection = 57
	eventOffData      = 58
	eventFlagLagged   = uint32(1 << 31)
	eventDataMask     = ^eventFlagLagged
)

// Linux AF_* constants (bits/socket.h) — matches AF_INET/AF_INET6 in
// bpf/tls.bpf.c's struct event.family.
const (
	afInet       = 2
	afInet6      = 10
	maxEventData = 16 << 10 // MAX_DATA in bpf/tls.bpf.c
)

func decodeEvent(raw []byte) (TLSRecord, error) {
	if len(raw) < eventOffData {
		return TLSRecord{}, fmt.Errorf("ebpf: short ring buffer record (%d bytes)", len(raw))
	}
	dataLen := binary.LittleEndian.Uint32(raw[eventOffDataLen:])
	lagged := dataLen&eventFlagLagged != 0
	dataLen &= eventDataMask
	invalidSize := dataLen > maxEventData || dataLen != uint32(len(raw)-eventOffData)
	rec := TLSRecord{
		PID:       binary.LittleEndian.Uint32(raw[eventOffPID:]),
		TID:       binary.LittleEndian.Uint32(raw[eventOffTID:]),
		ConnID:    binary.LittleEndian.Uint64(raw[eventOffSSLCtx:]),
		Direction: TLSDirection(raw[eventOffDirection]),
		Lagged:    lagged || invalidSize,
		SrcPort:   binary.LittleEndian.Uint16(raw[eventOffSPort:]),
		DstPort:   binary.LittleEndian.Uint16(raw[eventOffDPort:]),
	}
	// saddr/daddr are network-order addresses as the kernel stored them (4
	// bytes for AF_INET, all 16 for AF_INET6); an all-zero address, or an
	// unrecognised family (0 = the tcp_sendmsg/tcp_recvmsg kprobe hasn't
	// resolved this thread's socket yet), means the Go side keeps the
	// synthetic pid:<n> endpoint instead.
	switch raw[eventOffFamily] {
	case afInet:
		if sa := raw[eventOffSAddr : eventOffSAddr+4]; !isZero(sa) {
			rec.SrcIP = ipv4String(sa)
		}
		if da := raw[eventOffDAddr : eventOffDAddr+4]; !isZero(da) {
			rec.DstIP = ipv4String(da)
		}
	case afInet6:
		if sa := raw[eventOffSAddr : eventOffSAddr+16]; !isZero(sa) {
			rec.SrcIP = ipv6String(sa)
		}
		if da := raw[eventOffDAddr : eventOffDAddr+16]; !isZero(da) {
			rec.DstIP = ipv6String(da)
		}
	}
	if !rec.Lagged && dataLen != 0 {
		rec.Data = append([]byte(nil), raw[eventOffData:]...)
	}
	return rec, nil
}

// ipv4String formats 4 network-order bytes as a dotted-quad.
func ipv4String(b []byte) string {
	return net.IP(b[:4]).To4().String()
}

// ipv6String formats 16 network-order bytes as a canonical IPv6 address.
func ipv6String(b []byte) string {
	return net.IP(b[:16]).String()
}

// isZero reports whether every byte is 0 (the sentinel for "unresolved").
func isZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// probeNames maps our stable program-name strings (used by attach.go's
// sslSymbols table) to the *cebpf.Program the collection loaded for the
// matching SEC() in bpf/tls.bpf.c. Isolating the bpf2go-generated field names
// to this one function keeps attach.go decoupled from codegen naming.
func probeNames(objs *tlsObjects) map[string]*cebpf.Program {
	return map[string]*cebpf.Program{
		"uprobe_ssl_write":       objs.UprobeSslWrite,
		"uprobe_ssl_write_ex":    objs.UprobeSslWriteEx,
		"uretprobe_ssl_write_ex": objs.UretprobeSslWriteEx,
		"uprobe_ssl_read":        objs.UprobeSslRead,
		"uretprobe_ssl_read":     objs.UretprobeSslRead,
		"uprobe_ssl_read_ex":     objs.UprobeSslReadEx,
		"uretprobe_ssl_read_ex":  objs.UretprobeSslReadEx,
	}
}

// linuxSource is the real Source: a loaded BPF collection, a ring buffer
// reader draining it, and a rescanning attacher discovering new uprobe
// targets as pods churn.
type linuxSource struct {
	cfg  Config
	objs tlsObjects
	rd   interface {
		Read() (ringbuf.Record, error)
		Close() error
	}

	out  chan TLSRecord
	lost atomic.Bool

	mu       sync.Mutex
	attached map[string]*attachment // devIno -> owned dynamic uprobes
	grace    time.Duration

	closeOnce sync.Once
	stop      chan struct{}
	wg        sync.WaitGroup
}

type attachment struct {
	links    []link.Link
	lastSeen time.Time
}

func newSource(cfg Config) (Source, error) {
	if err := checkProbeArch(runtime.GOARCH); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("ebpf: remove memlock rlimit: %w", err)
	}

	s := &linuxSource{
		cfg:      cfg,
		out:      make(chan TLSRecord, 4096),
		attached: map[string]*attachment{},
		grace:    60 * time.Second,
		stop:     make(chan struct{}),
	}
	if err := loadTlsObjects(&s.objs, nil); err != nil {
		var ve *cebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("ebpf: load program (verifier): %w\n%+v", err, ve)
		}
		return nil, fmt.Errorf("ebpf: load program: %w", err)
	}

	rd, err := ringbuf.NewReader(s.objs.Events)
	if err != nil {
		s.objs.Close()
		return nil, fmt.Errorf("ebpf: open ring buffer: %w", err)
	}
	s.rd = rd
	return s, nil
}

// The embedded probes were compiled with the x86-64 register convention.
func checkProbeArch(arch string) error {
	if arch != "amd64" {
		return fmt.Errorf("ebpf: TLS probes do not support architecture %s (only amd64 is supported)", arch)
	}
	return nil
}

func (s *linuxSource) Records() <-chan TLSRecord { return s.out }
func (s *linuxSource) LossDetected() bool        { return s.lost.Load() }

// Attach starts the ring-buffer-drain goroutine and the periodic
// discoverTargets/attach scan. It never returns an error for "no targets
// found yet" (pods matching TLS libraries may not exist at startup) — only
// for conditions that make capture structurally impossible.
func (s *linuxSource) Attach() error {
	// Do not attach the tuple kprobes: a cached tuple keyed only by thread
	// can belong to a different socket, especially on SSL_write entry.
	s.wg.Add(3)
	go s.drainLoop()
	go s.scanLoop()
	go s.watchKernelLoss()
	return nil
}

func (s *linuxSource) watchKernelLoss() {
	defer s.wg.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-tick.C:
			if s.checkKernelLoss() {
				s.stopAsync()
				return
			}
		}
	}
}

// Close joins the source goroutines, so they cannot call it inline.
func (s *linuxSource) stopAsync() {
	go func() {
		if err := s.Close(); err != nil {
			s.cfg.Log.Warn("ebpf: close TLS source", "err", err)
		}
	}()
}

func (s *linuxSource) checkKernelLoss() bool {
	if s.objs.CaptureLoss == nil {
		return false
	}
	var losses uint64
	err := s.objs.CaptureLoss.Lookup(uint32(0), &losses)
	if err == nil && losses == 0 {
		return false
	}
	if s.lost.CompareAndSwap(false, true) {
		s.cfg.Log.Error("ebpf: TLS capture loss cannot be attributed; stopping until restart", "losses", losses, "err", err)
	}
	return true
}

// maxLaggedConns bounds drainLoop's loss ledger. Without connection-close
// events no entry can safely be pruned: saturation stops capture until restart.
const maxLaggedConns = 4096

// A full output channel must leave the tombstone pending for the next event.
func forwardLoss(out chan TLSRecord, lagged map[TLSConnKey]bool, ev TLSRecord) {
	key := ev.ConnectionKey()
	if lagged[key] {
		return
	}
	ev.Data = nil
	ev.Lagged = true
	lagged[key] = false
	select {
	case out <- ev:
		lagged[key] = true
	default:
	}
}

func (s *linuxSource) stopOnLedgerOverflow(size int) {
	s.lost.Store(true)
	s.cfg.Log.Error("ebpf: lagged-connection ledger saturated; stopping TLS source until restart", "size", size)
	s.stopAsync()
}

// drainLoop drops the newest record on backpressure, keeping queued prefixes
// and tombstones intact even at shutdown. The dropped record's connection is
// marked lagged: suppress its tail and retry a data-less truncation tombstone.
// A full loss ledger stops the source instead of forgetting a known byte hole.
func (s *linuxSource) drainLoop() {
	defer s.wg.Done()
	// lagged tracks connections that lost an interior chunk; the value is
	// whether their tombstone has been delivered yet. Owned exclusively by
	// this goroutine — no locking.
	lagged := map[TLSConnKey]bool{}
	defer func() {
		for _, sent := range lagged {
			if !sent {
				s.lost.Store(true) // a full output queue prevented delivery of a loss marker
				break
			}
		}
	}()
	for {
		rec, err := s.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			s.lost.Store(true)
			s.cfg.Log.Error("ebpf: ring buffer read failed; stopping TLS capture until restart", "err", err)
			s.stopAsync()
			return
		}
		ev, err := decodeEvent(rec.RawSample)
		if err != nil {
			s.lost.Store(true)
			s.cfg.Log.Error("ebpf: TLS record has no usable identity; stopping TLS capture until restart", "err", err)
			s.stopAsync()
			return
		}
		key := ev.ConnectionKey()
		if ev.Lagged {
			// A kernel-side read/truncation tombstone has the same semantics as
			// a locally dropped record: forward it once, then suppress the tail
			// so a new stream cannot be built across a known byte hole.
			if sent, seen := lagged[key]; seen && sent {
				continue
			}
			if _, seen := lagged[key]; !seen && len(lagged) >= maxLaggedConns {
				s.stopOnLedgerOverflow(len(lagged))
				return
			}
			forwardLoss(s.out, lagged, ev)
			continue
		}
		if sent, isLagged := lagged[key]; isLagged {
			if sent {
				continue // stream already truncated; discard the tail
			}
			forwardLoss(s.out, lagged, ev)
			continue
		}
		select {
		case s.out <- ev:
			continue
		default:
		}
		if len(lagged) >= maxLaggedConns {
			s.stopOnLedgerOverflow(len(lagged))
			return
		}
		// Never evict a prefix or a queued loss marker to admit newer data.
		forwardLoss(s.out, lagged, ev)
	}
}

// scanLoop runs discoverTargets/attachTarget immediately and then every
// cfg.Rescan, so pods started after the worker are picked up without a
// restart.
func (s *linuxSource) scanLoop() {
	defer s.wg.Done()
	s.rescan()
	t := time.NewTicker(s.cfg.Rescan)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.rescan()
		}
	}
}

func (s *linuxSource) rescan() {
	targets, complete, err := discoverTargets(s.cfg.ProcRoot, s.cfg.Log)
	if err != nil {
		s.cfg.Log.Warn("ebpf: discover targets", "err", err)
		return
	}
	prog := probeNames(&s.objs)
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.stop:
		return
	default:
	}
	s.reconcileAttachments(targets, complete, time.Now(), func(t libTarget) ([]link.Link, error) {
		return attachTarget(prog, t, s.cfg.Log)
	})
}

// Caller owns mu; keeping discovery and attachment injection separate allows
// lifecycle checks without installing real kernel probes.
func (s *linuxSource) reconcileAttachments(targets []libTarget, complete bool, now time.Time, attach func(libTarget) ([]link.Link, error)) {
	wasActive := len(s.attached) != 0
	for _, t := range targets {
		if a := s.attached[t.devIno]; a != nil {
			a.lastSeen = now
			continue
		}
		links, err := attach(t)
		if err != nil {
			s.cfg.Log.Debug("ebpf: attach failed", "lib", t.pathname, "pid", t.pid, "err", err)
			// Not marked attached: retry on the next rescan (the process
			// might still be starting up, e.g. its libssl mapping raced us).
			continue
		}
		if len(links) == 0 {
			continue
		}
		s.attached[t.devIno] = &attachment{links: links, lastSeen: now}
		s.cfg.Log.Info("ebpf: attached TLS uprobes", "lib", t.pathname, "pid", t.pid, "hooks", len(links))
	}
	if complete {
		for key, a := range s.attached {
			if now.Sub(a.lastSeen) <= s.grace {
				continue
			}
			for _, l := range a.links {
				_ = l.Close()
			}
			delete(s.attached, key)
		}
	}
	if active := len(s.attached) != 0; active != wasActive && s.cfg.OnActive != nil {
		s.cfg.OnActive(active)
	}
}

func (s *linuxSource) closeAttachments() {
	wasActive := len(s.attached) != 0
	for key, a := range s.attached {
		for _, l := range a.links {
			_ = l.Close()
		}
		delete(s.attached, key)
	}
	if wasActive && s.cfg.OnActive != nil {
		s.cfg.OnActive(false)
	}
}

func (s *linuxSource) Close() error {
	s.closeOnce.Do(func() {
		close(s.stop)
		s.mu.Lock()
		s.closeAttachments()
		s.mu.Unlock()

		_ = s.rd.Close() // unblocks drainLoop's Read() after kernel production stopped
		s.wg.Wait()
		s.checkKernelLoss()
		s.objs.Close()
		close(s.out)
	})
	return nil
}
