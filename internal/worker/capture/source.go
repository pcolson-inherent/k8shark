// Package capture provides live packet sources. Real capture is Linux-only
// (AF_PACKET, no libpcap dependency); other platforms return an error.
package capture

import (
	"log/slog"

	"github.com/google/gopacket"
)

// RingStats reports cumulative AF_PACKET ring counters: how many packets the
// kernel delivered to this socket, and how many it dropped because the ring
// filled up before userspace drained it. That drop is the most common source
// of capture loss on a busy node and is otherwise invisible from userspace —
// WorkerStats.Dropped only counts the downstream sink buffer, well after
// these packets would already be gone.
type RingStats struct {
	Packets uint64
	Drops   uint64
}

// PacketSource yields captured packets and can be closed.
type PacketSource interface {
	Packets() <-chan gopacket.Packet
	// Stats returns cumulative ring counters, or ok=false if unavailable.
	Stats() (RingStats, bool)
	Close() error
}

// ErrorSource is an optional interface for PacketSources whose packet channel
// can end because of a read failure rather than clean end-of-input. The
// capture loop type-asserts a source whose channel closed to it to tell the
// two apart: a file source reporting an error must fail the worker instead of
// reading as a finished replay.
type ErrorSource interface {
	// Err returns the error that ended the packet stream, or nil if the
	// stream ended cleanly or the source was closed by the caller. The
	// implementation must record the error before closing the channel
	// returned by Packets, so once that channel is closed Err is final.
	Err() error
}

// NewLive opens a live capture on the given interface ("" = auto/any). Only
// implemented on Linux; elsewhere it returns ErrUnsupported. All ports are
// captured. When admit is set, rejected packets are discarded before handoff
// and no userspace queue retains packets while the policy changes.
func NewLive(iface string, snaplen int, log *slog.Logger, admit func(gopacket.Packet) bool) (PacketSource, error) {
	return newLive(iface, snaplen, log, admit)
}
