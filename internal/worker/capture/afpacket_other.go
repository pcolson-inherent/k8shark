//go:build !linux

package capture

import (
	"errors"
	"log/slog"

	"github.com/google/gopacket"
)

// ErrUnsupported is returned when live capture is requested on a non-Linux host.
var ErrUnsupported = errors.New("live capture is only supported on linux; use --demo")

func newLive(_ string, _ int, _ Ports, _ *slog.Logger, _ func(gopacket.Packet) bool) (PacketSource, error) {
	return nil, ErrUnsupported
}
