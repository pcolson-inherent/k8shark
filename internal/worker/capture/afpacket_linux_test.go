//go:build linux

package capture

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/afpacket"
	"github.com/google/gopacket/layers"
)

type packetReadFunc func() ([]byte, gopacket.CaptureInfo, error)

func (read packetReadFunc) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) { return read() }

func TestStreamLivePacketsHandlesPollErrors(t *testing.T) {
	frame := ipv4Frame(protoTCP, 0, tcpSeg(49152, 80))
	reads := 0
	src := gopacket.NewPacketSource(packetReadFunc(func() ([]byte, gopacket.CaptureInfo, error) {
		reads++
		switch reads {
		case 1:
			return nil, gopacket.CaptureInfo{}, afpacket.ErrTimeout
		case 2:
			return frame, gopacket.CaptureInfo{Length: len(frame), CaptureLength: len(frame)}, nil
		default:
			return nil, gopacket.CaptureInfo{}, afpacket.ErrPoll
		}
	}), layers.LayerTypeEthernet)
	packets := make(chan gopacket.Packet, 1)
	if err := streamLivePackets(src, packets, nil, nil); !errors.Is(err, afpacket.ErrPoll) {
		t.Fatalf("streamLivePackets: got %v, want %v", err, afpacket.ErrPoll)
	}
	pkt, ok := <-packets
	if !ok || pkt.Layer(layers.LayerTypeTCP) == nil || pkt.Metadata().Length != len(frame) {
		t.Fatalf("expected the decoded frame before the read failure, got %v", pkt)
	}
	if _, ok := <-packets; ok {
		t.Fatal("terminal error did not close the packet channel")
	}
}

func TestStreamLivePacketsStopsWithBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		frame := ipv4Frame(protoTCP, 0, tcpSeg(49152, 80))
		src := gopacket.NewPacketSource(packetReadFunc(func() ([]byte, gopacket.CaptureInfo, error) {
			return frame, gopacket.CaptureInfo{Length: len(frame), CaptureLength: len(frame)}, nil
		}), layers.LayerTypeEthernet)
		packets := make(chan gopacket.Packet, 1)
		stop := make(chan struct{})
		done := make(chan error, 1)
		go func() { done <- streamLivePackets(src, packets, stop, nil) }()
		synctest.Wait()
		if len(packets) != cap(packets) {
			t.Fatal("expected the packet queue to fill")
		}
		close(stop)
		if err := <-done; err != nil {
			t.Fatalf("stopping the reader: %v", err)
		}
	})
}

func TestStreamLivePacketsAdmitsBeforeHandoff(t *testing.T) {
	frame := ipv4Frame(protoTCP, 0, tcpSeg(49152, 80))
	start := time.Unix(1, 0)
	reads := 0
	src := gopacket.NewPacketSource(packetReadFunc(func() ([]byte, gopacket.CaptureInfo, error) {
		reads++
		if reads > 2 {
			return nil, gopacket.CaptureInfo{}, afpacket.ErrPoll
		}
		return frame, gopacket.CaptureInfo{
			Timestamp: start.Add(time.Duration(reads) * time.Second), Length: len(frame), CaptureLength: len(frame),
		}, nil
	}), layers.LayerTypeEthernet)
	packets := make(chan gopacket.Packet, 2)
	allowed := start.Add(2 * time.Second)
	if err := streamLivePackets(src, packets, nil, func(p gopacket.Packet) bool {
		return p.Metadata().Timestamp.Equal(allowed)
	}); !errors.Is(err, afpacket.ErrPoll) {
		t.Fatalf("streamLivePackets: got %v, want %v", err, afpacket.ErrPoll)
	}
	if pkt, ok := <-packets; !ok || !pkt.Metadata().Timestamp.Equal(allowed) {
		t.Fatal("only the admitted packet should reach the consumer")
	}
	if _, ok := <-packets; ok {
		t.Fatal("an unadmitted packet reached the consumer")
	}
}
