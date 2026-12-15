package worker

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/google/gopacket"
	"github.com/pablocolson/k8shark/internal/worker/capture"
)

func TestOfflineReplayDoesNotStartLiveSources(t *testing.T) {
	for _, demo := range []bool{false, true} {
		t.Run(map[bool]string{false: "tls", true: "tls-and-demo"}[demo], func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			src := newFakeSource()
			var fileCalls, liveCalls, tlsCalls atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- runCaptureSourcesWithFactories(ctx, discardLogger(), Options{PcapFile: "recording.pcap", EnableTLS: true, Demo: demo}, s, nil,
					func(path string) (capture.PacketSource, error) {
						fileCalls.Add(1)
						return src, nil
					},
					func(string, int, *slog.Logger, func(gopacket.Packet) bool) (capture.PacketSource, error) {
						liveCalls.Add(1)
						return nil, nil
					},
					func(context.Context, *slog.Logger, *pipeline, Options) <-chan struct{} {
						tlsCalls.Add(1)
						return nil
					})
			}()
			defer cancel()
			waitForBool(t, s.captureLive.Load, true, "replay started")
			src.endStream()
			waitForBool(t, s.captureLive.Load, false, "replay reached EOF")
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if fileCalls.Load() != 1 || liveCalls.Load() != 0 || tlsCalls.Load() != 0 {
				t.Fatalf("source calls: file=%d live=%d TLS=%d", fileCalls.Load(), liveCalls.Load(), tlsCalls.Load())
			}
		})
	}
}
