package hub

import (
	"fmt"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

func BenchmarkStoreSmallHistoryPage(b *testing.B) {
	for _, capacity := range []int{512, 16_384} {
		for _, inverted := range []bool{false, true} {
			b.Run(fmt.Sprintf("capacity=%d/inverted=%t", capacity, inverted), func(b *testing.B) {
				s := newStore(capacity)
				if inverted {
					publishInvertedHistory(s)
				}
				for i := s.size(); i < capacity; i++ {
					s.add(&api.Entry{ID: fmt.Sprint(i), Protocol: api.ProtocolHTTP})
				}
				b.Run("latest", func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						s.recentRaw(1, nil)
					}
				})
				b.Run("before_seq", func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						s.recentBeforeSeqRaw(int64(capacity/2), 1, nil)
					}
				})
			})
		}
	}
}
