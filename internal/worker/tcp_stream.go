package worker

import (
	"io"
	"sync/atomic"
	"time"

	"github.com/google/gopacket/tcpassembly"
	"github.com/google/gopacket/tcpassembly/tcpreader"
)

// trackedTCPStream borrows each reassembly batch until its reader needs the
// next batch. Keeping the acknowledgment at that boundary lets a parser
// finish handling this packet before the assembler advances either direction.
type trackedTCPStream struct {
	batches     chan []tcpassembly.Reassembly
	done        chan struct{}
	liveStreams *atomic.Int64
	h2          *h2Direction

	current  []tcpassembly.Reassembly // reader goroutine only
	received bool
	closed   bool
	seen     time.Time // packet timestamp of the most recent nonempty Read
}

func (s *trackedTCPStream) Reassembled(batch []tcpassembly.Reassembly) {
	s.batches <- batch
	<-s.done
}

func (s *trackedTCPStream) ReassemblyComplete() {
	s.h2.detach()
	close(s.batches)
	if s.liveStreams != nil {
		s.liveStreams.Add(-1)
	}
}

func (s *trackedTCPStream) Read(p []byte) (int, error) {
	for !s.closed {
		if len(s.current) == 0 {
			if s.received {
				s.done <- struct{}{}
			}
			batch, ok := <-s.batches
			s.received, s.closed = ok, !ok
			s.current = batch
			continue
		}
		part := &s.current[0]
		if part.Skip != 0 {
			part.Skip = 0
			return 0, tcpreader.DataLost
		}
		if len(part.Bytes) == 0 {
			s.current = s.current[1:]
			continue
		}
		n := copy(p, part.Bytes)
		part.Bytes = part.Bytes[n:]
		s.seen = part.Seen
		return n, nil
	}
	return 0, io.EOF
}
