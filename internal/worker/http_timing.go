package worker

import (
	"bufio"
	"io"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const httpReadBuffer = 4096

type byteTime struct {
	end  int64 // exclusive stream offset
	seen time.Time
}

// httpWireReader keeps timestamps only for the bytes that could still be
// buffered by sniffing and HTTP parsing, plus the last consumed byte. The
// number of ranges stays bounded even for long-lived streams.
type httpWireReader struct {
	r      io.Reader
	stream *trackedTCPStream
	spans  []byteTime
	head   int
	total  int64
}

func tcpHTTPWireReader(r io.Reader) *httpWireReader {
	if loss, ok := r.(*lossReader); ok {
		if stream, ok := loss.r.(*trackedTCPStream); ok {
			return &httpWireReader{r: r, stream: stream}
		}
	}
	return nil
}

func (w *httpWireReader) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n == 0 {
		return n, err
	}
	w.total += int64(n)
	cutoff := w.total - 2*httpReadBuffer - 1
	for w.head < len(w.spans) && w.spans[w.head].end <= cutoff {
		w.head++
	}
	if w.head > 0 && w.head >= len(w.spans)/2 {
		w.spans = w.spans[:copy(w.spans, w.spans[w.head:])]
		w.head = 0
	}
	last := len(w.spans) - 1
	if last >= w.head && w.spans[last].seen.Equal(w.stream.seen) {
		w.spans[last].end = w.total
	} else {
		w.spans = append(w.spans, byteTime{w.total, w.stream.seen})
	}
	return n, err
}

func (w *httpWireReader) boundary(br, sniff *bufio.Reader, last bool) time.Time {
	if w == nil {
		return time.Time{}
	}
	offset := w.total - int64(br.Buffered())
	if sniff != nil {
		offset -= int64(sniff.Buffered())
	}
	if last {
		offset--
	}
	for _, span := range w.spans[w.head:] {
		if offset < span.end {
			return span.seen
		}
	}
	return time.Time{}
}

// frameStart fills an empty parser buffer before looking up the first byte.
func (w *httpWireReader) frameStart(br *bufio.Reader) time.Time {
	if w == nil {
		return time.Time{}
	}
	if _, err := br.Peek(1); err != nil {
		return time.Time{}
	}
	return w.boundary(br, nil, false)
}

func captureTimestamp(ts time.Time) time.Time {
	if ts.IsZero() {
		return time.Now()
	}
	return ts
}

func setCaptureLatency(entry *api.Entry, start, end time.Time) {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		entry.LatencyUnknown = true
		return
	}
	entry.ElapsedMs = wireMilliseconds(start, end)
}

func wireMilliseconds(from, to time.Time) int64 {
	return max(0, to.Sub(from).Milliseconds())
}

func setHTTPPhase(dst **int64, first, last time.Time) {
	if !first.IsZero() && !last.IsZero() {
		*dst = new(wireMilliseconds(first, last))
	}
}

func applyHTTPTiming(entry *api.Entry, req *pendingReq, resp pendingResp) {
	h := entry.Response.HTTP
	if h == nil {
		return
	}
	if !req.wireStart.IsZero() && !resp.wireStart.IsZero() {
		h.TTFBMs = wireMilliseconds(req.wireStart, resp.wireStart)
		if !req.wireEnd.IsZero() {
			setHTTPPhase(&h.FinalTTFBMs, req.wireEnd, resp.wireStart)
			if resp.wireStart.Before(req.wireEnd) {
				setHTTPPhase(&h.UploadOverlapMs, resp.wireStart, req.wireEnd)
			}
		}
		if !resp.wireEnd.IsZero() {
			entry.ElapsedMs = wireMilliseconds(req.wireStart, resp.wireEnd)
		}
	} else if !resp.firstByte.IsZero() {
		h.TTFBMs = wireMilliseconds(req.ts, resp.firstByte)
	}
}
