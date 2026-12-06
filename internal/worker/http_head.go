package worker

import (
	"errors"
	"io"
)

// httpMaxHeadBytes bounds one HTTP/1 message head (start line plus header
// section). http.ReadRequest/ReadResponse, unlike net/http's server, apply no
// limit of their own: net/textproto keeps appending to a line until it sees
// LF, so one endless header line would grow worker memory with the stream.
// 256 KiB is several times what common proxies accept (nginx 32 KiB, Envoy
// 60 KiB by default). Chunked trailers need no budget here: net/http already
// refuses a trailer that does not fit the bufio.Reader.
const httpMaxHeadBytes = 256 << 10

var errHTTPHeadBudget = errors.New("http: message head exceeds budget")

// httpHeadLimiter sits between the raw-capture tee and the HTTP bufio.Reader.
// While armed it lets at most httpMaxHeadBytes through, including bytes
// already buffered from the previous message, then fails reads, so
// the parser stops before it can allocate beyond the budget. Disarmed — while
// a body is read — it is a plain pass-through: bodies are streamed and
// bounded by readHTTPBody, never accumulated. Below the bufio.Reader it
// neither buffers nor reorders bytes, so raw capture and wire timestamps
// (httpWireReader offsets) see the stream unchanged.
type httpHeadLimiter struct {
	r        io.Reader
	left     int64 // remaining budget; < 0 when disarmed
	exceeded bool
}

func newHTTPHeadLimiter(r io.Reader) *httpHeadLimiter {
	return &httpHeadLimiter{r: r, left: -1}
}

func (l *httpHeadLimiter) arm(buffered int) { l.left = int64(httpMaxHeadBytes - buffered) }
func (l *httpHeadLimiter) disarm()          { l.left = -1 }

func (l *httpHeadLimiter) Read(p []byte) (int, error) {
	if l.left < 0 {
		return l.r.Read(p)
	}
	if l.left == 0 {
		l.exceeded = true
		return 0, errHTTPHeadBudget
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

// abandon gives up on the direction after a head overran its budget: the
// limiter is lifted and the rest of the stream is read to EOF, so the
// reassembler (or TLS pipe) feeding it is never left blocked and the raw tee
// keeps counting the bytes it saw.
func (l *httpHeadLimiter) abandon(r io.Reader) {
	l.disarm()
	_, _ = io.Copy(io.Discard, r)
}
