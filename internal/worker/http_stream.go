package worker

import (
	"sync"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const httpChunkedOpenAfter = 750 * time.Millisecond

// httpStreamCapture serializes the open snapshot with its final correction.
// If the upload is still pending when the download ends, the request parser
// emits the finished pair directly rather than publishing a stale open row.
type httpStreamCapture struct {
	mu    sync.Mutex
	entry *api.Entry
	final *pendingResp
}

func (p *pipeline) watchHTTPBody(flow responseFlow, head pendingResp, sse bool) func(pendingResp) {
	stream := &httpStreamCapture{}
	h := *head.payload.HTTP
	h.BodyState, h.ObservedBytes = api.HTTPBodyOpen, new(int64(0))
	head.payload.HTTP, head.stream = &h, stream
	var waitForOpen func() bool
	publish := func() { p.completeTimedResponse(flow, head) }
	if sse {
		publish()
		waitForOpen = func() bool { return true }
	} else {
		fired := make(chan struct{})
		timer := time.AfterFunc(httpChunkedOpenAfter, func() {
			defer close(fired)
			publish()
		})
		waitForOpen = func() bool {
			if timer.Stop() {
				return false
			}
			<-fired
			return true
		}
	}
	return func(final pendingResp) {
		if !waitForOpen() {
			p.completeTimedResponse(flow, final)
			return
		}
		stream.mu.Lock()
		defer stream.mu.Unlock()
		if previous := stream.entry; previous != nil {
			updated := finalizeHTTPStream(previous, final)
			p.emit(updated)
		} else {
			stream.final = &final
		}
	}
}

// publishHTTPResponse builds/publishes either an open snapshot or the final
// response, depending on which side of the pairing reaches this point last.
func (p *pipeline) publishHTTPResponse(resp pendingResp, build func(pendingResp) *api.Entry) {
	if stream := resp.stream; stream != nil {
		stream.mu.Lock()
		defer stream.mu.Unlock()
		if stream.final != nil {
			p.emit(build(*stream.final))
			return
		}
		stream.entry = build(resp)
		p.emit(stream.entry)
		return
	}
	p.emit(build(resp))
}

func finalizeHTTPStream(previous *api.Entry, final pendingResp) *api.Entry {
	updated := *previous
	updated.HTTPStreamFinal = true
	updated.Response = final.payload
	h := updated.Response.HTTP
	open := previous.Response.HTTP
	h.TTFBMs, h.FinalTTFBMs, h.UploadOverlapMs = open.TTFBMs, open.FinalTTFBMs, open.UploadOverlapMs
	if updated.Pairing == "" {
		if !final.wireEnd.IsZero() {
			updated.ElapsedMs = wireMilliseconds(updated.Timestamp, final.wireEnd)
		} else {
			updated.ElapsedMs = wireMilliseconds(updated.Timestamp, final.finished)
		}
	}
	return &updated
}
