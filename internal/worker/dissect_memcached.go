package worker

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	memcachedPort    = 11211
	maxMemcachedLine = 64 << 10
)

func (p *pipeline) isMemcachedPort(port int) bool {
	return port == memcachedPort || p.memcachedPorts[port]
}

func (p *pipeline) consumeMemcachedID(c connID, r io.Reader, isRequest bool) {
	// No capture wrapper: raw payloads (including server error text) and
	// retained bodies would defeat the metadata-only privacy guarantee.
	br := bufio.NewReader(r)
	defer func() { _, _ = io.Copy(io.Discard, br) }()
	if isRequest {
		key := c.key()
		src, dst := c.endpoints()
		for {
			line, ok := readMemcachedLine(br)
			if !ok {
				return
			}
			d, noReply, ok := parseMemcachedRequest(strings.Fields(line))
			if !ok {
				return
			}
			req := api.Payload{Command: d.Command, Summary: d.Command, Memcached: &d}
			if d.Keys != 0 {
				req.Summary = fmt.Sprintf("%s (%d keys)", d.Command, d.Keys)
			}
			if !noReply {
				// Request metadata is complete before the storage data is
				// drained, so the reply can't overtake enqueue on reassembly.
				p.enqueueRequest(key, api.ProtocolMemcached, req, src, dst)
			}
			if d.ValueBytes != nil && !skipMemcachedValue(br, *d.ValueBytes) {
				return
			}
			if noReply {
				p.markL7(key)
				p.emit(&api.Entry{
					ID: p.node + "-" + strconv.FormatUint(p.seq.Add(1), 36), Protocol: api.ProtocolMemcached,
					Timestamp: time.Now(), Node: p.node, NodeIP: p.nodeIP,
					Source: src, Destination: dst, Request: req, L4: p.snapshotL4(key),
					Response:       api.Payload{Summary: "No reply requested"},
					LatencyUnknown: true,
				})
			}
		}
	}

	flow := c.responseFlow(api.ProtocolMemcached)
	for {
		resp, status, ok := readMemcachedResponse(br)
		if !ok {
			return
		}
		p.markL7(flow.key)
		p.completeResponse(flow, resp, 0, status, time.Time{})
	}
}

// Bound command/response lines independently of opaque storage and VALUE blocks.
// The common case fits in the reader's small buffer and needs no staging slice.
func readMemcachedLine(br *bufio.Reader) (string, bool) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > maxMemcachedLine {
			return "", false
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			line = append(line, frag...)
		case err == nil:
			if len(line) > 0 {
				frag = append(line, frag...)
			}
			if len(frag) >= 2 && frag[len(frag)-2] == '\r' {
				return string(frag[:len(frag)-2]), true
			}
			return "", false
		default:
			return "", false
		}
	}
}

func parseMemcachedRequest(fields []string) (d api.MemcachedDetail, noReply, ok bool) {
	if len(fields) == 0 {
		return d, false, false
	}
	cmd := fields[0]
	// Retrievals have no noreply option: a key can literally be "noreply".
	switch cmd {
	case "get", "gets":
		d.Keys = len(fields) - 1
	case "gat", "gats":
		if len(fields) < 3 || !memcachedInt(fields[1]) {
			return d, false, false
		}
		d.Keys = len(fields) - 2
	default:
		if len(fields) > 2 && fields[len(fields)-1] == "noreply" {
			noReply = true
			fields = fields[:len(fields)-1]
		}
		switch cmd {
		case "set", "add", "replace", "append", "prepend", "cas":
			nfields := 5
			if cmd == "cas" {
				nfields++
			}
			if len(fields) != nfields || !memcachedUint(fields[2], 32) || !memcachedInt(fields[3]) ||
				cmd == "cas" && !memcachedUint(fields[5], 64) {
				return d, false, false
			}
			n, err := strconv.ParseUint(fields[4], 10, 32)
			if err != nil {
				return d, false, false
			}
			d.ValueBytes = new(int64(n))
		case "delete":
			if len(fields) != 2 && !(len(fields) == 3 && fields[2] == "0") {
				return d, false, false
			}
		case "incr", "decr":
			if len(fields) != 3 || !memcachedUint(fields[2], 64) {
				return d, false, false
			}
		case "touch":
			if len(fields) != 3 || !memcachedInt(fields[2]) {
				return d, false, false
			}
		default:
			return d, false, false // unsupported text, meta, or binary: do not guess at framing
		}
	}
	if d.Keys == 0 && (cmd == "get" || cmd == "gets") {
		return d, false, false
	}
	d.Command = strings.Clone(cmd) // a substring would keep the private key bytes alive
	if noReply {
		d.Outcome = "noreply"
	}
	return d, noReply, true
}

func memcachedUint(s string, bitSize int) bool {
	_, err := strconv.ParseUint(s, 10, bitSize)
	return err == nil
}

func memcachedInt(s string) bool {
	_, err := strconv.ParseInt(s, 10, 64)
	return err == nil
}

func skipMemcachedValue(br *bufio.Reader, size int64) bool {
	if _, err := io.CopyN(io.Discard, br, size); err != nil {
		return false
	}
	var trailer [2]byte
	_, err := io.ReadFull(br, trailer[:])
	return err == nil && trailer == [2]byte{'\r', '\n'}
}

func readMemcachedResponse(br *bufio.Reader) (api.Payload, string, bool) {
	var hits int
	var total int64
	for {
		line, ok := readMemcachedLine(br)
		if !ok {
			return api.Payload{}, "", false
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return api.Payload{}, "", false
		}
		switch fields[0] {
		case "VALUE":
			if len(fields) != 4 && len(fields) != 5 {
				return api.Payload{}, "", false
			}
			n, err := strconv.ParseUint(fields[3], 10, 32)
			if err != nil || total > math.MaxInt64-int64(n) || !skipMemcachedValue(br, int64(n)) {
				return api.Payload{}, "", false
			}
			hits++
			total += int64(n)
		case "END":
			if len(fields) != 1 {
				return api.Payload{}, "", false
			}
			outcome := "miss"
			if hits != 0 {
				outcome = "hit"
			}
			return api.Payload{
				Summary:   fmt.Sprintf("%s (%d hits)", outcome, hits),
				Memcached: &api.MemcachedDetail{Outcome: outcome, Hits: &hits, ValueBytes: &total},
			}, "success", true
		default:
			outcome, summary, status := memcachedOutcome(fields)
			if outcome == "" || hits > 0 && status != "error" {
				return api.Payload{}, "", false
			}
			return api.Payload{Summary: summary, Memcached: &api.MemcachedDetail{Outcome: outcome}}, status, true
		}
	}
}

func memcachedOutcome(fields []string) (outcome, summary, status string) {
	switch fields[0] {
	case "CLIENT_ERROR":
		return "error", "CLIENT_ERROR", "error"
	case "SERVER_ERROR":
		return "error", "SERVER_ERROR", "error"
	}
	if len(fields) != 1 {
		return "", "", ""
	}
	switch fields[0] {
	case "STORED":
		return "stored", "STORED", "success"
	case "NOT_STORED":
		return "not_stored", "NOT_STORED", "warning"
	case "EXISTS":
		return "exists", "EXISTS", "warning"
	case "NOT_FOUND":
		return "not_found", "NOT_FOUND", "warning"
	case "DELETED":
		return "deleted", "DELETED", "success"
	case "TOUCHED":
		return "touched", "TOUCHED", "success"
	case "ERROR":
		return "error", "ERROR", "error"
	default:
		if memcachedUint(fields[0], 64) {
			return "updated", "Counter updated", "success"
		}
		return "", "", ""
	}
}
