package worker

import (
	"fmt"
	"strings"

	"github.com/pablocolson/k8shark/pkg/api"
)

// Capture profiles (--capture-profile).
const (
	ProfileFull     = "full"     // bodies, raw samples and every header (default)
	ProfileMetadata = "metadata" // what filtering, pairing and timing need
)

// Header capture modes (--capture-headers).
const (
	HeadersAll       = "all"
	HeadersEssential = "essential"
)

// essentialHeaders is what HeadersEssential keeps, in requests and responses:
// message framing and routing, the correlation ids behind trace.id,
// x-forwarded-for (namespace isolation attributes ingress traffic with it) and
// the AppSec check headers (the hub recognizes its own mirror requests by them,
// so it never mirrors them back).
var essentialHeaders = map[string]bool{
	"content-encoding":          true,
	"content-length":            true,
	"content-type":              true,
	"retry-after":               true,
	"server":                    true,
	"traceparent":               true,
	"upgrade":                   true,
	"user-agent":                true,
	"x-correlation-id":          true,
	"x-crowdsec-appsec-api-key": true,
	"x-crowdsec-appsec-ip":      true,
	"x-crowdsec-appsec-uri":     true,
	"x-crowdsec-appsec-verb":    true,
	"x-forwarded-for":           true,
	"x-request-id":              true,
}

// ApplyCaptureProfile turns CaptureProfile into the individual capture
// options. A flag the operator set explicitly (explicit reports it by flag
// name) wins over the profile.
func (o *Options) ApplyCaptureProfile(explicit func(flag string) bool) error {
	headers := HeadersAll
	switch o.CaptureProfile {
	case "", ProfileFull:
	case ProfileMetadata:
		headers = HeadersEssential
		if !explicit("capture-bodies") {
			o.CaptureBodies = false
		}
		if !explicit("raw-bytes") {
			o.RawBytes = -1
		}
	default:
		return fmt.Errorf("--capture-profile must be %q or %q, got %q", ProfileFull, ProfileMetadata, o.CaptureProfile)
	}
	switch o.CaptureHeaders {
	case "":
		o.CaptureHeaders = headers
	case HeadersAll, HeadersEssential:
	default:
		return fmt.Errorf("--capture-headers must be %q or %q, got %q", HeadersAll, HeadersEssential, o.CaptureHeaders)
	}
	return nil
}

// entryTrim removes what the resolved options exclude from finished entries.
// The sink applies it to everything it queues, so it covers every dissector and
// the demo feed. The dissectors also skip bodies, raw samples and headers at
// the source; this catches the payload content they put elsewhere. The zero
// value removes nothing.
type entryTrim struct {
	payloads bool // bodies and payload values held in other fields
	bodies   bool // suppress body previews in protocols that derive other fields
	raw      bool // raw samples and the L2-L4 header dump
	headers  bool // all but essentialHeaders
}

func (o Options) entryTrim() entryTrim {
	metadata := o.CaptureProfile == ProfileMetadata
	return entryTrim{
		payloads: metadata && !o.CaptureBodies,
		bodies:   !metadata && !o.CaptureBodies,
		raw:      metadata && o.RawBytes < 0,
		headers:  o.CaptureHeaders == HeadersEssential,
	}
}

// apply edits e before it is queued. Maps and detail structs may be shared with
// capture state, so they are replaced, never modified in place.
func (t entryTrim) apply(e *api.Entry) {
	if t.payloads {
		trimPayloadValues(e)
	} else if t.bodies && (e.Protocol == api.ProtocolRedis || e.Protocol == api.ProtocolValkey || e.Protocol == api.ProtocolWS || e.Protocol == api.ProtocolAMQP) {
		trimPayloadValues(e)
	}
	for _, pl := range []*api.Payload{&e.Request, &e.Response} {
		if t.raw {
			pl.Raw = nil
		}
		if t.headers {
			pl.Headers = keepEssential(pl.Headers)
		}
	}
	if t.raw && e.L4 != nil && e.L4.HeaderHex != "" {
		l4 := *e.L4
		l4.HeaderHex = ""
		e.L4 = &l4
	}
}

func keepEssential(h map[string]string) map[string]string {
	drop := 0
	for k := range h {
		if !essentialHeaders[k] {
			drop++
		}
	}
	if drop == 0 {
		return h
	}
	out := make(map[string]string, len(h)-drop)
	for k, v := range h {
		if essentialHeaders[k] {
			out[k] = v
		}
	}
	return out
}

// trimPayloadValues drops the application data an entry carries while keeping
// what identifies, filters and times the exchange: methods, paths, commands and
// query text, names, codes, sizes and error messages.
func trimPayloadValues(e *api.Entry) {
	switch {
	case e.Protocol == api.ProtocolRedis || e.Protocol == api.ProtocolValkey:
		trimRedisValues(e)
	case e.Protocol == api.ProtocolWS:
		// The summary embeds a preview of the frame; keep the opcode (and,
		// for a close, its status code).
		words := strings.Fields(e.Request.Summary)
		keep := 1
		if e.Request.WSOpcode == "close" {
			keep = 2
		}
		e.Request.Summary = strings.Join(words[:min(len(words), keep)], " ")
		e.Request.Truncated = false
	case e.Protocol == api.ProtocolAMQP:
		e.Request.Truncated, e.Response.Truncated = false, false
	}
	for _, pl := range []*api.Payload{&e.Request, &e.Response} {
		pl.Body = ""
		if pl.HTTP != nil && pl.HTTP.Query != nil {
			d := *pl.HTTP
			d.Query = nil // the query string stays in Path
			pl.HTTP = &d
		}
		if pl.Postgres != nil && (pl.Postgres.Params != nil || pl.Postgres.Columns != nil) {
			d := *pl.Postgres
			d.Params, d.Columns = nil, nil
			pl.Postgres = &d
		}
	}
}

// trimRedisValues removes stored values from replies and pushes. The command
// line stays (it is what redis.command filters on), as do errors and simple
// status replies such as OK. It must run before Body is cleared.
func trimRedisValues(e *api.Entry) {
	if e.Request.Redis == nil && e.Response.Redis == nil {
		e.Response.Summary = "" // pub/sub push: the summary is the message
		return
	}
	if d := e.Request.Redis; d != nil {
		c := *d
		c.Args = nil
		e.Request.Redis = &c
	}
	d := e.Response.Redis
	if d == nil {
		return
	}
	c := *d
	c.Attributes = nil
	if c.ReplyType != "error" { // errors and statuses keep their reply as-is
		c.Reply = ""
		switch c.ReplyType {
		case "string":
			// A simple status renders its body as "+<text>"; anything else is
			// a stored value.
			if e.Response.Body == "+"+e.Response.Summary {
				c.Reply = d.Reply
			} else if e.Response.Summary != "(nil)" {
				e.Response.Summary = "(string)"
			}
		case "integer", "double", "bignum", "boolean", "inline":
			e.Response.Summary = "(" + c.ReplyType + ")"
		}
	}
	e.Response.Redis = &c
}
