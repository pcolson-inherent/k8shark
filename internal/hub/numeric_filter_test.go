package hub

import (
	"reflect"
	"strings"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

// Distinct numeric values catch accessors accidentally reading a neighboring
// field. Allocated zero-valued subobjects exercise missing-value sentinels.
func numericFixture(populated bool) *api.Entry {
	e := &api.Entry{}
	seed := int64(100)
	var fill func(reflect.Value)
	fill = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			if v.Type().Elem().Kind() == reflect.Struct {
				v.Set(reflect.New(v.Type().Elem()))
				fill(v.Elem())
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if v.Field(i).CanSet() {
					fill(v.Field(i))
				}
			}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if populated {
				seed++
				v.SetInt(seed)
			}
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if populated {
				seed++
				v.SetUint(uint64(seed))
			}
		case reflect.Float32, reflect.Float64:
			if populated {
				seed++
				v.SetFloat(float64(seed) + 0.25)
			}
		}
	}
	fill(reflect.ValueOf(e).Elem())
	return e
}

func TestNumericPredicatesMatchLegacyGetters(t *testing.T) {
	fields := []string{"elapsed", "latency", "http.status", "status.code", "statuscode", "size", "rowcount", "deliverytag", "src.port", "dst.port"}
	for _, f := range fieldCatalog {
		fields = append(fields, f.Name)
	}

	fixtures := []*api.Entry{{}, numericFixture(false), numericFixture(true)}
	for _, field := range fields {
		if numericFieldGetter(field) == nil || fieldGetter(field) == nil {
			continue
		}
		for _, op := range []string{">", "<", ">=", "<=", "==", "!=", "contains"} {
			for _, literal := range []string{"-1", "0", "1", "200", "500", "1e20"} {
				legacy, err := valueMatcher(field, op, literal)
				if err != nil {
					t.Fatal(err)
				}
				pred, err := CompileFilter(strings.ToUpper(field) + " " + op + " " + literal)
				if err != nil {
					t.Fatal(err)
				}
				for i, e := range fixtures {
					want := legacy(fieldGetter(field)(e))
					if got := pred(e); got != want {
						t.Errorf("%s %s %s fixture %d: got %v, legacy %v", field, op, literal, i, got, want)
					}
				}
			}
		}
	}
	for _, field := range []string{"request.body", "http.host"} {
		e := &api.Entry{Request: api.Payload{Body: "12.5", Host: "12.5"}}
		pred, err := CompileFilter(field + " > 12")
		if err != nil || !pred(e) {
			t.Fatalf("numeric string fallback %s: %v", field, err)
		}
	}
}

func TestHTTPTimingFilterDistinguishesZeroFromMissing(t *testing.T) {
	e := &api.Entry{
		Request:  api.Payload{HTTP: &api.HTTPDetail{UploadMs: new(int64(20))}},
		Response: api.Payload{HTTP: &api.HTTPDetail{FinalTTFBMs: new(int64(0)), DownloadMs: new(int64(50))}},
	}

	pred, err := CompileFilter("http.uploadMs < 25 and http.finalTtfbMs == 0 and http.downloadMs >= 50")
	if err != nil {
		t.Fatal(err)
	}
	if !pred(e) {
		t.Fatal("expected a recorded zero wait and matching upload/download")
	}
	e.Response.HTTP.FinalTTFBMs = nil
	if pred(e) {
		t.Fatal("missing wait must not match a recorded zero")
	}
}

func TestH2CFilterDistinguishesOKFromMissingGRPCStatus(t *testing.T) {
	e := &api.Entry{
		Request:  api.Payload{HTTP: &api.HTTPDetail{Version: "HTTP/2.0"}},
		Response: api.Payload{HTTP: &api.HTTPDetail{}},
		HTTP2: &api.HTTP2Detail{Outcome: "complete", GRPC: &api.GRPCDetail{
			Service: "demo.Users", Method: "Get", Status: new(0),
		}},
	}
	pred, err := CompileFilter(`http.version == "HTTP/2.0" and http2.outcome == complete and grpc.service == "demo.Users" and grpc.method == Get and grpc.status == 0`)
	if err != nil {
		t.Fatal(err)
	}
	if !pred(e) {
		t.Fatal("expected an observed gRPC OK to match")
	}
	e.HTTP2.GRPC.Status = nil
	if pred(e) || fieldGetter("grpc.status")(e) != "" {
		t.Fatal("a missing terminal gRPC status must not match OK")
	}
	ttfb, err := CompileFilter("http.ttfbms == 0")
	if err != nil {
		t.Fatal(err)
	}
	if ttfb(e) {
		t.Fatal("missing HTTP/2 timing matched a measured zero")
	}
	e.Response.HTTP.TimingSource = "capture"
	if !ttfb(e) {
		t.Fatal("measured HTTP/2 zero TTFB did not match")
	}
	elapsed, err := CompileFilter("elapsedMs == 0")
	if err != nil {
		t.Fatal(err)
	}
	e.LatencyUnknown = true
	if elapsed(e) {
		t.Fatal("HTTP/2 with no END_STREAM timing must not match zero latency")
	}
}
