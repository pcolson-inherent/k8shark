package hub

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	coverageRetention      = 30 * time.Minute
	coverageFreshness      = 30 * time.Second // production worker heartbeats are normally 10s apart
	coverageRelayInterval  = 10 * time.Second
	coverageWorkerCap      = 128
	coverageSampleCap      = 180
	coverageReplySeriesCap = 16
	coverageReplyPointCap  = 60
)

type coverageState string

const (
	coverageActive       coverageState = "reported_active"
	coverageDegraded     coverageState = "degraded"
	coverageInactive     coverageState = "not_reported_active"
	coveragePaused       coverageState = "paused"
	coverageDisconnected coverageState = "disconnected"
	coverageNoTelemetry  coverageState = "no_telemetry"
	coverageStale        coverageState = "stale"
	coverageDisabled     coverageState = "disabled"
	coverageUnavailable  coverageState = "unavailable"
)

const (
	coverageWorker = "worker"
	coverageHubble = "hubble"

	coverageConnection = "worker_connection"
	coverageHeartbeat  = "worker_heartbeat"
	coverageRelay      = "hubble_status"
)

type coverageCounters struct {
	RingDrops          uint64 `json:"ringDrops,omitempty"`
	TCPLossEvents      uint64 `json:"tcpLossEvents,omitempty"`
	FlowsEvicted       uint64 `json:"flowsEvicted,omitempty"`
	TLSLagDrops        uint64 `json:"tlsLagDrops,omitempty"`
	TLSBudgetDrops     uint64 `json:"tlsBudgetDrops,omitempty"`
	SinkDropped        uint64 `json:"sinkDropped,omitempty"`
	PendingBudgetDrops uint64 `json:"pendingBudgetDrops,omitempty"`
	QueueBudgetDrops   uint64 `json:"queueBudgetDrops,omitempty"`
	RelayRejected      uint64 `json:"relayRejected,omitempty"`
}

func coverageDelta(before, after coverageCounters) (coverageCounters, bool) {
	if after.RingDrops < before.RingDrops || after.TCPLossEvents < before.TCPLossEvents ||
		after.FlowsEvicted < before.FlowsEvicted || after.TLSLagDrops < before.TLSLagDrops ||
		after.TLSBudgetDrops < before.TLSBudgetDrops || after.SinkDropped < before.SinkDropped ||
		after.PendingBudgetDrops < before.PendingBudgetDrops || after.QueueBudgetDrops < before.QueueBudgetDrops ||
		after.RelayRejected < before.RelayRejected {
		return coverageCounters{}, false
	}
	return coverageCounters{
		RingDrops:          after.RingDrops - before.RingDrops,
		TCPLossEvents:      after.TCPLossEvents - before.TCPLossEvents,
		FlowsEvicted:       after.FlowsEvicted - before.FlowsEvicted,
		TLSLagDrops:        after.TLSLagDrops - before.TLSLagDrops,
		TLSBudgetDrops:     after.TLSBudgetDrops - before.TLSBudgetDrops,
		SinkDropped:        after.SinkDropped - before.SinkDropped,
		PendingBudgetDrops: after.PendingBudgetDrops - before.PendingBudgetDrops,
		QueueBudgetDrops:   after.QueueBudgetDrops - before.QueueBudgetDrops,
		RelayRejected:      after.RelayRejected - before.RelayRejected,
	}, true
}

type coveragePoint struct {
	At           time.Time         `json:"at"`
	Basis        string            `json:"basis"`
	State        coverageState     `json:"state"`
	AFPacket     coverageState     `json:"afPacket,omitempty"`
	EBPFTLS      coverageState     `json:"ebpfTls,omitempty"`
	DeltaSince   *time.Time        `json:"deltaSince,omitempty"`
	Loss         *coverageCounters `json:"loss,omitempty"`
	CounterReset bool              `json:"counterReset,omitempty"`
}

type coverageReading struct {
	at          time.Time
	counters    coverageCounters
	ringPackets uint64
	stream      time.Time // only Hubble has an explicit generation; worker hello breaks the baseline
}

type coverageSeries struct {
	points   [coverageSampleCap]coveragePoint
	n, next  int
	baseline coverageReading
}

func (s *coverageSeries) at(i int) coveragePoint {
	return s.points[(s.next-s.n+i+coverageSampleCap)%coverageSampleCap]
}

func (s *coverageSeries) prune(cutoff time.Time) {
	for s.n > 0 && s.at(0).At.Before(cutoff) {
		s.points[(s.next-s.n+coverageSampleCap)%coverageSampleCap] = coveragePoint{}
		s.n--
	}
	if s.n == 0 {
		s.baseline = coverageReading{}
	}
}

func (s *coverageSeries) record(p coveragePoint, reading coverageReading) {
	if s.n > 0 && p.State == coverageActive && !s.baseline.at.IsZero() {
		prev := s.at(s.n - 1)
		if !p.At.Before(prev.At) && p.At.Sub(prev.At) <= coverageFreshness &&
			p.AFPacket == prev.AFPacket && p.EBPFTLS == prev.EBPFTLS &&
			reading.stream.Equal(s.baseline.stream) {
			delta, ok := coverageDelta(s.baseline.counters, reading.counters)
			if !ok || reading.ringPackets < s.baseline.ringPackets {
				p.CounterReset = true
			} else {
				since := s.baseline.at
				p.DeltaSince = &since
				if delta != (coverageCounters{}) {
					p.State = coverageDegraded
					p.Loss = &delta
				}
			}
		}
	}
	s.baseline = reading
	s.points[s.next] = p
	s.next = (s.next + 1) % coverageSampleCap
	s.n = min(s.n+1, coverageSampleCap)
}

type observationHistory struct {
	mu               sync.Mutex
	workers          map[string]*coverageSeries
	hubble           *coverageSeries
	workerEvictedAt  time.Time
	hubbleConfigured bool // immutable after New
}

func (h *observationHistory) recordWorker(node string, p coveragePoint, reading coverageReading) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.workers[node]
	cutoff := p.At.Add(-coverageRetention)
	if s == nil {
		if h.workers == nil {
			h.workers = make(map[string]*coverageSeries)
		}
		if len(h.workers) == coverageWorkerCap {
			var oldestNode string
			var oldest time.Time
			for node, series := range h.workers {
				at := series.at(series.n - 1).At
				if oldestNode == "" || at.Before(oldest) || at.Equal(oldest) && node < oldestNode {
					oldestNode, oldest = node, at
				}
			}
			delete(h.workers, oldestNode)
			if !oldest.Before(cutoff) {
				h.workerEvictedAt = p.At
			}
		}
		s = new(coverageSeries)
		h.workers[node] = s
	}
	s.prune(cutoff)
	s.record(p, reading)
}

func (h *observationHistory) workerConnection(node string, at time.Time, state coverageState) {
	h.recordWorker(node, coveragePoint{At: at, Basis: coverageConnection, State: state}, coverageReading{})
}

func (h *observationHistory) workerHeartbeat(node string, at time.Time, ws *api.WorkerStats) {
	p := coveragePoint{At: at, Basis: coverageHeartbeat, State: coverageInactive,
		AFPacket: coverageInactive, EBPFTLS: coverageInactive}
	if ws.CaptureLive {
		p.AFPacket = coverageActive
	}
	if ws.CaptureTLS {
		p.EBPFTLS = coverageActive
	}
	var reading coverageReading
	switch {
	case ws.CapturePaused:
		p.State = coveragePaused
	case ws.CaptureLive || ws.CaptureTLS:
		p.State = coverageActive
		reading = coverageReading{
			at:          at,
			ringPackets: ws.RingPackets,
			counters: coverageCounters{
				RingDrops: ws.RingDrops, TCPLossEvents: ws.TCPLossEvents, FlowsEvicted: ws.FlowsEvicted,
				TLSLagDrops: ws.TLSLagDrops, TLSBudgetDrops: ws.TLSBudgetDrops, SinkDropped: ws.Dropped,
				PendingBudgetDrops: ws.PendingBudgetDrops, QueueBudgetDrops: ws.QueueBudgetDrops,
			},
		}
	}
	h.recordWorker(node, p, reading)
}

func (h *observationHistory) sampleHubble(at time.Time, st hubbleStatus) {
	p := coveragePoint{At: at, Basis: coverageRelay}
	var reading coverageReading
	switch {
	case !st.Enabled && !h.hubbleConfigured:
		p.State = coverageDisabled
	case !st.Enabled:
		p.State = coverageUnavailable // configured, but client setup failed
	case !st.Streaming:
		p.State = coveragePaused // viewer gate, not a transport observation
	case !st.Connected:
		p.State = coverageDisconnected
	case st.ConnectedSince == nil:
		p.State = coverageNoTelemetry
	default:
		p.State = coverageActive
		reading = coverageReading{
			at: at, stream: *st.ConnectedSince,
			counters: coverageCounters{RelayRejected: uint64(max(0, st.Rejected))},
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	cutoff := at.Add(-coverageRetention)
	for node, s := range h.workers {
		s.prune(cutoff)
		if s.n == 0 {
			delete(h.workers, node)
		}
	}
	if h.hubble == nil {
		h.hubble = new(coverageSeries)
	}
	h.hubble.prune(cutoff)
	h.hubble.record(p, reading)
}

func (s *Server) coverageLoop(ctx context.Context) {
	t := time.NewTicker(coverageRelayInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.coverage.sampleHubble(time.Now(), s.hubble.status())
		}
	}
}

type coverageQuery struct {
	queryWindow
	node, source string
	limit        int
}

type coverageLatest struct {
	State      coverageState `json:"state"`
	ObservedAt *time.Time    `json:"observedAt,omitempty"`
}

type coverageSeriesReport struct {
	Source         string          `json:"source"`
	Node           string          `json:"node,omitempty"`
	OldestRetained *time.Time      `json:"oldestRetained,omitempty"`
	Latest         coverageLatest  `json:"latest"`
	Samples        []coveragePoint `json:"samples"`
	MoreSamples    bool            `json:"moreSamples,omitempty"`
}

type coverageReport struct {
	Window             queryWindow            `json:"window"`
	RetentionCutoff    time.Time              `json:"retentionCutoff"`
	WorkerSeriesCapped bool                   `json:"workerSeriesCapped,omitempty"`
	MoreSeries         bool                   `json:"moreSeries,omitempty"`
	Series             []coverageSeriesReport `json:"series"`
}

func (s *coverageSeries) report(source, node string, cutoff time.Time, q coverageQuery) coverageSeriesReport {
	out := coverageSeriesReport{Source: source, Node: node, Latest: coverageLatest{State: coverageUnavailable},
		Samples: []coveragePoint{}}
	if s == nil {
		return out
	}
	var oldest time.Time
	for i := s.n - 1; i >= 0; i-- {
		p := s.at(i)
		if p.At.Before(cutoff) {
			break
		}
		if !p.At.Before(q.Until) {
			continue
		}
		if out.Latest.ObservedAt == nil {
			at := p.At
			out.Latest = coverageLatest{State: p.State, ObservedAt: &at}
			if p.Basis != coverageConnection && q.Until.Sub(p.At) > coverageFreshness {
				out.Latest.State = coverageStale
			}
		}
		oldest = p.At
		if q.contains(p.At) {
			if len(out.Samples) < q.limit {
				out.Samples = append(out.Samples, p)
			} else {
				out.MoreSamples = true
			}
		}
	}
	if !oldest.IsZero() {
		out.OldestRetained = &oldest
	}
	slices.Reverse(out.Samples)
	return out
}

func (h *observationHistory) report(q coverageQuery, now time.Time) coverageReport {
	h.mu.Lock()
	defer h.mu.Unlock()
	cutoff := now.Add(-coverageRetention)
	out := coverageReport{Window: q.queryWindow, RetentionCutoff: cutoff, Series: []coverageSeriesReport{}}
	if q.node == "" && q.source != coverageWorker {
		out.Series = append(out.Series, h.hubble.report(coverageHubble, "", cutoff, q))
	}
	if q.source == coverageHubble {
		return out
	}
	out.WorkerSeriesCapped = !h.workerEvictedAt.IsZero() && !h.workerEvictedAt.Before(cutoff)
	if q.node != "" {
		out.Series = append(out.Series, h.workers[q.node].report(coverageWorker, q.node, cutoff, q))
		return out
	}
	for _, node := range sortedKeys(h.workers) {
		r := h.workers[node].report(coverageWorker, node, cutoff, q)
		if r.Latest.ObservedAt == nil {
			continue
		}
		if len(out.Series) == coverageReplySeriesCap {
			out.MoreSeries = true
			break
		}
		out.Series = append(out.Series, r)
	}
	return out
}
