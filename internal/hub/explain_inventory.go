package hub

import (
	"context"
	"fmt"
	"net/url"
	"time"
)

type explainServiceState struct {
	CheckedAt time.Time `json:"checkedAt"`
	Status    string    `json:"status"`
	Detail    string    `json:"detail"`
}

func (r *resolver) explainService(ctx context.Context, ns, name string) explainServiceState {
	state := explainServiceState{time.Now(), "unknown", "Current Service or EndpointSlice inventory unavailable."}
	if r == nil || !r.enabled() {
		return state
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var service struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
		Spec struct {
			Type string `json:"type"`
		} `json:"spec"`
	}
	if _, err := r.getJSON(ctx, "/api/v1/namespaces/"+ns+"/services/"+name, "", &service); err != nil {
		return state
	}
	if service.Spec.Type == "ExternalName" {
		state.Detail = "ExternalName Service uses DNS. EndpointSlice readiness is unknown."
		return state
	}
	var slices struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []struct {
			Metadata struct {
				Deletion *time.Time `json:"deletionTimestamp"`
				Owners   []struct {
					Kind string `json:"kind"`
					UID  string `json:"uid"`
				} `json:"ownerReferences"`
			} `json:"metadata"`
			Endpoints []struct {
				Addresses  []string `json:"addresses"`
				Conditions struct {
					Ready       *bool `json:"ready"`
					Terminating *bool `json:"terminating"`
				} `json:"conditions"`
			} `json:"endpoints"`
		} `json:"items"`
	}
	params := url.Values{"labelSelector": {"kubernetes.io/service-name=" + name}, "limit": {"100"}}
	path := "/apis/discovery.k8s.io/v1/namespaces/" + ns + "/endpointslices?" + params.Encode()
	if _, err := r.getJSON(ctx, path, "", &slices); err != nil || slices.Metadata.Continue != "" {
		return state
	}
	for _, slice := range slices.Items {
		for _, owner := range slice.Metadata.Owners {
			if owner.Kind == "Service" && owner.UID != service.Metadata.UID {
				state.Detail = "EndpointSlice ownership does not match the current Service. Backend readiness is unknown."
				return state
			}
		}
	}
	state.CheckedAt = time.Now()
	state.Status, state.Detail = "no_ready_backend", "Current EndpointSlices show no ready backend. Historical backend readiness is unknown."
	for _, slice := range slices.Items {
		if slice.Metadata.Deletion != nil {
			continue
		}
		for _, ep := range slice.Endpoints {
			c := ep.Conditions
			if len(ep.Addresses) > 0 && (c.Ready == nil || *c.Ready) && (c.Terminating == nil || !*c.Terminating) {
				state.Status = "ready_backends"
				state.Detail = "Current EndpointSlices advertise eligible backends. Historical readiness and the backend traversed are unknown."
				return state
			}
		}
	}
	return state
}

func (s *Server) explainCoverage(ctx context.Context, res *connectionExplanation, ns, pod string) {
	h := s.hubble.status()
	if !h.Enabled || !h.Connected || !h.Streaming || h.ConnectedSince == nil || h.ConnectedSince.After(res.Window.Since) {
		res.Missing = append(res.Missing, "Hubble verdict coverage for the full window is unknown.")
	}
	nodes := make(map[string]bool)
	for _, e := range res.Observed {
		if e.Node != "" && e.Kind != "cilium" && e.Kind != "policy_denied" && !nodes[e.Node] {
			nodes[e.Node] = true
			s.explainWorkerCoverage(res, e.Node, "capture node in retained evidence")
		}
	}
	r := s.resolver
	if r != nil && r.enabled() {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		var current struct {
			Spec struct {
				NodeName string `json:"nodeName"`
			} `json:"spec"`
		}
		_, err := r.getJSON(ctx, "/api/v1/namespaces/"+ns+"/pods/"+pod, "", &current)
		if err == nil && current.Spec.NodeName != "" && !nodes[current.Spec.NodeName] {
			s.explainWorkerCoverage(res, current.Spec.NodeName, "current source pod node")
		}
	}
	res.Missing = append(res.Missing, "Historical source placement and continuous worker capture are unknown.")
}

func (s *Server) explainWorkerCoverage(res *connectionExplanation, node, basis string) {
	s.wmu.Lock()
	worker := s.workers[node]
	var info workerInfo
	if worker != nil {
		info = worker.snapshot()
	}
	s.wmu.Unlock()
	switch {
	case worker == nil || !info.Connected || !info.CaptureLive || info.CapturePaused || info.ConnectedAt.After(res.Window.Since) || info.LastSeen.Before(res.Window.Until):
		res.Missing = append(res.Missing, fmt.Sprintf("Worker evidence may be missing on %s (%s).", node, basis))
	case info.RingDrops > 0 || info.Dropped > 0 || info.TCPLossEvents > 0 || info.FlowsEvicted > 0 || info.PendingBudgetDrops > 0 || info.QueueBudgetDrops > 0:
		res.Missing = append(res.Missing, fmt.Sprintf("Worker on %s reports cumulative capture loss. Loss during this window is unknown.", node))
	}
}
