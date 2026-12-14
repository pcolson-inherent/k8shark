package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestPolicySelectorsPreserveExpressions(t *testing.T) {
	var list ciliumPolicyList
	err := json.Unmarshal([]byte(`{"items":[{"specs":[{"endpointSelector":{"matchExpressions":[{"key":"tier","operator":"In","values":["api"]}]}},{"nodeSelector":{"matchLabels":{"zone":"a"},"matchExpressions":[{"key":"role","operator":"Exists"},{"key":"env","operator":"NotIn","values":["dev"]}]}}]}]}`), &list)
	if err != nil {
		t.Fatal(err)
	}
	specs := list.Items[0].Specs
	if got := renderSelector(*specs[0].EndpointSelector); got != "tier In (api)" {
		t.Fatal(got)
	}
	if got := renderSelector(*specs[1].NodeSelector); got != "env NotIn (dev),role,zone=a" {
		t.Fatal(got)
	}
	var k k8sNetworkPolicyList
	if err := json.Unmarshal([]byte(`{"items":[{"spec":{"podSelector":{"matchExpressions":[{"key":"tier","operator":"Exists"}]}}}]}`), &k); err != nil {
		t.Fatal(err)
	}
	if got := renderSelector(k.Items[0].Spec.PodSelector); got != "tier" {
		t.Fatal(got)
	}
	if got := renderSelector(policySelector{}); got != "all endpoints" {
		t.Fatal(got)
	}
}

func TestPolicyDecisionFilterMatchesCreditedReferences(t *testing.T) {
	a := api.PolicyRef{Kind: "NetworkPolicy", Namespace: "shop", Name: "a"}
	b := api.PolicyRef{Kind: "CiliumNetworkPolicy", Namespace: "shop", Name: "b"}
	for _, verdict := range []string{"FORWARDED", "DROPPED", "AUDIT"} {
		for _, refs := range [][]api.PolicyRef{{a, b}, {b, a}} {
			pv := &api.PolicyVerdict{Verdict: verdict}
			if verdict == "FORWARDED" {
				pv.AllowedBy = refs
			} else if verdict == "DROPPED" {
				pv.DeniedBy = refs
			} else {
				pv.AllowedBy = refs[:1]
				pv.DeniedBy = refs[1:]
			}
			for _, ref := range refs {
				pred, err := CompileFilter(`policy.decision == "` + policyCounterKey(ref) + `"`)
				if err != nil || !pred(&api.Entry{Policy: pv}) {
					t.Fatalf("%s %+v: %v", verdict, ref, err)
				}
			}
		}
	}
	pred, err := CompileFilter(`policy.decision == "implicit|(default deny)"`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pv   api.PolicyVerdict
		want bool
	}{
		{api.PolicyVerdict{Verdict: "DROPPED", DropReason: "POLICY_DENIED"}, true},
		{api.PolicyVerdict{Verdict: "DROPPED", DropReason: "POLICY_DENIED", DeniedBy: []api.PolicyRef{a}}, false},
		{api.PolicyVerdict{Verdict: "DROPPED", DropReason: "OTHER"}, false},
	} {
		if got := pred(&api.Entry{Policy: &tc.pv}); got != tc.want {
			t.Fatalf("%+v: %v", tc.pv, got)
		}
	}
}

func TestPolicyRowsAttributeKindlessOnlyWhenUnique(t *testing.T) {
	p := newPolicyStats(&resolver{client: &http.Client{}})
	p.invAt = time.Now()
	p.inv = []PolicyRow{{Kind: "NetworkPolicy", Namespace: "shop", Name: "web"}, {Kind: "CiliumNetworkPolicy", Namespace: "shop", Name: "web"}, {Kind: "NetworkPolicy", Namespace: "shop", Name: "unique"}}
	for _, name := range []string{"web", "unique"} {
		p.observe(&api.PolicyVerdict{Verdict: "FORWARDED", AllowedBy: []api.PolicyRef{{Namespace: "shop", Name: name}}}, time.Now())
	}
	p.observe(&api.PolicyVerdict{Verdict: "FORWARDED", AllowedBy: []api.PolicyRef{{Kind: "NetworkPolicy", Namespace: "shop", Name: "unique"}}}, time.Now())
	rows, err := p.rows(context.Background(), context.Background())
	if err != "" {
		t.Fatal(err)
	}
	for _, row := range rows {
		switch {
		case row.Key == "shop/web" && row.Kind == "":
			if row.Allowed != 1 {
				t.Fatal(row)
			}
		case row.Key == "shop/web":
			if row.Allowed != 0 {
				t.Fatal(row)
			}
		case row.Key == "shop/unique":
			if row.Allowed != 2 || !row.IncludesKindless {
				t.Fatal(row)
			}
		}
	}
	if len(rows) != 4 {
		t.Fatal(rows)
	}
	pred, e := CompileFilter(`policy.decision == "NetworkPolicy|shop/web"`)
	if e != nil {
		t.Fatal(e)
	}
	if pred(&api.Entry{Policy: &api.PolicyVerdict{Verdict: "FORWARDED", AllowedBy: []api.PolicyRef{{Kind: "CiliumNetworkPolicy", Namespace: "shop", Name: "web"}}}}) {
		t.Fatal("matched another kind")
	}
}

func TestPolicyDecisionObservedValues(t *testing.T) {
	a := api.PolicyRef{Kind: "NetworkPolicy", Namespace: "shop", Name: "a"}
	b := api.PolicyRef{Kind: "CiliumNetworkPolicy", Namespace: "shop", Name: "b"}
	f := newFacetIndex()
	entries := []*api.Entry{
		{Policy: &api.PolicyVerdict{Verdict: "FORWARDED", AllowedBy: []api.PolicyRef{a, b, a}}},
		{Policy: &api.PolicyVerdict{Verdict: "AUDIT", AllowedBy: []api.PolicyRef{b}, DeniedBy: []api.PolicyRef{a}}},
		{Policy: &api.PolicyVerdict{Verdict: "DROPPED", DropReason: "POLICY_DENIED"}},
		{},
	}
	for _, entry := range entries {
		f.observe(entry)
	}
	values, tracked := f.values("policy.decision", "", 10)
	if !tracked {
		t.Fatal("policy.decision is not tracked")
	}
	counts := make(map[string]int64)
	for _, value := range values {
		counts[value.Value] = value.Count
	}
	for key, want := range map[string]int64{policyCounterKey(a): 2, policyCounterKey(b): 2, "implicit|(default deny)": 1} {
		if counts[key] != want {
			t.Errorf("%q count = %d, want %d", key, counts[key], want)
		}
	}
	if len(counts) != 3 {
		t.Fatalf("unexpected values: %v", counts)
	}
	get := fieldGetter("policy.decision")
	if got := get(entries[0]); got != policyCounterKey(a) {
		t.Errorf("getter = %q", got)
	}
	if got := get(entries[2]); got != "implicit|(default deny)" {
		t.Errorf("implicit getter = %q", got)
	}
	if got := get(entries[3]); got != "" {
		t.Errorf("empty getter = %q", got)
	}
}
