import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PoliciesView } from "./PoliciesView";
import { EntryDetail } from "./EntryDetail";
import type { Entry } from "../types";

const policies = {
  hubble: { enabled: true, relay: "hubble-relay:80", connected: true, streaming: true, flows: 7 },
  policies: [
    { kind: "CiliumNetworkPolicy", namespace: "shop", name: "allow-frontend", key: "shop/allow-frontend", selector: "app=api",
      ingressRules: 1, egressRules: 0, ingressDenyRules: 0, egressDenyRules: 0, inInventory: true, allowed: 5, denied: 0, audit: 0,
      lastSeen: new Date().toISOString() },
    { kind: "implicit", name: "(default deny)", key: "(default deny)", ingressRules: 0, egressRules: 0, ingressDenyRules: 0,
      egressDenyRules: 0, inInventory: false, allowed: 0, denied: 2, audit: 0 },
    { kind: "CiliumClusterwideNetworkPolicy", name: "legacy", key: "legacy", ingressRules: 2, egressRules: 0, ingressDenyRules: 0,
      egressDenyRules: 0, inInventory: true, allowed: 0, denied: 0, audit: 0 },
  ],
};

describe("PoliciesView", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists policies with live counts and pivots to their flows", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(policies), { status: 200 })));
    const onApply = vi.fn();
    render(<PoliciesView onApply={onApply} />);
    expect(await screen.findByText("shop/allow-frontend")).toBeTruthy();
    expect(screen.getByText(/hubble live/)).toBeTruthy();

    await userEvent.click(screen.getByText("shop/allow-frontend"));
    expect(onApply).toHaveBeenCalledWith('protocol == cilium and (policy.decision == "CiliumNetworkPolicy|shop/allow-frontend")');

    const implicit = screen.getByText("(default deny)").closest("tr")!;
    await userEvent.click(implicit);
    expect(onApply).toHaveBeenLastCalledWith('protocol == cilium and (policy.decision == "implicit|(default deny)")');
    implicit.focus();
    await userEvent.keyboard("{Enter}");
    expect(onApply).toHaveBeenLastCalledWith('protocol == cilium and (policy.decision == "implicit|(default deny)")');

    await userEvent.click(screen.getByRole("button", { name: "unused" }));
    expect(screen.getByText("legacy")).toBeTruthy();
    expect(screen.queryByText("shop/allow-frontend")).toBeNull();
  });

  it("distinguishes kinds and includes uniquely attributed legacy references", async () => {
    const base = policies.policies[0];
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ ...policies, policies: [
      { ...base, kind: "NetworkPolicy", key: "shop/web", includesKindless: true },
      { ...base, kind: "CiliumNetworkPolicy", key: "shop/web" },
      { ...base, kind: "", key: "shop/web", inInventory: false },
    ] })));
    const onApply = vi.fn();
    render(<PoliciesView onApply={onApply} />);
    const rows = await screen.findAllByText("shop/web");
    await userEvent.click(rows[0]);
    expect(onApply).toHaveBeenLastCalledWith('protocol == cilium and (policy.decision == "NetworkPolicy|shop/web" or policy.decision == "|shop/web")');
    await userEvent.click(rows[1]);
    expect(onApply).toHaveBeenLastCalledWith('protocol == cilium and (policy.decision == "CiliumNetworkPolicy|shop/web")');
    await userEvent.click(rows[2]);
    expect(onApply).toHaveBeenLastCalledWith('protocol == cilium and (policy.decision == "|shop/web")');
  });

  it("reports a request failure and recovers on retry", async () => {
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce(new Response("inventory request unavailable", { status: 503 }))
      .mockResolvedValueOnce(Response.json(policies)));
    render(<PoliciesView onApply={vi.fn()} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("inventory request unavailable");
    expect(screen.queryByText("Loading policies…")).not.toBeInTheDocument();
    expect(screen.queryByText("0 policies")).not.toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("shop/allow-frontend")).toBeVisible();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows only the explained empty state, without a header-only table, while loading or empty", async () => {
    let answer!: (response: Response) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>((resolve) => { answer = resolve; })));
    render(<PoliciesView onApply={vi.fn()} />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading policies…");
    expect(screen.queryByRole("table")).not.toBeInTheDocument();

    answer(Response.json({ ...policies, policies: [] }));
    expect(await screen.findByText("No matching policies")).toBeVisible();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });
});

describe("EntryDetail cilium verdict", () => {
  it("shows the verdict and the deciding policy", async () => {
    const e: Entry = {
      id: "c1", protocol: "cilium", timestamp: "2026-01-01T00:00:00Z", elapsedMs: 0, node: "node-a",
      src: { ip: "10.0.0.1", port: 40000, name: "frontend-7d9", namespace: "shop" },
      dst: { ip: "10.0.0.2", port: 8080, name: "api-5c4", namespace: "shop" },
      request: { summary: "TCP shop/frontend-7d9:40000 → shop/api-5c4:8080 (egress)" },
      response: { summary: "DROPPED: POLICY_DENIED by shop/deny-api" },
      status: "error", statusCode: 0,
      policy: { verdict: "DROPPED", direction: "egress", event: "drop", dropReason: "POLICY_DENIED",
        deniedBy: [{ kind: "CiliumNetworkPolicy", namespace: "shop", name: "deny-api" }] },
    };
    const onApply = vi.fn();
    render(<EntryDetail entry={e} onClose={() => {}} onApply={onApply} />);
    expect(screen.getByText("POLICY_DENIED")).toBeTruthy();
    expect(screen.getByText("shop/deny-api")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "flows" }));
    expect(onApply).toHaveBeenCalledWith('policy.decision == "CiliumNetworkPolicy|shop/deny-api"');
  });
});
