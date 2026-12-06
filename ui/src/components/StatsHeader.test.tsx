import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LOCALE_STORAGE_KEY } from "../i18n";
import { StatsHeader } from "./StatsHeader";
import { useCaptureSession } from "../useCaptureSession";

const base = { enabled: true, desiredWorkers: 0, readyWorkers: 0, defaultDuration: "15m", maxDuration: "1h", idleTimeout: "10m" };

function mockHub(session: object) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const body = url.startsWith("/api/capture/session") ? session : [];
    return new Response(JSON.stringify(body), { status: 200 });
  }));
}

function HeaderWithCapture() {
  const capture = useCaptureSession();
  return <StatsHeader stats={null} statsHistory={[]} connected capture={capture} />;
}

describe("StatsHeader capture session", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows an explicit off state when no worker is scheduled", async () => {
    mockHub({ ...base, state: "stopped" });
    render(<HeaderWithCapture />);
    expect(await screen.findByText("capture off")).toBeTruthy();
    expect(screen.getByRole("button", { name: "start capture" })).toBeTruthy();
  });

  it("switches the header to French and persists the choice", async () => {
    mockHub({ ...base, state: "stopped", target: { namespaces: ["app"], eligiblePods: 1 } });
    render(<HeaderWithCapture />);

    expect(await screen.findByText("Target: app · 1 eligible pods")).toBeVisible();
    fireEvent.change(screen.getByRole("combobox", { name: "Language" }), { target: { value: "fr" } });

    expect(screen.getByRole("combobox", { name: "Langue" })).toHaveValue("fr");
    expect(screen.getByRole("combobox", { name: "durée de capture" })).toHaveValue("15m");
    expect(screen.getByRole("button", { name: "démarrer la capture" })).toBeVisible();
    expect(screen.getByText("Cible : app · 1 pod éligible")).toBeVisible();
    expect(screen.getByText("en direct")).toBeVisible();
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("fr");
  });

  it("tells a running session when it will switch itself off", async () => {
    mockHub({ ...base, state: "running", desiredWorkers: 3, readyWorkers: 3, expiresAt: new Date(Date.now() + 600_000).toISOString() });
    render(<HeaderWithCapture />);
    expect(await screen.findByText(/auto-off after 10m idle/)).toBeTruthy();
    expect(screen.getByRole("button", { name: /stop capture/ })).toBeTruthy();
  });
});
