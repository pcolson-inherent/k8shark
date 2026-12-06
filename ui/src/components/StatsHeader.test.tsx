import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { StatsHeader } from "./StatsHeader";
import { useCaptureSession } from "../useCaptureSession";

const base = { enabled: true, desiredWorkers: 0, readyWorkers: 0, defaultDuration: "15m", maxDuration: "1h", idleTimeout: "10m" };

function mockHub(session: object) {
  const fetchMock = vi.fn(async (url: string) => {
    const body = url.startsWith("/api/capture/session") ? session : [];
    return new Response(JSON.stringify(body), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function HeaderWithCapture() {
  const capture = useCaptureSession();
  return <StatsHeader stats={null} statsHistory={[]} connected capture={capture} />;
}

describe("StatsHeader capture session", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows an explicit off state on the trigger and starts from the popover", async () => {
    mockHub({ ...base, state: "stopped" });
    render(<HeaderWithCapture />);
    // The state lives on the popover trigger itself (L6), visible without
    // opening anything; the mutations are one click deeper.
    const trigger = await screen.findByRole("button", { name: "capture off" });
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(trigger);
    expect(trigger).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("button", { name: "start capture" })).toBeTruthy();
  });

  it("tells a running session when it will switch itself off", async () => {
    mockHub({ ...base, state: "running", desiredWorkers: 3, readyWorkers: 3, expiresAt: new Date(Date.now() + 600_000).toISOString() });
    render(<HeaderWithCapture />);
    const trigger = await screen.findByRole("button", { name: "running" });
    fireEvent.click(trigger);
    expect(await screen.findByText(/auto-off after 10m idle/)).toBeTruthy();
    expect(screen.getByRole("button", { name: /stop capture/ })).toBeTruthy();
  });

  it("confirms before stopping a running session, and stops on confirm", async () => {
    const fetchMock = mockHub({ ...base, state: "running", desiredWorkers: 2, readyWorkers: 2 });
    render(<HeaderWithCapture />);
    fireEvent.click(await screen.findByRole("button", { name: "running" }));

    fireEvent.click(screen.getByRole("button", { name: /stop capture/ }));
    expect(screen.getByRole("button", { name: "confirm stop" })).toBeTruthy();
    expect(fetchMock).not.toHaveBeenCalledWith("/api/capture/session/stop", expect.objectContaining({ method: "POST" }));

    // Cancelling puts the plain stop button back.
    fireEvent.click(screen.getByRole("button", { name: "cancel" }));
    expect(screen.getByRole("button", { name: /stop capture/ })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /stop capture/ }));
    fireEvent.click(screen.getByRole("button", { name: "confirm stop" }));
    expect(fetchMock).toHaveBeenCalledWith("/api/capture/session/stop", expect.objectContaining({ method: "POST" }));
  });

  it("closes the popover on an outside click", async () => {
    mockHub({ ...base, state: "stopped" });
    const { container } = render(<HeaderWithCapture />);
    const trigger = await screen.findByRole("button", { name: "capture off" });
    fireEvent.click(trigger);
    expect(screen.getByRole("button", { name: "start capture" })).toBeTruthy();
    fireEvent.mouseDown(container.querySelector(".brand")!);
    expect(screen.queryByRole("button", { name: "start capture" })).toBeNull();
  });
});