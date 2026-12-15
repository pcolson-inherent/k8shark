import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LOCALE_STORAGE_KEY } from "../i18n";
import { StatsHeader } from "./StatsHeader";
import { useCaptureSession, type CaptureSession } from "../useCaptureSession";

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

  it("does not style an unavailable session as active", async () => {
    mockHub({ ...base, state: "unavailable" });
    render(<HeaderWithCapture />);
    const trigger = await screen.findByRole("button", { name: /unavailable/i });
    expect(trigger).not.toHaveClass("active");
  });

  it("returns to continuous controls after the session endpoint becomes unavailable", async () => {
    vi.useFakeTimers();
    let reads = 0;
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url === "/api/capture/session") {
        reads++;
        return reads === 1 ? Response.json({ ...base, state: "running" }) : new Response(null, { status: 404 });
      }
      return Response.json([]);
    }));
    render(<HeaderWithCapture />);
    await act(async () => {});
    expect(screen.getByRole("button", { name: "running" })).toBeVisible();
    await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
    expect(screen.queryByRole("button", { name: "running" })).toBeNull();
    expect(screen.getByRole("button", { name: /pause capture/ })).toBeVisible();
    vi.useRealTimers();
  });

  it("switches the header to French and persists the choice", async () => {
    mockHub({ ...base, state: "stopped", target: { namespaces: ["app"], eligiblePods: 1 } });
    render(<HeaderWithCapture />);
    // The capture target and start controls live in the session popover.
    fireEvent.click(await screen.findByRole("button", { name: "capture off" }));

    expect(await screen.findByText("Target: app · 1 eligible pods")).toBeVisible();
    fireEvent.change(screen.getByRole("combobox", { name: "Language" }), { target: { value: "fr" } });

    expect(screen.getByRole("combobox", { name: "Langue" })).toHaveValue("fr");
    expect(screen.getByRole("combobox", { name: "durée de capture" })).toHaveValue("15m");
    expect(screen.getByRole("button", { name: "démarrer la capture" })).toBeVisible();
    expect(screen.getByText("Cible : app · 1 pod éligible")).toBeVisible();
    expect(screen.getByText("en direct")).toBeVisible();
    expect(screen.getByRole("button", { name: "capture arrêtée" })).toHaveAttribute("aria-expanded", "true");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("fr");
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

  it("resets the stop confirmation when the popover closes or the session changes state", () => {
    mockHub({});
    const start = vi.fn();
    const stop = vi.fn();
    const header = (state: CaptureSession["state"]) => (
      <StatsHeader stats={null} statsHistory={[]} connected
        capture={{ session: { ...base, state }, error: "", start, stop }} />
    );
    const { rerender } = render(header("running"));
    const trigger = screen.getByRole("button", { name: "running" });

    fireEvent.click(trigger);
    fireEvent.click(screen.getByRole("button", { name: /stop capture/ }));
    fireEvent.click(trigger);
    fireEvent.click(trigger);
    expect(screen.queryByRole("button", { name: "confirm stop" })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /stop capture/ }));
    rerender(header("stopping"));
    expect(screen.queryByRole("button", { name: "confirm stop" })).toBeNull();
    expect(screen.queryByRole("button", { name: "stop capture" })).toBeNull();
  });

  it("can request a new session while Kubernetes is still stopping the previous one", async () => {
    const fetchMock = mockHub({ ...base, state: "stopping" });
    render(<HeaderWithCapture />);
    fireEvent.click(await screen.findByRole("button", { name: "stopping" }));
    fireEvent.change(screen.getByRole("combobox", { name: "capture duration" }), { target: { value: "30m" } });
    fireEvent.click(screen.getByRole("button", { name: "restart capture" }));

    expect(fetchMock).toHaveBeenCalledWith("/api/capture/session/start", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ duration: "30m" }),
    }));
  });

  it("disables start when the hub omits the duration limit", async () => {
    mockHub({ ...base, state: "stopped", maxDuration: undefined });
    render(<HeaderWithCapture />);
    fireEvent.click(await screen.findByRole("button", { name: "capture off" }));
    expect(screen.getByRole("button", { name: "start capture" })).toBeDisabled();
  });

  it("limits and deduplicates durations when the maximum changes", () => {
    mockHub({});
    const start = vi.fn();
    const header = (maxDuration: string) => <StatsHeader stats={null} statsHistory={[]} connected
      capture={{ session: { ...base, defaultDuration: "5m", maxDuration, state: "stopped" }, error: "", start, stop: vi.fn() }} />;
    const { rerender } = render(header("1h"));
    fireEvent.click(screen.getByRole("button", { name: "capture off" }));
    const select = screen.getByRole("combobox", { name: "capture duration" });
    expect(Array.from(select.querySelectorAll("option"), (option) => option.value)).toEqual(["5m", "30m", "1h"]);
    fireEvent.change(select, { target: { value: "30m" } });
    rerender(header("30m0s"));
    expect(Array.from(select.querySelectorAll("option"), (option) => option.value)).toEqual(["5m", "30m"]);
    rerender(header("10m"));
    expect(Array.from(select.querySelectorAll("option"), (option) => option.value)).toEqual(["5m", "10m"]);
    expect(select).toHaveValue("5m");
    fireEvent.click(screen.getByRole("button", { name: "start capture" }));
    expect(start).toHaveBeenCalledWith("5m");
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

  it("closes on Escape without letting the key reach App's shortcuts, and returns focus to the trigger", async () => {
    mockHub({ ...base, state: "stopped" });
    render(<HeaderWithCapture />);
    const trigger = await screen.findByRole("button", { name: "capture off" });
    expect(trigger).toHaveAttribute("aria-haspopup", "dialog");
    fireEvent.click(trigger);
    const pop = screen.getByRole("dialog", { name: "capture session" });
    expect(trigger).toHaveAttribute("aria-controls", pop.id);

    // Focus inside the popover, as a keyboard user would have it.
    const start = screen.getByRole("button", { name: "start capture" });
    start.focus();
    // App's window listener closes the detail panel on Escape unless an inner
    // handler already consumed it (defaultPrevented).
    let prevented: boolean | undefined;
    const onWindowKey = (ev: KeyboardEvent) => { prevented = ev.defaultPrevented; };
    window.addEventListener("keydown", onWindowKey);
    try {
      fireEvent.keyDown(start, { key: "Escape" });
    } finally {
      window.removeEventListener("keydown", onWindowKey);
    }

    expect(prevented).toBe(true);
    expect(screen.queryByRole("dialog", { name: "capture session" })).toBeNull();
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    expect(trigger).toHaveFocus();
  });
});

describe("StatsHeader capture countdown", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  // A static capture object (no polling hook) keeps the fake clock in charge.
  function renderRunning(expiresInMs: number) {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
    const session: CaptureSession = {
      ...base, state: "running", desiredWorkers: 1, readyWorkers: 1,
      expiresAt: new Date(Date.now() + expiresInMs).toISOString(),
    } as CaptureSession;
    const capture = { session, error: "", start: vi.fn(), stop: vi.fn() } as unknown as ReturnType<typeof useCaptureSession>;
    return render(<StatsHeader stats={null} statsHistory={[]} connected capture={capture} />);
  }

  it("ticks down every second while the popover is open", () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    renderRunning(65_000);
    fireEvent.click(screen.getByRole("button", { name: "running" }));
    expect(screen.getByText(/1m 5s left/)).toBeTruthy();

    act(() => { vi.advanceTimersByTime(3_000); });
    expect(screen.getByText(/1m 2s left/)).toBeTruthy();
  });

  it("only runs the countdown interval while the popover is open", () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    renderRunning(65_000);
    const closed = vi.getTimerCount();

    const trigger = screen.getByRole("button", { name: "running" });
    fireEvent.click(trigger);
    expect(vi.getTimerCount()).toBe(closed + 1);

    fireEvent.click(trigger);
    expect(vi.getTimerCount()).toBe(closed);
  });
});

describe("StatsHeader worker capture", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  function setup() {
    vi.useFakeTimers();
    const polls: Array<(response: Response) => void> = [];
    let completePost!: (response: Response) => void;
    let rejectPost!: (error: Error) => void;
    const fetchMock = vi.fn((url: string) => new Promise<Response>((resolve, reject) => {
      if (url === "/api/workers/capture") {
        completePost = resolve;
        rejectPost = reject;
      } else {
        expect(url).toBe("/api/workers");
        polls.push(resolve);
      }
    }));
    vi.stubGlobal("fetch", fetchMock);
    render(<StatsHeader stats={null} statsHistory={[]} connected
      capture={{ session: null, error: "", start: vi.fn(), stop: vi.fn() }} />);

    const observe = (index: number, paused: boolean[]) => act(async () => {
      polls[index](new Response(JSON.stringify(paused.map((capturePaused, node) => ({
        node: String(node), connected: true, capturePaused,
      })))));
    });
    const pause = () => fireEvent.click(screen.getByRole("button", { name: /pause capture/ }));
    const tick = () => act(() => vi.advanceTimersByTime(5_000));
    const reply = (sent: number, status = 200) => act(async () => {
      completePost(new Response(JSON.stringify({ sent }), { status }));
    });
    return { polls, observe, pause, tick, reply, reject: () => act(async () => rejectPost(new Error("offline"))) };
  }

  it("shows delivery and confirmation separately and bounds the confirmation wait", async () => {
    const { observe, pause, tick, reply } = setup();
    await observe(0, [false, false]);
    pause();
    expect(screen.getByText("Sending capture command…")).toBeVisible();
    expect(screen.getByRole("button", { name: /pause capture/ })).toBeDisabled();

    await reply(2);
    await observe(1, [true, false]);
    expect(screen.getByText("Waiting for workers to confirm…")).toBeVisible();
    expect(screen.queryByRole("button", { name: /resume capture/ })).toBeNull();

    await act(async () => { vi.advanceTimersByTime(20_000); });
    expect(screen.getByText("Workers did not confirm the capture change in time.")).toBeVisible();
    expect(screen.getByRole("button", { name: /pause capture/ })).toBeEnabled();

    pause();
    await reply(2);
    await observe(6, [false, false]);
    tick();
    await observe(7, [true, true]);
    expect(screen.getByText("Workers confirmed capture is paused.")).toBeVisible();
    expect(screen.getByRole("button", { name: /resume capture/ })).toBeEnabled();
  });

  it.each([
    { sent: 1, status: 200, message: "Command queued for 1 of 2 workers." },
    { sent: 0, status: 200, message: "The hub queued the command for zero workers." },
    { sent: 0, status: 403, message: "Capture command failed (HTTP 403)." },
    { sent: 0, status: 0, message: "Capture command failed." },
  ])("reports $message and refreshes the worker state", async ({ sent, status, message }) => {
    const hub = setup();
    await hub.observe(0, [false, false]);
    hub.pause();
    if (status === 0) await hub.reject();
    else await hub.reply(sent, status);

    expect(screen.getByText(message)).toBeVisible();
    expect(screen.getByRole("button", { name: /pause capture/ })).toBeEnabled();
    expect(hub.polls).toHaveLength(2);
    await hub.observe(1, [true, true]);
    expect(screen.getByRole("button", { name: /resume capture/ })).toBeEnabled();
  });

  it("allows another command when the capture request times out", async () => {
    const { observe, pause, polls } = setup();
    await observe(0, [false]);
    pause();

    await act(async () => { vi.advanceTimersByTime(20_000); });
    expect(screen.getByText("The capture request timed out. Its outcome is unknown.")).toBeVisible();
    expect(screen.getByRole("button", { name: /pause capture/ })).toBeEnabled();

    await observe(polls.length - 1, [true]);
    expect(screen.getByText("Workers confirmed capture is paused.")).toBeVisible();
    expect(screen.getByRole("button", { name: /resume capture/ })).toBeEnabled();
  });

  it("keeps the newest observation across stale and failed responses and follows another viewer", async () => {
    const { polls, observe, pause, tick, reply } = setup();
    await observe(0, [false]);
    pause();
    await reply(1);
    tick();
    await observe(2, [true]);
    expect(screen.getByText("Workers confirmed capture is paused.")).toBeVisible();
    await observe(1, [false]);
    expect(screen.getByRole("button", { name: /resume capture/ })).toBeEnabled();

    tick();
    tick();
    await observe(4, [false]);
    expect(screen.getByRole("button", { name: /pause capture/ })).toBeEnabled();
    expect(screen.queryByText("Workers confirmed capture is paused.")).toBeNull();
    await act(async () => { polls[3](new Response(null, { status: 503 })); });
    expect(screen.getByRole("button", { name: /pause capture/ })).toBeEnabled();
  });
});
