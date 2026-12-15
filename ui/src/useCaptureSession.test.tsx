// @vitest-environment jsdom
import { act } from "react-dom/test-utils";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import { useCaptureSession } from "./useCaptureSession";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("polls a settled session every 5s and a transition every 2s", async () => {
  vi.useFakeTimers();
  let state = "starting";
  const request = vi.fn(() => Promise.resolve(Response.json({ enabled: true, state })));
  vi.stubGlobal("fetch", request);
  function Harness() {
    useCaptureSession();
    return null;
  }
  const root = createRoot(document.createElement("div"));
  await act(async () => root.render(<Harness />));
  const polls = async (ms: number) => {
    const before = request.mock.calls.length;
    for (let t = 0; t < ms; t += 1000) await act(() => vi.advanceTimersByTimeAsync(1000));
    return request.mock.calls.length - before;
  };

  expect(await polls(10_000)).toBe(5);
  state = "running";
  await polls(2_000); // the poll that observes it
  expect(await polls(10_000)).toBe(2);

  act(() => root.unmount());
});

it("reports unavailable on a failed read and recovers on the next poll", async () => {
  vi.useFakeTimers();
  let status = 200;
  const request = vi.fn(() => Promise.resolve(Response.json(
    { enabled: true, state: status === 200 ? "running" : "stopped", error: "forbidden" }, { status },
  )));
  vi.stubGlobal("fetch", request);
  let state = "";
  function Harness() {
    state = useCaptureSession().session?.state ?? "";
    return null;
  }
  const root = createRoot(document.createElement("div"));
  await act(async () => root.render(<Harness />));
  expect(state).toBe("running");
  status = 503;
  await act(() => vi.advanceTimersByTimeAsync(5000));
  expect(state).toBe("unavailable");
  status = 200;
  await act(() => vi.advanceTimersByTimeAsync(2000));
  expect(state).toBe("running");
  act(() => root.unmount());
});
it.each(["start", "stop"] as const)("ignores an older poll after %s", async (action) => {
  vi.useFakeTimers();
  const pending: Array<(response: Response) => void> = [];
  const fetchMock = vi.fn(() => new Promise<Response>((resolve) => pending.push(resolve)));
  vi.stubGlobal("fetch", fetchMock);
  let capture!: ReturnType<typeof useCaptureSession>;
  function Harness() { capture = useCaptureSession(); return null; }
  const root = createRoot(document.createElement("div"));
  await act(async () => root.render(<Harness />));
  const initial = action === "start" ? "stopped" : "running";
  const next = action === "start" ? "running" : "stopped";
  const response = (state: string) => Response.json({ enabled: true, state });
  await act(async () => pending[0](response(initial)));
  await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
  // The pending read must not cause another interval read.
  await act(async () => { await vi.advanceTimersByTimeAsync(4_000); });
  expect(pending).toHaveLength(2);
  await act(async () => { void (action === "start" ? capture.start("15m") : capture.stop()); });
  await act(async () => pending[2](response(next)));
  await act(async () => pending[3](response(next)));
  await act(async () => pending[1](Response.json({ enabled: true, state: initial, error: "unavailable" }, { status: 503 })));
  expect(capture.session?.state).toBe(next);
  act(() => root.unmount());
});

it("clears a session and previous error on a current 404", async () => {
  vi.useFakeTimers();
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ enabled: true, state: "running" }))
    .mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValueOnce(new Response(null, { status: 404 }));
  vi.stubGlobal("fetch", fetchMock);
  let capture!: ReturnType<typeof useCaptureSession>;
  function Harness() { capture = useCaptureSession(); return null; }
  const root = createRoot(document.createElement("div"));
  await act(async () => root.render(<Harness />));
  await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
  expect(capture.error).toContain("Unable to reach");
  expect(capture.session?.state).toBe("unavailable");
  await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
  expect(capture.session).toBeNull();
  expect(capture.error).toBe("");
  act(() => root.unmount());
});


it("times out a stalled read body, resumes polling, and ignores its late completion", async () => {
  vi.useFakeTimers();
  let finishBody!: (body: string) => void;
  let signal!: AbortSignal;
  let finishPoll!: (response: Response) => void;
  const fetchMock = vi.fn()
    .mockImplementationOnce((_url: string, init: RequestInit) => {
      signal = init.signal as AbortSignal;
      return Promise.resolve({ status: 200, ok: true, text: () => new Promise<string>(resolve => { finishBody = resolve; }) });
    })
    .mockImplementation(() => new Promise<Response>(resolve => { finishPoll = resolve; }));
  vi.stubGlobal("fetch", fetchMock);
  let capture!: ReturnType<typeof useCaptureSession>;
  function Harness() { capture = useCaptureSession(); return null; }
  const root = createRoot(document.createElement("div"));
  await act(async () => root.render(<Harness />));
  await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
  expect(signal.aborted).toBe(true);
  expect(capture.error).toContain("Unable to reach");
  await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
  await act(async () => finishPoll(Response.json({ enabled: true, state: "running" })));
  expect(capture.session?.state).toBe("running");
  await act(async () => finishBody(JSON.stringify({ enabled: true, state: "stopped" })));
  expect(capture.session?.state).toBe("running");
  act(() => root.unmount());
});

it.each(["start", "stop"] as const)("recovers from a stalled %s with an unknown outcome", async action => {
  vi.useFakeTimers();
  let finishPost!: (response: Response) => void;
  let postSignal!: AbortSignal;
  let finishRecovery!: (response: Response) => void;
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ enabled: true, state: "stopped" }))
    .mockImplementationOnce((_url: string, init: RequestInit) => {
      postSignal = init.signal as AbortSignal;
      return new Promise<Response>(resolve => { finishPost = resolve; });
    })
    .mockImplementationOnce(() => new Promise<Response>(resolve => { finishRecovery = resolve; }));
  vi.stubGlobal("fetch", fetchMock);
  let capture!: ReturnType<typeof useCaptureSession>;
  function Harness() { capture = useCaptureSession(); return null; }
  const root = createRoot(document.createElement("div"));
  await act(async () => root.render(<Harness />));
  await act(async () => { void (action === "start" ? capture.start("15m") : capture.stop()); });
  await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
  expect(postSignal.aborted).toBe(true);
  expect(capture.error).toContain("outcome is unknown");
  expect(fetchMock).toHaveBeenCalledTimes(3);
  await act(async () => finishRecovery(Response.json({ enabled: true, state: "running" })));
  expect(capture.session?.state).toBe("running");
  await act(async () => finishPost(Response.json({ enabled: true, state: "stopped" })));
  expect(capture.session?.state).toBe("running");
  act(() => root.unmount());
});

it("aborts an in-flight mutation when superseded and on unmount", async () => {
  vi.useFakeTimers();
  const signals: AbortSignal[] = [];
  vi.stubGlobal("fetch", vi.fn((_url: string, init: RequestInit) => {
    signals.push(init.signal as AbortSignal);
    return new Promise<Response>(() => {});
  }));
  let capture!: ReturnType<typeof useCaptureSession>;
  function Harness() { capture = useCaptureSession(); return null; }
  const root = createRoot(document.createElement("div"));
  await act(async () => root.render(<Harness />));
  await act(async () => { void capture.start("15m"); });
  expect(signals[0].aborted).toBe(true);
  await act(async () => { void capture.stop(); });
  expect(signals[1].aborted).toBe(true);
  act(() => root.unmount());
  expect(signals[2].aborted).toBe(true);
});
