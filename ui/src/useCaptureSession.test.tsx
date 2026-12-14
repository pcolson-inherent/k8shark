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
  await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
  expect(pending).toHaveLength(2);
  await act(async () => { void (action === "start" ? capture.start("15m") : capture.stop()); });
  await act(async () => pending[2](response(next)));
  await act(async () => pending[3](response(next)));
  await act(async () => pending[1](response(initial)));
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
  expect(capture.session?.state).toBe("running");
  await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
  expect(capture.session).toBeNull();
  expect(capture.error).toBe("");
  act(() => root.unmount());
});
