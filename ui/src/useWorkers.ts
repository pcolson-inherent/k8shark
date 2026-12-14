import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkerInfo } from "./types";

const POLL_MS = 5_000;
// Workers report capture state on their own roughly 10-second heartbeat.
const CONFIRM_TIMEOUT_MS = 20_000;

type CaptureCommand =
  | { status: "sending" }
  | { status: "pending"; paused: boolean; nodes: string[] }
  | { status: "partial"; sent: number; expected: number }
  | { status: "failed"; httpStatus?: number }
  | { status: "no-delivery" }
  | { status: "unconfirmed" }
  | { status: "confirmed"; paused: boolean };

export interface WorkersState {
  workers: WorkerInfo[];
  command: CaptureCommand | null;
  setCapturePaused: (paused: boolean) => void;
}

export function useWorkers(): WorkersState {
  const [workers, setWorkers] = useState<WorkerInfo[]>([]);
  const [command, setCommand] = useState<CaptureCommand | null>(null);
  const lifecycle = useRef<AbortController | null>(null);
  const sequence = useRef(0);
  const pollWatermark = useRef(0);

  const load = useCallback(async (signal: AbortSignal) => {
    const id = ++sequence.current;
    try {
      const response = await fetch("/api/workers", { signal });
      if (!response.ok) return;
      const data: WorkerInfo[] = await response.json();
      if (signal.aborted || id <= pollWatermark.current) return;
      pollWatermark.current = id;
      setWorkers(data);
      const connected = data.filter((worker) => worker.connected);
      setCommand((current) => {
        if (current?.status === "pending" &&
          current.nodes.every((node) => connected.some((worker) => worker.node === node)) &&
          connected.every((worker) => worker.capturePaused === current.paused)) {
          return { status: "confirmed", paused: current.paused };
        }
        if (current?.status === "confirmed" &&
          (connected.length === 0 || connected.some((worker) => worker.capturePaused !== current.paused))) {
          return null;
        }
        return current;
      });
    } catch {
      // Retain the last observation when a poll fails.
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    lifecycle.current = controller;
    void load(controller.signal);
    const id = setInterval(() => void load(controller.signal), POLL_MS);
    return () => {
      controller.abort();
      lifecycle.current = null;
      clearInterval(id);
    };
  }, [load]);

  useEffect(() => {
    if (command?.status !== "pending") return;
    const id = setTimeout(() => {
      setCommand((current) => current === command ? { status: "unconfirmed" } : current);
    }, CONFIRM_TIMEOUT_MS);
    return () => clearTimeout(id);
  }, [command]);

  const setCapturePaused = useCallback(async (paused: boolean) => {
    const signal = lifecycle.current?.signal;
    const nodes = workers.filter((worker) => worker.connected).map((worker) => worker.node);
    if (!signal || nodes.length === 0 || command?.status === "sending" || command?.status === "pending") return;

    setCommand({ status: "sending" });
    let outcome: CaptureCommand = { status: "failed" };
    try {
      const response = await fetch("/api/workers/capture", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ paused }),
        signal,
      });
      if (response.ok) {
        const { sent } = await response.json();
        if (sent === 0) {
          outcome = { status: "no-delivery" };
        } else if (Number.isInteger(sent) && sent > 0) {
          outcome = sent < nodes.length
            ? { status: "partial", sent, expected: nodes.length }
            : { status: "pending", paused, nodes };
        }
      } else {
        outcome = { status: "failed", httpStatus: response.status };
      }
    } catch {
      // Network failures and invalid response bodies are failed requests.
    }
    if (signal.aborted) return;
    // Only polls started after the POST completed can confirm its outcome.
    pollWatermark.current = sequence.current;
    setCommand(outcome);
    void load(signal);
  }, [command, load, workers]);

  return { workers, command, setCapturePaused };
}
