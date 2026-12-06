import type { CaptureSession } from "../useCaptureSession";

export function CaptureTarget({ target }: { target: CaptureSession["target"] }) {
  if (!target) return null;
  const criteria = [target.namespaces?.join(", "), target.podName, target.podSelector].filter(Boolean).join(" · ");
  return (
    <span className="capture-detail">
      Target: {criteria} · {target.eligiblePods === undefined ? "pod count unavailable" : `${target.eligiblePods} eligible pods`}
    </span>
  );
}
