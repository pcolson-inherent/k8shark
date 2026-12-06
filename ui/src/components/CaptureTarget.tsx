import { useI18n } from "../i18n";
import type { CaptureSession } from "../useCaptureSession";

export function CaptureTarget({ target }: { target: CaptureSession["target"] }) {
  const { t: { header }, fmt } = useI18n();
  if (!target) return null;
  const criteria = [target.namespaces?.join(", "), target.podName, target.podSelector].filter(Boolean).join(" · ");
  return (
    <span className="capture-detail">
      {header.captureTarget(criteria)} · {target.eligiblePods === undefined
        ? header.podCountUnavailable
        : header.eligiblePods(target.eligiblePods, fmt.number(target.eligiblePods))}
    </span>
  );
}
