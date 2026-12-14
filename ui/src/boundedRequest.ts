// Bound the whole request, including response body decoding, even if an
// implementation ignores abort. Each caller owns and cancels its active attempt.
export function boundedRequest<T>(run: (signal: AbortSignal) => Promise<T>, timeoutMs: number) {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout>;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error("Request timed out"));
    }, timeoutMs);
  });
  const promise = Promise.race([run(controller.signal), deadline]).finally(() => clearTimeout(timer));
  return {
    promise,
    cancel: () => {
      clearTimeout(timer);
      controller.abort();
    },
  };
}
