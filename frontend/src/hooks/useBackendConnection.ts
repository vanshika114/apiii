import { useCallback, useEffect, useState } from "react";

import { fetchHealth, HealthRequestError, type HealthResponse } from "../api/health.ts";

export type ConnectionState =
  | { kind: "loading" }
  | { kind: "reported"; health: HealthResponse }
  | { kind: "unreachable"; message: string };

export function useBackendConnection(): {
  state: ConnectionState;
  retry: () => void;
} {
  const [state, setState] = useState<ConnectionState>({ kind: "loading" });
  const [requestId, setRequestId] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    fetchHealth(controller.signal)
      .then((health) => {
        if (!controller.signal.aborted) {
          setState({ kind: "reported", health });
        }
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          error instanceof HealthRequestError ? error.message : "Backend is unreachable";
        setState({ kind: "unreachable", message });
      });

    return () => {
      controller.abort();
    };
  }, [requestId]);

  const retry = useCallback(() => {
    setState({ kind: "loading" });
    setRequestId((current) => current + 1);
  }, []);

  return { state, retry };
}
