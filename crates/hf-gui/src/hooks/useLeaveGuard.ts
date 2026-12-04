import { useEffect } from "react";

/**
 * While `active`, ask the browser to confirm before the page is closed or
 * reloaded. Used for work that exists only in this page until it finishes,
 * such as a report a model is still writing: closing the tab ends the request
 * and the text is gone. The desktop window has no such prompt and is not
 * affected.
 */
export function useLeaveGuard(active: boolean): void {
  useEffect(() => {
    if (!active) return undefined;
    const guard = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener("beforeunload", guard);
    return () => window.removeEventListener("beforeunload", guard);
  }, [active]);
}
