import { createContext, useContext, useEffect, useMemo } from "react";

/**
 * Work a view keeps only in its own state, such as report text typed and not
 * saved. Leaving the view unmounts it and the work is gone, so whatever takes
 * the user away asks first.
 */
export interface UnsavedWork {
  /** Report unsaved work; the returned function withdraws the report. */
  hold: () => () => void;
  /** True when nothing unsaved is held, or the user agrees to drop it. */
  confirmLeave: () => Promise<boolean>;
}

export const UnsavedWorkContext = createContext<UnsavedWork | null>(null);

/** Report unsaved work for as long as `unsaved` holds and the view is mounted. */
export function useUnsavedWork(unsaved: boolean): void {
  const work = useContext(UnsavedWorkContext);
  useEffect(() => (unsaved && work ? work.hold() : undefined), [unsaved, work]);
}

/** Ask before leaving. Outside a provider nothing is held, so nothing is asked. */
export function useConfirmLeave(): () => Promise<boolean> {
  const work = useContext(UnsavedWorkContext);
  return useMemo(() => work?.confirmLeave ?? (() => Promise.resolve(true)), [work]);
}
