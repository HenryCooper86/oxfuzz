import { useCallback, useMemo, useRef, type ReactNode } from "react";
import { useI18n } from "../i18nContext";
import { useConfirm } from "./confirm";
import { UnsavedWorkContext, type UnsavedWork } from "./unsavedWork";

/** Counts the views holding unsaved work and asks before they are left. */
export function UnsavedWorkProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const held = useRef(0);

  const hold = useCallback(() => {
    held.current += 1;
    return () => {
      held.current -= 1;
    };
  }, []);

  const confirmLeave = useCallback(
    () =>
      held.current === 0
        ? Promise.resolve(true)
        : confirm({
            title: t("unsaved.discardTitle"),
            message: t("unsaved.discardMessage"),
            danger: true,
            confirmLabel: t("unsaved.discardConfirm"),
          }),
    [confirm, t],
  );

  const value = useMemo<UnsavedWork>(() => ({ hold, confirmLeave }), [hold, confirmLeave]);
  return <UnsavedWorkContext.Provider value={value}>{children}</UnsavedWorkContext.Provider>;
}
