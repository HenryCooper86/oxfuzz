import { useCallback, useEffect, useRef, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { ShieldAlert } from "lucide-react";
import { getTransport } from "../lib";
import { useI18n } from "../i18nContext";
import { useToast } from "./ui/toastContext";
import { Button } from "./ui/Button";

// A pending guardrail approval request (mirrors `hf_service::approval::
// PermissionRequest`, delivered as a Tauri event or over SSE in web mode).
interface PermissionRequest {
  id: string;
  action: string;
  reason: string;
  risk: string;
  timeout_secs: number;
}

// Mirrors `hf_service::approval::PermissionClosed`.
interface PermissionClosed {
  id: string;
}

interface QueuedRequest extends PermissionRequest {
  deadline: number;
  /** When this prompt reached the dialog; a pending list read earlier cannot speak for it. */
  shownAt: number;
}

// Answered ids are remembered only to ignore a stale pending list; a request
// stays pending for minutes, so a few hundred recent ids cover every race.
const SETTLED_CAP = 300;

const RISK_COLOR: Record<string, string> = {
  low: "var(--text-secondary)",
  medium: "var(--warning)",
  high: "var(--error)",
  critical: "var(--error)",
};

function formatRemaining(ms: number): string {
  const secs = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
}

/**
 * The human approval gate for agent actions, mounted once in the app shell so a
 * request is visible from every view. Requests queue in arrival order. Deny is
 * the default: it has initial focus and Escape selects it. A request the user
 * does not answer is denied by the backend at its deadline, and the prompt
 * drops it without sending anything.
 */
export function ApprovalPrompt() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [queue, setQueue] = useState<QueuedRequest[]>([]);
  const [now, setNow] = useState(() => Date.now());
  const denyRef = useRef<HTMLButtonElement>(null);
  // Requests answered here or withdrawn by the backend; a pending list read
  // before that happened must not show them again.
  const settled = useRef(new Set<string>());
  const settle = useCallback((id: string) => {
    settled.current.add(id);
    if (settled.current.size > SETTLED_CAP) {
      const oldest = settled.current.values().next().value;
      if (oldest !== undefined) settled.current.delete(oldest);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];
    const keep = (u: () => void) => {
      if (active) unlisteners.push(u);
      else u();
    };
    const show = (requests: PermissionRequest[]) => {
      const current = Date.now();
      setQueue((q) => {
        const shown = new Set(q.map((r) => r.id));
        const added: QueuedRequest[] = [];
        for (const request of requests) {
          if (shown.has(request.id) || settled.current.has(request.id)) continue;
          shown.add(request.id);
          added.push({ ...request, deadline: current + request.timeout_secs * 1000, shownAt: current });
        }
        return added.length > 0 ? [...q, ...added] : q;
      });
      setNow(current);
    };
    const transport = getTransport();
    transport
      .listen<PermissionRequest>("chat:permission_request", (ev) => show([ev.payload]))
      .then(keep)
      .catch(() => {
        // Without a subscription no prompt can appear; the backend then denies
        // every request at its deadline, which is the safe outcome.
      });
    // The backend withdraws a request it no longer waits for (answered
    // elsewhere, timed out, or its chat turn was stopped).
    transport
      .listen<PermissionClosed>("chat:permission_closed", (ev) => {
        settle(ev.payload.id);
        setQueue((q) => q.filter((r) => r.id !== ev.payload.id));
      })
      .then(keep)
      .catch(() => {
        // A withdrawn prompt then stays until its deadline; answering it is
        // refused by the backend as no longer pending.
      });
    // Web mode only: the event stream drops events when it lags and misses
    // those sent while it reconnects, so the waiting requests are read back.
    const resync = () => {
      const startedAt = Date.now();
      transport
        .invoke<PermissionRequest[]>("chat_pending_permissions")
        .then((requests) => {
          if (!active || !Array.isArray(requests)) return;
          // A prompt shown before this read began and absent from it was
          // answered or denied while the stream was down: close it.
          const waiting = new Set(requests.map((r) => r.id));
          setQueue((q) => q.filter((r) => waiting.has(r.id) || r.shownAt >= startedAt));
          show(requests);
        })
        .catch(() => {
          // A prompt missed for good is denied by the backend at its deadline.
        });
    };
    for (const event of ["stream:connected", "stream:lagged"]) {
      transport
        .listen(event, resync)
        .then(keep)
        .catch(() => {
          // Without the stream notice a missed prompt is denied at its deadline.
        });
    }
    return () => {
      active = false;
      unlisteners.forEach((u) => u());
    };
  }, [settle]);

  // Tick once a second while anything is pending, and drop requests whose
  // deadline has passed (the backend has already denied them).
  useEffect(() => {
    if (queue.length === 0) return;
    const timer = setInterval(() => {
      const current = Date.now();
      setNow(current);
      setQueue((q) => q.filter((r) => r.deadline > current));
    }, 1000);
    return () => clearInterval(timer);
  }, [queue.length]);

  const head = queue[0];
  const headId = head?.id;

  // Each new request at the front of the queue starts with Deny focused.
  useEffect(() => {
    if (headId) denyRef.current?.focus();
  }, [headId]);

  const answer = useCallback(
    async (approved: boolean) => {
      if (!head) return;
      settle(head.id);
      setQueue((q) => q.filter((r) => r.id !== head.id));
      try {
        // The backend answers false when nothing was waiting any more: the
        // request timed out or was withdrawn before the click arrived.
        const delivered = await getTransport().invoke<boolean>("chat_answer_permission", { id: head.id, approved });
        if (delivered === false) toast({ title: t("approval.expired"), variant: "default" });
      } catch (e) {
        toast({ title: t("chat.permissionDecisionFailed"), description: String(e), variant: "error" });
      }
    },
    [head, settle, t, toast],
  );

  if (!head) return null;
  const tier = ["low", "medium", "high", "critical"].includes(head.risk) ? head.risk : "high";

  // A dialog of the same kind as the app's other modal dialogs, opened last,
  // so it is the layer that takes clicks, focus and the screen reader while
  // one of them is open. Drawn in the app under such a dialog it could be
  // seen and not answered.
  return (
    <Dialog.Root open>
      <Dialog.Portal>
        <Dialog.Overlay
          className="fixed inset-0"
          // Above every other overlay (palette, confirm, toast all sit at 9999):
          // an approval must never be hidden behind another dialog.
          style={{ zIndex: 10000, background: "var(--overlay)", backdropFilter: "blur(2px)" }}
        />
        <Dialog.Content
          role="alertdialog"
          className="surface-card fixed flex flex-col gap-3"
          style={{ zIndex: 10000, left: "50%", top: "50%", transform: "translate(-50%, -50%)", width: "min(480px, 92vw)", padding: "var(--space-lg)", boxShadow: "var(--shadow-lg)", animation: "dialogContentIn 0.15s ease" }}
          onOpenAutoFocus={(e) => {
            e.preventDefault();
            denyRef.current?.focus();
          }}
          // Only an answer closes it: Escape denies, a click beside it does nothing.
          onEscapeKeyDown={(e) => {
            e.preventDefault();
            void answer(false);
          }}
          onInteractOutside={(e) => e.preventDefault()}
        >
          <div className="flex items-center gap-2">
            <ShieldAlert size={18} style={{ color: RISK_COLOR[tier] }} />
            <Dialog.Title asChild><span className="text-sm font-semibold">{t("approval.title")}</span></Dialog.Title>
            <span className="ml-auto text-xs font-medium" style={{ color: RISK_COLOR[tier] }}>
              {t("approval.risk", { tier: t(`approval.risk.${tier}`) })}
            </span>
          </div>
          <Dialog.Description asChild>
            <div className="flex flex-col gap-2">
              <code className="text-xs rounded-sm px-2 py-1" style={{ background: "var(--surface-secondary)", overflowWrap: "anywhere" }}>
                {head.action}
              </code>
              <p className="text-xs text-text-secondary m-0" style={{ overflowWrap: "anywhere" }}>{head.reason}</p>
              <p className="text-xs text-text-muted m-0">
                {t("approval.autoDeny", { time: formatRemaining(head.deadline - now) })}
                {queue.length > 1 && <> · {t("approval.queued", { n: queue.length - 1 })}</>}
              </p>
            </div>
          </Dialog.Description>
          <div className="flex items-center justify-end gap-2 mt-1">
            <Button ref={denyRef} variant="outline" size="sm" onClick={() => void answer(false)}>
              {t("chat.deny")}
            </Button>
            <Button variant="primary" size="sm" onClick={() => void answer(true)}>
              {t("common.approve")}
            </Button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
