import type { ReactNode } from "react";

// A consistent empty-state placeholder: a small neutral icon, an optional
// title, a hint line, and an optional call-to-action. Used wherever a
// list/section has no content yet, so empty states look the same across the
// app. Kept compact: an empty section should not outweigh a full one.
export function EmptyState({
  icon,
  title,
  hint,
  action,
}: {
  icon: ReactNode;
  title?: string;
  hint: string;
  action?: ReactNode;
}) {
  return (
    <div
      className="surface-card flex flex-col items-center justify-center text-center"
      style={{ padding: "var(--space-lg) var(--space-md)" }}
    >
      <div
        className="flex items-center justify-center mb-2 rounded-lg"
        style={{
          width: "34px",
          height: "34px",
          background: "var(--surface-tertiary)",
          color: "var(--text-muted)",
        }}
      >
        {icon}
      </div>
      {title && <p className="text-sm font-medium text-text-primary mb-1">{title}</p>}
      <p className="text-sm text-text-secondary max-w-sm" style={{ lineHeight: 1.5 }}>
        {hint}
      </p>
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}
