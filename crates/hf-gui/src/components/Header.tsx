import { ChevronRight, PanelLeft } from "lucide-react";
import type { ReactNode } from "react";
import { ThemeButton } from "./ThemeButton";
import type { Theme } from "../providers/prefs";
import { IconButton } from "./ui/IconButton";

interface HeaderProps {
  title: string;
  /** Active project name, shown as a breadcrumb before the title on project views. */
  context?: string;
  icon?: ReactNode;
  theme: Theme;
  onThemeChange: (theme: Theme) => void;
  actions?: ReactNode;
  onToggleSidebar?: () => void;
  /** Reserve space for the macOS traffic lights when the sidebar is hidden. */
  reserveLeftInset?: boolean;
}

// The header shares the window canvas with the content below it: no fill and
// no bottom rule (the scrolling canvas fades under it instead), so it never
// meets the floating sidebar in a hard joint.
export function Header({ title, context, icon, theme, onThemeChange, actions, onToggleSidebar, reserveLeftInset }: HeaderProps) {
  return (
    <header
      data-tauri-drag-region
      className="flex items-center justify-between flex-shrink-0 select-none"
      style={{
        height: "52px",
        paddingTop: 0,
        paddingBottom: 0,
        paddingRight: "var(--space-md)",
        paddingLeft: reserveLeftInset ? "88px" : "var(--space-md)",
        background: "transparent",
      }}
    >
      <div className="flex items-center gap-2 min-w-0" data-tauri-drag-region>
        {onToggleSidebar && (
          <IconButton size={30} onClick={onToggleSidebar} title="Toggle sidebar" aria-label="Toggle sidebar">
            <PanelLeft size={17} />
          </IconButton>
        )}
        {onToggleSidebar && <span className="hf-toolbar-divider" aria-hidden="true" style={{ margin: "0 2px" }} />}
        {icon && (
          <span data-tauri-drag-region className="flex" style={{ color: "var(--text-muted)" }}>
            {icon}
          </span>
        )}
        {context && (
          <>
            <span data-tauri-drag-region className="truncate" style={{ fontSize: "13.5px", color: "var(--text-muted)", maxWidth: "220px" }} title={context}>
              {context}
            </span>
            <ChevronRight size={14} aria-hidden="true" style={{ color: "var(--text-muted)" }} />
          </>
        )}
        <span
          data-tauri-drag-region
          className="truncate"
          style={{
            fontFamily: "var(--font-display)",
            fontSize: "13.5px",
            fontWeight: 500,
            color: context ? "var(--text-primary)" : "var(--text-secondary)",
          }}
        >
          {title}
        </span>
      </div>
      <div className="hf-toolbar">
        {actions}
        {actions && <span className="hf-toolbar-divider" aria-hidden="true" />}
        <ThemeButton theme={theme} onChange={onThemeChange} compact />
      </div>
    </header>
  );
}
