import { ChevronRight, PanelLeft } from "lucide-react";
import type { ReactNode } from "react";
import { ThemeButton } from "./ThemeButton";
import type { Theme } from "../providers/prefs";
import { IconButton } from "./ui/IconButton";
import { useI18n } from "../i18nContext";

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

// The header floats like the sidebar and the status bar (`.hf-topbar`): an
// inset, rounded bar with its own border, so content scrolls in its own area
// below it instead of sliding under a frame.
export function Header({ title, context, icon, theme, onThemeChange, actions, onToggleSidebar, reserveLeftInset }: HeaderProps) {
  const { t } = useI18n();
  return (
    <header
      data-tauri-drag-region
      className="hf-topbar flex items-center justify-between select-none"
      style={reserveLeftInset ? { paddingLeft: "80px" } : undefined}
    >
      <div className="flex items-center gap-2 min-w-0" data-tauri-drag-region>
        {onToggleSidebar && (
          <IconButton size={30} onClick={onToggleSidebar} title={t("header.toggleSidebar")} aria-label={t("header.toggleSidebar")}>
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
