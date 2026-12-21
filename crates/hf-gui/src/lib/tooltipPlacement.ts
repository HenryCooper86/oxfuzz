import type { CSSProperties } from "react";

export const TOOLTIP_MARGIN = 8;
const TOOLTIP_GAP = 20;

/**
 * Where a tooltip sits for a pointer at (x, y) in a window of the given size:
 * below the pointer, flipped above it near the bottom edge, and anchored by its
 * right edge near the right edge so it never leaves the window.
 */
export function tooltipPlacement(x: number, y: number, width: number, height: number): CSSProperties {
  const style: CSSProperties = {};
  if (x > width / 2) style.right = Math.max(TOOLTIP_MARGIN, width - x);
  else style.left = Math.max(TOOLTIP_MARGIN, x);
  if (y + TOOLTIP_GAP > height - 48) style.bottom = Math.max(TOOLTIP_MARGIN, height - y + TOOLTIP_MARGIN);
  else style.top = y + TOOLTIP_GAP;
  return style;
}
