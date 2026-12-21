import type { CSSProperties } from "react";

export const TOOLTIP_MARGIN = 8;
/** The widest a tooltip is drawn. */
export const TOOLTIP_MAX_WIDTH = 360;
const TOOLTIP_GAP = 20;

/**
 * Where a tooltip sits for a pointer at (x, y) in a window of the given size:
 * below the pointer, flipped above it near the bottom edge, and anchored by its
 * right edge near the right edge so it never leaves the window. The anchor is
 * held far enough from the opposite edge for a tooltip of the full width, so a
 * pointer near the middle of a narrow window does not push it out.
 */
export function tooltipPlacement(x: number, y: number, width: number, height: number): CSSProperties {
  const style: CSSProperties = {};
  const room = Math.max(TOOLTIP_MARGIN, width - TOOLTIP_MARGIN - TOOLTIP_MAX_WIDTH);
  if (x > width / 2) style.right = Math.min(Math.max(TOOLTIP_MARGIN, width - x), room);
  else style.left = Math.min(Math.max(TOOLTIP_MARGIN, x), room);
  if (y + TOOLTIP_GAP > height - 48) style.bottom = Math.max(TOOLTIP_MARGIN, height - y + TOOLTIP_MARGIN);
  else style.top = y + TOOLTIP_GAP;
  return style;
}
