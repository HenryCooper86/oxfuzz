import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { tooltipPlacement } from "../lib/tooltipPlacement";

it("places a tooltip below and to the right of a pointer in the open", () => {
  expect(tooltipPlacement(100, 100, 1200, 800)).toEqual({ left: 100, top: 120 });
});

it("anchors by the right edge near the right edge of the window", () => {
  expect(tooltipPlacement(1190, 100, 1200, 800)).toEqual({ right: 10, top: 120 });
});

it("flips above the pointer near the bottom edge", () => {
  expect(tooltipPlacement(100, 790, 1200, 800)).toEqual({ left: 100, bottom: 18 });
});

// A tooltip is up to 360 px wide. In a window narrower than twice that, a
// pointer near the middle left it no room on the side it opened to.
it("keeps a full-width tooltip inside a narrow window on either side", () => {
  expect(tooltipPlacement(300, 100, 640, 480)).toEqual({ left: 272, top: 120 });
  expect(tooltipPlacement(340, 100, 640, 480)).toEqual({ right: 272, top: 120 });
  // Narrower than the tooltip itself: it starts at the margin.
  expect(tooltipPlacement(100, 100, 320, 480)).toEqual({ left: 8, top: 120 });
});

it("uses the shared dialog scrim and no longer ships the unused busyBreathe keyframe", () => {
  const picker = readFileSync(new URL("../components/ServerPathPicker.tsx", import.meta.url), "utf8");
  expect(picker).not.toContain("bg-black/60");
  expect(picker).toContain('background: "var(--overlay)", backdropFilter: "blur(2px)"');
  expect(readFileSync(new URL("../styles/index.css", import.meta.url), "utf8")).not.toContain("busyBreathe");
});
