import { describe, expect, it } from "vitest";
import { recentLabels } from "../lib/recentLabels";

describe("recent project labels", () => {
  it("uses the folder name alone when it is unique", () => {
    const labels = recentLabels(["/w/src/autowalk", "/w/src/c-ares"]);
    expect(labels.get("/w/src/autowalk")).toEqual({ name: "autowalk" });
    expect(labels.get("/w/src/c-ares")).toEqual({ name: "c-ares" });
  });

  it("adds the parent folder when two recents share a name", () => {
    // Three recents all named "project" were indistinguishable in the sidebar.
    const labels = recentLabels(["/a/libpng/project", "/b/lz4/project", "/c/inih"]);
    expect(labels.get("/a/libpng/project")).toEqual({ name: "project", parent: "libpng" });
    expect(labels.get("/b/lz4/project")).toEqual({ name: "project", parent: "lz4" });
    expect(labels.get("/c/inih")).toEqual({ name: "inih" });
  });
});
