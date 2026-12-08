function basename(path: string): string {
  return path.split("/").filter(Boolean).pop() || path;
}

/** A recent project's row label: its folder name, plus the parent folder when needed. */
export interface RecentLabel {
  name: string;
  /** Set only when another recent shares `name`, so the rows stay distinguishable. */
  parent?: string;
}

/**
 * Row labels for the sidebar's recent projects. The folder name leads and the
 * parent folder is added only for names that collide, so a truncated row
 * still shows the part that identifies it.
 */
export function recentLabels(paths: string[]): Map<string, RecentLabel> {
  const counts = new Map<string, number>();
  for (const path of paths) counts.set(basename(path), (counts.get(basename(path)) ?? 0) + 1);
  return new Map(paths.map((path) => {
    const name = basename(path);
    if ((counts.get(name) ?? 0) < 2) return [path, { name }];
    const parts = path.split("/").filter(Boolean);
    return [path, parts.length > 1 ? { name, parent: parts[parts.length - 2] } : { name }];
  }));
}
