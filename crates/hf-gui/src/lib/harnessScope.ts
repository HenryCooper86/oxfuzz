import type { HarnessReviewItem, TargetCandidate } from "../types";

export function canonicalHarnessLanguage(value: unknown): string {
  if (typeof value !== "string") return "";
  switch (value.toLowerCase()) {
    case "c++":
    case "cpp":
      return "cpp";
    case "c":
    case "rust":
    case "go":
    case "python":
    case "java":
    case "javascript":
      return value.toLowerCase();
    default:
      return "";
  }
}

export function canonicalHarnessEngine(value: unknown): string {
  if (typeof value !== "string") return "";
  switch (value.toLowerCase()) {
    case "libfuzzer":
    case "lib_fuzzer":
      return "libfuzzer";
    case "afl++":
    case "aflplusplus":
    case "afl_plus_plus":
      return "afl++";
    case "honggfuzz":
    case "syzkaller":
    case "atheris":
    case "jazzer":
      return value.toLowerCase();
    case "go-native":
    case "gonative":
    case "go_native":
      return "go-native";
    case "jazzer-js":
    case "jazzerjs":
    case "jazzer_js":
    case "jazzer.js":
      return "jazzer-js";
    default:
      return "";
  }
}

const ENGINE_DISPLAY_NAMES: Record<string, string> = {
  libfuzzer: "libFuzzer",
  "afl++": "AFL++",
  honggfuzz: "honggfuzz",
  syzkaller: "syzkaller",
  "go-native": "Go native fuzzing",
  atheris: "Atheris",
  jazzer: "Jazzer",
  "jazzer-js": "Jazzer.js",
};

/** The engine's product name; the service spells it as a Rust enum variant. */
export function engineDisplayName(value: string): string {
  return ENGINE_DISPLAY_NAMES[canonicalHarnessEngine(value)] ?? value;
}

/**
 * Translation key for a retained harness revision's state. `SmokePassed`
 * means the smoke test completed; whether it was clean is `smokePassed`, and
 * a run that found crashes must not be labelled a pass. `null` for a status
 * this build does not know.
 */
export function harnessStatusLabelKey(status: string, smokePassed: boolean): string | null {
  switch (status) {
    case "Draft":
      return "harness.statusLabel.draft";
    case "Compiled":
      return "harness.statusLabel.compiled";
    case "SmokePassed":
      return smokePassed ? "harness.statusLabel.smokePassed" : "harness.statusLabel.smokeFindings";
    case "Promoted":
      return "harness.statusLabel.approved";
    case "Failed":
      return "harness.statusLabel.failed";
    default:
      return null;
  }
}

export function harnessReviewMatchesScope(
  item: HarnessReviewItem,
  target: string,
  language: string,
  engine: string,
): boolean {
  return matchesTargetSelection(item.target_symbol, item.target_selector, target)
    && canonicalHarnessLanguage(item.language) === canonicalHarnessLanguage(language)
    && canonicalHarnessEngine(item.engine) === canonicalHarnessEngine(engine);
}

/** Preserve the complete source and symbol spelling; symbols themselves may contain ::. */
export function qualifiedTargetSelector(relativeSource: string, symbol: string): string {
  return `${relativeSource}::${symbol}`;
}

export function matchesTargetSelection(symbol: string | null, selector: string | null, selected: string): boolean {
  return symbol === selected || selector === selected;
}

export function candidateTargetSelector(candidate: TargetCandidate): string {
  const file = candidate.location.file;
  const root = candidate.project_root.replace(/[\\/]+$/, "");
  const prefix = [`${root}/`, `${root}\\`].find(value => file.startsWith(value));
  return qualifiedTargetSelector(prefix ? file.slice(prefix.length) : file, candidate.symbol);
}

/**
 * The engine of the target's active harness when it is not the selected one,
 * as the id the engine selector uses. Selecting a target puts the selector on
 * the language's default engine; a target whose approved harness was built for
 * AFL++ then read "not built" under libFuzzer with nothing pointing at AFL++.
 */
export function otherHarnessEngine(item: HarnessReviewItem | null, target: string, engine: string): string | null {
  if (!item || !matchesTargetSelection(item.target_symbol, item.target_selector, target)) return null;
  const built = canonicalHarnessEngine(item.engine);
  return built && built !== canonicalHarnessEngine(engine) ? built : null;
}
