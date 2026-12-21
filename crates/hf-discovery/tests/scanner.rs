//! Integration tests for the C/C++ target scanner.

use hf_core::target::{InputSurface, TargetKind, TargetLanguage};
use std::path::PathBuf;

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("sample_c")
}

#[tokio::test]
async fn discover_returns_non_empty_inventory() {
    let inv = hf_discovery::discover(&fixture_root(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    assert!(!inv.candidates.is_empty(), "inventory must not be empty");
}

#[test]
fn discovery_scan_runs_on_the_blocking_pool_not_the_runtime_thread() {
    // A current-thread runtime with a single blocking thread: occupy that
    // thread, then attempt discovery under a short timeout. A scan moved to
    // `spawn_blocking` (the `hf_corpus::seed` precedent) cannot start while
    // the pool is saturated; a scan that still runs inline on the calling
    // task completes regardless and this test fails.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("runtime should build");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("parser.c"),
        "int parse_pool(const unsigned char *d, unsigned long n) { return n && d[0]; }\n",
    )
    .unwrap();
    rt.block_on(async {
        let entered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        // The occupier is itself a spawn_blocking task that spins until
        // released, holding the runtime's only blocking thread.
        let occupier = tokio::task::spawn_blocking({
            let entered = std::sync::Arc::clone(&entered);
            let released = std::sync::Arc::clone(&released);
            move || {
                entered.store(true, std::sync::atomic::Ordering::SeqCst);
                while !released.load(std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        });
        while !entered.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        let starved = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            hf_discovery::discover_with_signals(project.path(), TargetLanguage::C),
        )
        .await;
        assert!(
            starved.is_err(),
            "discovery must wait for a blocking-pool thread while the pool is saturated"
        );
        released.store(true, std::sync::atomic::Ordering::SeqCst);
        let (inventory, _signals) =
            hf_discovery::discover_with_signals(project.path(), TargetLanguage::C)
                .await
                .expect("discovery completes once the pool frees");
        assert!(inventory
            .candidates
            .iter()
            .any(|candidate| candidate.symbol == "parse_pool"));
        occupier
            .await
            .expect("occupier should finish after release");
    });
}

#[tokio::test]
async fn candidates_carry_their_project_root() {
    let root = fixture_root();
    let canonical = std::fs::canonicalize(&root).expect("fixture root should resolve");
    let inv = hf_discovery::discover(&root, TargetLanguage::C)
        .await
        .expect("discover should succeed");
    // Every candidate must know which project it belongs to, so persistence can
    // dedup by (project, symbol, file) and reports can attribute targets.
    assert!(
        inv.project_root == canonical
            && inv
                .candidates
                .iter()
                .all(|candidate| candidate.project_root == canonical),
        "the inventory and candidates should carry the canonical project root"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn project_aliases_share_one_inventory_and_target_identity() {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("parser.c"),
        "int parse_alias(const unsigned char *data, unsigned long size) { return size && data[0]; }\n",
    )
    .unwrap();
    let links = tempfile::tempdir().unwrap();
    let alias = links.path().join("project-link");
    std::os::unix::fs::symlink(project.path(), &alias).unwrap();

    let direct = hf_discovery::discover(project.path(), TargetLanguage::C)
        .await
        .expect("direct discovery");
    let linked = hf_discovery::discover(&alias, TargetLanguage::C)
        .await
        .expect("linked discovery");

    assert_eq!(direct.project_root, linked.project_root);
    assert_eq!(direct.candidates.len(), linked.candidates.len());
    assert_eq!(direct.candidates[0].id, linked.candidates[0].id);
    assert_eq!(
        direct.candidates[0].project_root,
        linked.candidates[0].project_root
    );
}

#[tokio::test]
async fn rust_discovery_rejects_a_missing_project_root() {
    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("missing-project");
    let error = hf_discovery::discover(&missing, TargetLanguage::Rust)
        .await
        .expect_err("a missing project root must not look like an empty project");
    assert!(
        error.to_string().contains("project root"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn discover_finds_parse_value() {
    let inv = hf_discovery::discover(&fixture_root(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let symbols: Vec<&str> = inv.candidates.iter().map(|c| c.symbol.as_str()).collect();
    assert!(
        symbols.contains(&"parse_value"),
        "parse_value must be a candidate; got {symbols:?}"
    );
}

#[tokio::test]
async fn discover_assigns_parser_kind_to_parse_value() {
    let inv = hf_discovery::discover(&fixture_root(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let pv = inv
        .candidates
        .iter()
        .find(|c| c.symbol == "parse_value")
        .expect("parse_value must be present");
    assert!(
        matches!(pv.kind, TargetKind::Parser | TargetKind::Function),
        "parse_value should be Parser or Function"
    );
}

#[tokio::test]
async fn candidate_ids_are_stable_across_discovery_passes() {
    // Persistence (harnesses, corpus, crashes, run linkage) is keyed on the
    // target id. If a symbol got a fresh random id on every discovery pass, all
    // of that stored state would be orphaned the next time discovery ran. The id
    // must therefore be deterministic per (project_root, file, symbol).
    let root = fixture_root();
    let first = hf_discovery::discover(&root, TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let second = hf_discovery::discover(&root, TargetLanguage::C)
        .await
        .expect("discover should succeed");

    for c in &first.candidates {
        let again = second
            .candidates
            .iter()
            .find(|o| o.symbol == c.symbol)
            .unwrap_or_else(|| panic!("{} should be found on the second pass", c.symbol));
        assert_eq!(
            c.id, again.id,
            "candidate id for {} must be stable across passes",
            c.symbol
        );
    }

    // Distinct symbols must still get distinct ids.
    let ids: std::collections::HashSet<_> = first.candidates.iter().map(|c| c.id).collect();
    assert_eq!(
        ids.len(),
        first.candidates.len(),
        "each distinct symbol must get its own id"
    );
}

#[tokio::test]
async fn discover_skips_no_arg_functions() {
    let inv = hf_discovery::discover(&fixture_root(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let names: Vec<&str> = inv.candidates.iter().map(|c| c.symbol.as_str()).collect();
    // `json_free` has one arg (ok), `json_dump` has 3 args (ok).
    // A function with zero params would be filtered. Our fixture has none,
    // so this asserts the filter does not remove valid candidates.
    assert!(names.contains(&"json_free"));
    assert!(names.contains(&"json_dump"));
}

#[tokio::test]
async fn discover_complexity_json_dump_greater_than_parse_value() {
    let inv = hf_discovery::discover(&fixture_root(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let by_name = |n: &str| {
        inv.candidates
            .iter()
            .find(|c| c.symbol == n)
            .unwrap_or_else(|| panic!("{n} must be present"))
    };
    let dump = by_name("json_dump");
    let pv = by_name("parse_value");
    assert!(
        dump.complexity > pv.complexity,
        "json_dump complexity ({}) should exceed parse_value complexity ({})",
        dump.complexity,
        pv.complexity
    );
}

#[tokio::test]
async fn discover_skips_static_functions() {
    let inv = hf_discovery::discover(&fixture_root(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let names: Vec<&str> = inv.candidates.iter().map(|c| c.symbol.as_str()).collect();
    // These are `static` in json.c -- they have internal linkage and cannot
    // be called from a separately-compiled harness, so the scanner must skip
    // them.
    assert!(
        !names.contains(&"parse_value_inner"),
        "static function parse_value_inner must not be a candidate; got {names:?}"
    );
    assert!(
        !names.contains(&"skip_ws"),
        "static function skip_ws must not be a candidate; got {names:?}"
    );
    assert!(
        !names.contains(&"parse_array"),
        "static function parse_array must not be a candidate; got {names:?}"
    );
}

#[tokio::test]
async fn discover_rust_finds_public_parameterized_functions() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lib.rs"),
        "pub fn parse_packet(data: &[u8]) -> bool {\n\
         \x20   if data.is_empty() { return false; }\n\
         \x20   data[0] == 0x7f\n\
         }\n\
         fn private_helper(x: u32) -> u32 { x + 1 }\n\
         pub fn getter() -> u32 { 42 }\n",
    )
    .unwrap();

    let inv = hf_discovery::discover(dir.path(), TargetLanguage::Rust)
        .await
        .expect("rust discovery should succeed");

    // The public, byte-taking parser is found and classified as a Parser.
    let parse = inv
        .candidates
        .iter()
        .find(|c| c.symbol == "parse_packet")
        .expect("parse_packet should be discovered");
    assert_eq!(parse.language, TargetLanguage::Rust);
    assert_eq!(parse.kind, TargetKind::Parser);

    // Private functions and zero-arg getters are excluded.
    assert!(inv.candidates.iter().all(|c| c.symbol != "private_helper"));
    assert!(inv.candidates.iter().all(|c| c.symbol != "getter"));
}

#[tokio::test]
async fn discover_skips_void_prototype_functions() {
    // tree-sitter-c parses `int f(void)` as a parameter_list holding one
    // parameter_declaration (a `void` primitive_type). Counting that as one
    // parameter would make a genuinely argument-less function a fuzz candidate.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("mod.c"),
        "int startup(void) { return 42; }\n\
         int parse_thing(const unsigned char *data, unsigned long n) { return n && data[0]; }\n",
    )
    .unwrap();

    let inv = hf_discovery::discover(dir.path(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let names: Vec<&str> = inv.candidates.iter().map(|c| c.symbol.as_str()).collect();

    assert!(
        !names.contains(&"startup"),
        "a `(void)` function has no argument to fuzz and must not be a candidate; got {names:?}"
    );
    // A real argument-bearing function is still discovered (control).
    assert!(
        names.contains(&"parse_thing"),
        "the argument-bearing parser must remain a candidate; got {names:?}"
    );
}

#[tokio::test]
async fn discover_rust_parses_args_past_a_generic_bound() {
    use hf_core::target::InputSurface;

    // `<F: Fn(u8) -> bool>` contains its own parentheses and a `->` arrow. The
    // argument list is the `(...)` *after* the generic section, not the bound's
    // `(u8)`. Reading the bound would mis-count the parameters and infer the
    // wrong input surface (or drop the candidate entirely).
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lib.rs"),
        "pub fn scan_bytes<F: Fn(u8) -> bool>(pred: F, data: &[u8]) -> usize {\n\
         \x20   data.iter().filter(|b| pred(**b)).count()\n\
         }\n",
    )
    .unwrap();

    let inv = hf_discovery::discover(dir.path(), TargetLanguage::Rust)
        .await
        .expect("rust discovery should succeed");
    let scan = inv
        .candidates
        .iter()
        .find(|c| c.symbol == "scan_bytes")
        .expect("scan_bytes should be discovered past its generic bound");
    // The real argument list carries a byte slice, so the surface is Bytes;
    // mis-parsing the `Fn(u8)` bound would yield Structured instead.
    assert_eq!(
        scan.input_surface,
        InputSurface::Bytes,
        "the `&[u8]` argument must be parsed past the generic bound"
    );
}

#[tokio::test]
async fn discover_rust_scans_crlf_identically_to_lf() {
    // CRLF sources must scan identically to LF ones. A byte offset that only
    // accounts for '\n' drifts one byte per preceding line on CRLF files, so the
    // offset-derived parameter list and complexity get read from the wrong span.
    // The preceding line ends in a stray '(' so a drifted offset latches onto
    // the wrong parenthesis group -- the exact failure mode of the bug.
    let body = "// region helpers\n\
                let region = open_scope(\n\
                pub fn decode_frame(buf: &[u8], len: usize) -> bool {\n\
                \x20   !buf.is_empty() && len > 0\n\
                }\n";
    let lf_dir = tempfile::tempdir().unwrap();
    std::fs::write(lf_dir.path().join("lib.rs"), body).unwrap();
    let crlf_dir = tempfile::tempdir().unwrap();
    std::fs::write(crlf_dir.path().join("lib.rs"), body.replace('\n', "\r\n")).unwrap();

    let lf = hf_discovery::discover(lf_dir.path(), TargetLanguage::Rust)
        .await
        .expect("lf discovery");
    let crlf = hf_discovery::discover(crlf_dir.path(), TargetLanguage::Rust)
        .await
        .expect("crlf discovery");

    let pick = |inv: &hf_core::target::TargetInventory| {
        inv.candidates
            .iter()
            .find(|c| c.symbol == "decode_frame")
            .map(|c| (c.input_surface, c.complexity))
    };
    let lf_frame = pick(&lf).expect("decode_frame found on LF");
    let crlf_frame = pick(&crlf).expect("decode_frame found on CRLF");
    // The offset-derived input surface and complexity must match LF exactly.
    assert_eq!(
        lf_frame, crlf_frame,
        "CRLF scan diverged from LF (offset drift): LF={lf_frame:?} CRLF={crlf_frame:?}"
    );
}

#[tokio::test]
async fn discover_go_finds_exported_functions_and_methods() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("parser.go"),
        "package parser\n\
         \n\
         func ParsePacket(data []byte, offset int) bool {\n\
         \tif len(data) == 0 {\n\
         \t\treturn false\n\
         \t}\n\
         \treturn data[0] == 0x7f && offset >= 0\n\
         }\n\
         \n\
         func (d *Decoder) DecodeFrame(buf []byte) error {\n\
         \tif d.strict && len(buf) > 0 {\n\
         \t\treturn nil\n\
         \t}\n\
         \treturn nil\n\
         }\n\
         \n\
         func helper(x int) int { return x + 1 }\n\
         func main() {}\n\
         func init() {}\n\
         func NoParams() int { return 42 }\n",
    )
    .unwrap();
    // Test files are not fuzz-target sources: the scanner skips them.
    std::fs::write(
        dir.path().join("parser_test.go"),
        "package parser\n\
         \n\
         import \"testing\"\n\
         \n\
         func TestParsePacket(t *testing.T) {}\n",
    )
    .unwrap();

    let inv = hf_discovery::discover(dir.path(), TargetLanguage::Go)
        .await
        .expect("go discovery should succeed");

    // Every candidate is stamped with the Go language.
    assert!(
        !inv.candidates.is_empty()
            && inv
                .candidates
                .iter()
                .all(|c| c.language == TargetLanguage::Go),
        "all candidates must carry TargetLanguage::Go"
    );

    let ranked: Vec<&str> = inv.ranked().iter().map(|c| c.symbol.as_str()).collect();
    assert!(
        ranked.contains(&"ParsePacket"),
        "exported parser must be ranked; got {ranked:?}"
    );
    assert!(
        ranked.contains(&"Decoder.DecodeFrame"),
        "exported method must be ranked under its receiver type; got {ranked:?}"
    );
    for skipped in ["helper", "main", "init", "NoParams", "TestParsePacket"] {
        assert!(
            !ranked.contains(&skipped),
            "{skipped} must not be a candidate; got {ranked:?}"
        );
    }

    let parse = inv
        .candidates
        .iter()
        .find(|c| c.symbol == "ParsePacket")
        .expect("ParsePacket should be discovered");
    assert_eq!(parse.kind, TargetKind::Parser);
}

/// The layout of the go.dev fuzzing tutorial: `main.go` and `reverse_test.go`,
/// both `package main`. The project's own fuzz test was never offered, so the
/// one bug the tutorial plants, which only that test's checks see, could not
/// be found.
#[tokio::test]
async fn discover_go_offers_a_projects_own_fuzz_tests() {
    let dir = tempfile::tempdir().unwrap();
    let write = |relative: &str, text: &str| {
        let path = dir.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(
        "main.go",
        "package main\n\nfunc main() {}\n\nfunc Reverse(s string) string {\n\treturn s\n}\n",
    );
    let fuzz_test = "package main\n\
         \n\
         import \"testing\"\n\
         \n\
         func TestReverse(t *testing.T) {}\n\
         \n\
         func FuzzReverse(f *testing.F) {\n\
         \tf.Add(\"Hello, world\")\n\
         \tf.Fuzz(func(t *testing.T, orig string) {\n\
         \t\tcheckReverse(t, orig)\n\
         \t})\n\
         }\n\
         \n\
         func FuzzPair(f *testing.F) {\n\
         \tf.Fuzz(func(t *testing.T, a string, n int) {})\n\
         }\n\
         \n\
         func CheckReverse(t *testing.T, orig string) {}\n";
    write("reverse_test.go", fuzz_test);
    // A dependency's fuzz tests are not the project's.
    write("vendor/dep/dep_test.go", fuzz_test);

    let inv = hf_discovery::discover(dir.path(), TargetLanguage::Go)
        .await
        .expect("go discovery should succeed");
    let found: Vec<(&str, TargetKind, String)> = inv
        .candidates
        .iter()
        .map(|c| (c.symbol.as_str(), c.kind, c.relative_file()))
        .collect();
    assert_eq!(
        found.len(),
        3,
        "the function and the two fuzz tests, nothing else of the test file: {found:?}"
    );
    let candidate = |symbol: &str| {
        inv.candidates
            .iter()
            .find(|c| c.symbol == symbol)
            .unwrap_or_else(|| panic!("{symbol} should be discovered; got {found:?}"))
    };
    assert_eq!(candidate("Reverse").kind, TargetKind::Function);
    let shipped = candidate("FuzzReverse");
    assert_eq!(shipped.kind, TargetKind::ShippedHarness);
    assert_eq!(shipped.relative_file(), "reverse_test.go");
    assert_eq!(shipped.location.line, 7);
    assert_eq!(
        shipped.signature.as_deref(),
        Some("func FuzzReverse(f *testing.F)")
    );
    assert_eq!(shipped.input_surface, InputSurface::Bytes);
    assert_eq!(shipped.rationale, "the project's own fuzz harness");
    // Two fuzz arguments are not one byte input.
    assert_eq!(candidate("FuzzPair").kind, TargetKind::ShippedHarness);
    assert_eq!(
        candidate("FuzzPair").input_surface,
        InputSurface::Structured
    );
}

#[tokio::test]
async fn discover_python_finds_defs_and_methods() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("codec.py"),
        "import struct\n\
         \n\
         \n\
         def parse_packet(data, offset=0):\n\
         \x20   if not data:\n\
         \x20       return None\n\
         \x20   while offset < len(data):\n\
         \x20       if data[offset] == 0x7f:\n\
         \x20           return data[offset:]\n\
         \x20       offset += 1\n\
         \x20   return None\n\
         \n\
         \n\
         async def fetch_payload(url, timeout=10):\n\
         \x20   return url\n\
         \n\
         \n\
         class Decoder:\n\
         \x20   @staticmethod\n\
         \x20   def load(raw, strict=False):\n\
         \x20       return raw\n\
         \n\
         \x20   def decode_frame(self, buf):\n\
         \x20       if self.strict and buf:\n\
         \x20           return buf\n\
         \x20       return None\n\
         \n\
         \x20   def _validate(self):\n\
         \x20       return True\n\
         \n\
         \n\
         def test_parse_packet():\n\
         \x20   assert parse_packet(b\"\\x7f\")\n",
    )
    .unwrap();

    let inv = hf_discovery::discover(dir.path(), TargetLanguage::Python)
        .await
        .expect("python discovery should succeed");

    assert!(
        !inv.candidates.is_empty()
            && inv
                .candidates
                .iter()
                .all(|c| c.language == TargetLanguage::Python),
        "all candidates must carry TargetLanguage::Python"
    );

    let ranked: Vec<&str> = inv.ranked().iter().map(|c| c.symbol.as_str()).collect();
    for expected in [
        "parse_packet",
        "fetch_payload",
        "Decoder.load",
        "Decoder.decode_frame",
    ] {
        assert!(
            ranked.contains(&expected),
            "{expected} must be ranked; got {ranked:?}"
        );
    }
    for skipped in ["Decoder._validate", "test_parse_packet"] {
        assert!(
            !ranked.contains(&skipped),
            "{skipped} must not be a candidate; got {ranked:?}"
        );
    }

    let parse = inv
        .candidates
        .iter()
        .find(|c| c.symbol == "parse_packet")
        .expect("parse_packet should be discovered");
    assert_eq!(parse.kind, TargetKind::Parser);
}

/// A directory whose name carries a source-file extension (legal on disk, e.g.
/// `pkg.go/`) must not abort discovery: the extension filter alone would let it
/// through to `read_to_string`, which fails with "is a directory". The scan
/// must skip it and still return the real candidate.
#[tokio::test]
async fn directory_named_like_source_file_does_not_abort_scan() {
    let project = tempfile::tempdir().unwrap();
    // A directory that looks like a Go source file.
    std::fs::create_dir(project.path().join("pkg.go")).unwrap();
    // A real Go source file with an exported, parameter-bearing function.
    std::fs::write(
        project.path().join("decode.go"),
        "package main\n\nfunc DecodeFrame(data []byte) int { return len(data) }\n",
    )
    .unwrap();

    let inv = hf_discovery::discover(project.path(), TargetLanguage::Go)
        .await
        .expect("discovery must not abort on a directory named like a source file");
    assert!(
        inv.candidates.iter().any(|c| c.symbol == "DecodeFrame"),
        "the real candidate must survive; got {:?}",
        inv.candidates.iter().map(|c| &c.symbol).collect::<Vec<_>>()
    );
}

/// c-ares `ares_platform.c` holds an 11,000-entry service table inside an
/// `#ifdef`; tree-sitter's error recovery nests one node per entry, so the
/// parse tree is tens of thousands of levels deep. A recursive walk overflows
/// the stack and aborts the whole process; the scan must finish and still
/// report the functions in the file.
#[tokio::test]
async fn a_parse_tree_tens_of_thousands_of_levels_deep_does_not_overflow_the_stack() {
    use std::fmt::Write as _;
    let project = tempfile::tempdir().unwrap();
    let mut src = String::from(
        "struct pvt { char *name; char **aliases; unsigned short port; char *proto; };\n\
         static struct pvt ports[] = {\n#ifdef USE_WELL_KNOWN\n",
    );
    for i in 0..10_000 {
        writeln!(src, "{{\"svc{i}\", {{NULL}}, {i}, \"tcp\"}},").unwrap();
    }
    src.push_str("#endif\n{NULL, {NULL}, 0, NULL}\n};\n");
    src.push_str(
        "int lookup_service(const char *data, unsigned long len) {\n\
         if (len > 2 && data[0] == 'x') return 1;\n  return 0;\n}\n",
    );
    std::fs::write(project.path().join("table.c"), src).unwrap();

    let inv = hf_discovery::discover(project.path(), TargetLanguage::C)
        .await
        .expect("discover should succeed on a deeply nested parse tree");
    assert!(
        inv.candidates.iter().any(|c| c.symbol == "lookup_service"),
        "the function after the table must still be found: {:?}",
        inv.candidates.iter().map(|c| &c.symbol).collect::<Vec<_>>()
    );
}

/// Real projects carry Latin-1 bytes in comments (c-ares `acountry.c` credits
/// an author with an accented name). Such a file is still C; its functions
/// must be discovered rather than the file being skipped.
#[tokio::test]
async fn a_source_file_with_latin1_comment_bytes_is_still_scanned() {
    let project = tempfile::tempdir().unwrap();
    let mut src = b"/* Copyright Gisle Vanem, Jos\xe9 */\n".to_vec();
    src.extend_from_slice(
        b"int decode_country(const unsigned char *data, unsigned long len) {\n\
          if (len > 1 && data[0] == 'c') return data[1];\n  return 0;\n}\n",
    );
    std::fs::write(project.path().join("acountry.c"), src).unwrap();

    let inv = hf_discovery::discover(project.path(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    assert!(
        inv.candidates.iter().any(|c| c.symbol == "decode_country"),
        "a Latin-1 comment must not hide the file's functions: {:?}",
        inv.candidates.iter().map(|c| &c.symbol).collect::<Vec<_>>()
    );
}

/// c-ares `inet_ntop.c` defines `ares_inet_ntop` twice, once per branch of
/// `#ifdef HAVE_INET_NTOP`. A target's id is derived from (project, file,
/// symbol), so two candidates would share one id: AI ranking then sees the
/// model echo the id twice and rejects the whole batch, and persistence keys
/// collide. Discovery must report one target per identity -- the definition
/// with the most logic, which is the one worth fuzzing.
#[tokio::test]
async fn a_function_defined_in_both_preprocessor_branches_is_one_target() {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("inet_ntop.c"),
        "#ifndef HAVE_INET_NTOP\n\
         const char *ares_inet_ntop(int af, const void *src, char *dst, unsigned size) {\n\
           if (af == 2) { if (size < 16) return 0; return dst; }\n\
           if (af == 10) { if (size < 46) return 0; return dst; }\n\
           return 0;\n\
         }\n\
         #else\n\
         const char *ares_inet_ntop(int af, const void *src, char *dst, unsigned size) {\n\
           return inet_ntop(af, src, dst, size);\n\
         }\n\
         #endif\n",
    )
    .unwrap();

    let inv = hf_discovery::discover(project.path(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let defs: Vec<_> = inv
        .candidates
        .iter()
        .filter(|c| c.symbol == "ares_inet_ntop")
        .collect();
    assert_eq!(defs.len(), 1, "one target per (file, symbol): {defs:?}");
    assert_eq!(defs[0].location.line, 2, "the fuller definition is kept");
    let mut ids: Vec<_> = inv.candidates.iter().map(|c| c.id).collect();
    let total = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), total, "target ids must be unique");
}

/// The signature is shown to operators and in reports and work orders; it
/// read `*ares_inet_ntop(int af, ...)`, without the return type, because it
/// was the declarator alone.
#[tokio::test]
async fn a_c_signature_carries_its_return_type() {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("inet.c"),
        "const char *\nares_inet_ntop(int af, const void *src, char *dst, unsigned size)\n{\n  return dst;\n}\n\
         int ares_create_query(const char *name, int dnsclass) { return name[0] + dnsclass; }\n",
    )
    .unwrap();

    let inv = hf_discovery::discover(project.path(), TargetLanguage::C)
        .await
        .expect("discover should succeed");
    let signature = |symbol: &str| {
        inv.candidates
            .iter()
            .find(|c| c.symbol == symbol)
            .and_then(|c| c.signature.clone())
            .unwrap_or_default()
    };
    assert_eq!(
        signature("ares_inet_ntop"),
        "const char * ares_inet_ntop(int af, const void *src, char *dst, unsigned size)"
    );
    assert_eq!(
        signature("ares_create_query"),
        "int ares_create_query(const char *name, int dnsclass)"
    );
}

/// A fuzz directory is where a project keeps its harnesses, so the penalty for
/// auxiliary directories must not cost a shipped fuzz test its score there.
#[tokio::test]
async fn a_shipped_fuzz_test_scores_the_same_in_a_fuzz_directory_as_at_the_root() {
    let mut scores = Vec::new();
    for directory in ["", "fuzz/"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{directory}reverse_test.go"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            path,
            "package main\n\nimport \"testing\"\n\nfunc FuzzReverse(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, orig string) {})\n}\n",
        )
        .unwrap();
        let inv = hf_discovery::discover(dir.path(), TargetLanguage::Go)
            .await
            .unwrap();
        let shipped = inv
            .candidates
            .iter()
            .find(|candidate| candidate.symbol == "FuzzReverse")
            .unwrap_or_else(|| panic!("{directory:?}: {:?}", inv.candidates));
        scores.push(shipped.fit_score);
    }
    assert!(
        (scores[0] - scores[1]).abs() < f64::EPSILON,
        "root {} and fuzz/ {} differ",
        scores[0],
        scores[1]
    );
}
