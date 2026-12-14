//! How a project uses a target, read from its own sources.

use hf_core::target::TargetLanguage;
use hf_discovery::usage::{
    call_sites, handle_functions, parameter_types, type_definition, HandleRole,
};

const PARSER_TEST: &str = r#"
#include "parser.h"
int parser_feed(struct parser *p, const char *data, size_t len);

static int check(const char *text) {
  struct parser *p = parser_new(0);
  int rc = parser_feed(p, text, strlen(text));
  parser_free(p);
  return rc;
}

/* parser_feed(p, "comment", 7); */
static const char *doc = "parser_feed(p, data, len)";

int parser_feed(struct parser *p, const char *data, size_t len) {
  if (len > 4) return parser_feed(p, data + 4, len - 4);
  return 0;
}
"#;

#[test]
fn a_call_is_shown_inside_the_function_that_makes_it() {
    let sites = call_sites(PARSER_TEST, TargetLanguage::C, "parser_feed");
    assert_eq!(sites.len(), 1, "{sites:#?}");
    assert_eq!(sites[0].function, "check");
    assert_eq!(sites[0].line, 7);
    assert_eq!(sites[0].first_line, 5);
    // The setup and the cleanup are what a harness has to copy.
    assert!(sites[0].text.contains("parser_new(0)"));
    assert!(sites[0].text.contains("parser_free(p)"));
}

#[test]
fn a_long_caller_is_cut_around_the_call() {
    let filler = "  step();\n".repeat(60);
    let source = format!("void run(void) {{\n{filler}  parse(1);\n{filler}}}\n");
    let sites = call_sites(&source, TargetLanguage::C, "parse");
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].line, 62);
    assert!(sites[0].text.lines().count() <= 40, "{}", sites[0].text);
    assert!(sites[0].text.starts_with("void run(void) {"));
    assert!(sites[0].text.contains("  parse(1);"));
}

#[test]
fn a_cpp_method_call_matches_the_last_segment_of_the_symbol() {
    let source = "void run() {\n  Reader reader(opts);\n  reader.parse(text, root);\n}\n";
    for symbol in ["Json::Reader::parse", "parse"] {
        let sites = call_sites(source, TargetLanguage::Cpp, symbol);
        assert_eq!(sites.len(), 1, "{symbol}");
        assert_eq!(sites[0].function, "run");
    }
}

#[test]
fn only_project_types_are_taken_from_a_signature() {
    assert_eq!(
        parameter_types(
            "parser_feed(struct parser *p, const uint8_t *data, size_t len, parse_opts opts, \
             unsigned char **out, void (*done)(int))"
        ),
        ["parser", "parse_opts"]
    );
    assert!(parameter_types("f(void)").is_empty());
    assert!(parameter_types("f").is_empty());
    assert_eq!(
        parameter_types("Reader::parse(const std::string &text, Value &root)"),
        ["Value"]
    );
}

#[test]
fn a_type_definition_is_found_by_tag_and_by_typedef() {
    let source = "struct other { int x; };\n\
                  struct parser {\n  int depth;\n};\n\
                  typedef struct {\n  int strict;\n} parse_opts;\n\
                  typedef struct opaque opaque;\n";
    assert_eq!(
        type_definition(source, TargetLanguage::C, "parser").as_deref(),
        Some("struct parser {\n  int depth;\n};")
    );
    assert_eq!(
        type_definition(source, TargetLanguage::C, "parse_opts").as_deref(),
        Some("typedef struct {\n  int strict;\n} parse_opts;")
    );
    // A forward declaration says nothing about the fields.
    assert_eq!(type_definition(source, TargetLanguage::C, "opaque"), None);
}

#[test]
fn functions_that_make_and_release_a_handle_are_told_apart() {
    let header = "typedef struct parser parser;\n\
                  parser *parser_new(int flags);\n\
                  void parser_free(parser *p);\n\
                  void parser_unref(parser *p);\n\
                  int parser_feed(parser *p, const char *data);\n\
                  int parser_count(void);\n";
    let found = handle_functions(header, TargetLanguage::C, "parser");
    let named: Vec<_> = found
        .iter()
        .map(|function| (function.role, function.declaration.as_str()))
        .collect();
    assert_eq!(
        named,
        [
            (HandleRole::Creates, "parser *parser_new(int flags);"),
            (HandleRole::Releases, "void parser_free(parser *p);"),
            (HandleRole::Releases, "void parser_unref(parser *p);"),
        ]
    );
}

#[test]
fn an_unsupported_language_and_broken_source_yield_nothing() {
    assert!(call_sites("fn main() { f(); }", TargetLanguage::Rust, "f").is_empty());
    assert!(call_sites("void ((((", TargetLanguage::C, "f").is_empty());
    assert!(call_sites("void g(void) { f(); }", TargetLanguage::C, "").is_empty());
}

/// Nested calls used to cost the cube of their depth.
#[test]
fn deeply_nested_calls_are_searched_in_reasonable_time() {
    let depth = 4000;
    let source = format!(
        "int outer(int x) {{ return {}x{}; }}\n",
        "f(".repeat(depth),
        ")".repeat(depth)
    );
    let started = std::time::Instant::now();
    let sites = call_sites(&source, TargetLanguage::C, "f");
    assert_eq!(sites.len(), 1);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}
