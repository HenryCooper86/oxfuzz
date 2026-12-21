//! The fuzz tests a Go test file defines.
//!
//! Discovery (`hf-discovery`) offers each one as a harness the project ships,
//! and the harness build (`hf-harness`) reads the type of its fuzz argument
//! from the same text. Both read it here so the two never disagree.
//!
//! The scan is lexical and conservative: a fuzz test is a package-level
//! `func FuzzXxx(f *testing.F)` that starts a line, as `gofmt` writes it. A
//! test the scan misses is not offered; it is never offered wrongly.

/// Longest fuzz test name accepted. The name becomes part of a test-name
/// pattern and of directory names.
const MAX_NAME_BYTES: usize = 128;

/// One fuzz test of a Go test file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoFuzzTest {
    /// The test's name, `Fuzz` included.
    pub name: String,
    /// The 1-based line of its declaration.
    pub line: usize,
    /// The declaration line without its opening brace.
    pub signature: String,
    /// The Go types of the fuzz arguments: the parameters of the function
    /// passed to `f.Fuzz` after its `*testing.T`. `None` when the test passes
    /// something other than a function literal, so the types cannot be read.
    pub arguments: Option<Vec<String>>,
}

/// Whether `file_name` is a Go test file.
#[must_use]
pub fn is_test_file(file_name: &str) -> bool {
    file_name.ends_with("_test.go")
}

/// Whether `name` is a fuzz test name this path accepts: `Fuzz` alone, or
/// followed by ASCII letters, digits, or underscores, the first of them not a
/// lowercase letter (Go's own rule for a test name).
#[must_use]
pub fn is_fuzz_test_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
        && name.strip_prefix("Fuzz").is_some_and(|rest| {
            !rest.starts_with(|first: char| first.is_ascii_lowercase())
                && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// The fuzz tests `source` defines, in file order.
#[must_use]
pub fn fuzz_tests(source: &str) -> Vec<GoFuzzTest> {
    let lines: Vec<&str> = source.lines().collect();
    let mut tests = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let Some((name, receiver)) = declaration(line) else {
            continue;
        };
        // The body ends at the first closing brace that starts a line.
        let body: Vec<&str> = lines[index + 1..]
            .iter()
            .take_while(|line| !line.starts_with('}'))
            .copied()
            .collect();
        tests.push(GoFuzzTest {
            name: name.to_owned(),
            line: index + 1,
            signature: line.trim_end().trim_end_matches('{').trim_end().to_owned(),
            arguments: callback_arguments(&body.join("\n"), receiver),
        });
    }
    tests
}

/// The test name and the name of its `*testing.F` parameter, when `line`
/// declares a fuzz test.
fn declaration(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("func ")?;
    let (name, rest) = rest.split_once('(')?;
    if !is_fuzz_test_name(name) {
        return None;
    }
    let (parameters, _) = rest.split_once(')')?;
    let mut words = parameters.split_whitespace();
    let (receiver, kind) = (words.next()?, words.next()?);
    (kind == "*testing.F" && words.next().is_none()).then_some((name, receiver))
}

/// The types of the fuzz arguments of the function literal `body` passes to
/// `<receiver>.Fuzz`.
fn callback_arguments(body: &str, receiver: &str) -> Option<Vec<String>> {
    let (_, callback) = body.split_once(&format!("{receiver}.Fuzz(func("))?;
    let (parameters, _) = callback.split_once(')')?;
    let pieces: Vec<Vec<&str>> = parameters
        .split(',')
        .map(|piece| piece.split_whitespace().collect())
        .collect();
    // `a, b string` gives `a` the type that follows it; an unnamed list is
    // one type per piece.
    let named = pieces.iter().any(|words| words.len() == 2);
    let mut types = Vec::with_capacity(pieces.len());
    let mut following: Option<&str> = None;
    for words in pieces.iter().rev() {
        match (words.as_slice(), named) {
            ([_, kind], true) | ([kind], false) => following = Some(kind),
            ([_], true) => {}
            _ => return None,
        }
        types.push(following?);
    }
    types.reverse();
    let (first, arguments) = types.split_first()?;
    (*first == "*testing.T").then(|| arguments.iter().map(|kind| (*kind).to_owned()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fuzz test of the go.dev fuzzing tutorial.
    const TUTORIAL: &str = "package main\n\
        \n\
        import (\n\
        \t\"testing\"\n\
        \t\"unicode/utf8\"\n\
        )\n\
        \n\
        func FuzzReverse(f *testing.F) {\n\
        \ttestcases := []string{\"Hello, world\", \" \", \"!12345\"}\n\
        \tfor _, tc := range testcases {\n\
        \t\tf.Add(tc) // Use f.Add to provide a seed corpus\n\
        \t}\n\
        \tf.Fuzz(func(t *testing.T, orig string) {\n\
        \t\trev := Reverse(orig)\n\
        \t\tif utf8.ValidString(orig) && !utf8.ValidString(rev) {\n\
        \t\t\tt.Errorf(\"Reverse produced invalid UTF-8 string %q\", rev)\n\
        \t\t}\n\
        \t})\n\
        }\n";

    #[test]
    fn the_tutorial_fuzz_test_is_read_with_its_one_string_argument() {
        assert_eq!(
            fuzz_tests(TUTORIAL),
            [GoFuzzTest {
                name: "FuzzReverse".to_owned(),
                line: 8,
                signature: "func FuzzReverse(f *testing.F)".to_owned(),
                arguments: Some(vec!["string".to_owned()]),
            }]
        );
    }

    #[test]
    fn every_fuzz_test_of_a_file_is_read_and_nothing_else() {
        let source = "package wire\n\
            func TestParse(t *testing.T) {}\n\
            func BenchmarkParse(b *testing.B) {}\n\
            func FuzzParse(f *testing.F) {\n\
            \tf.Fuzz(func(t *testing.T, data []byte) {\n\
            \t\tParse(data)\n\
            \t})\n\
            }\n\
            func helper(f *testing.F) {}\n\
            func FuzzPair(fz *testing.F) {\n\
            \tfz.Fuzz(func(_ *testing.T, name, value string, n int) {})\n\
            }\n\
            func FuzzShared(f *testing.F) {\n\
            \tf.Fuzz(check)\n\
            }\n\
            func FuzzUnnamed(f *testing.F) {\n\
            \tf.Fuzz(func(*testing.T, []byte) {})\n\
            }\n";
        let tests = fuzz_tests(source);
        let read: Vec<(&str, usize, Option<Vec<&str>>)> = tests
            .iter()
            .map(|test| {
                (
                    test.name.as_str(),
                    test.line,
                    test.arguments
                        .as_ref()
                        .map(|kinds| kinds.iter().map(String::as_str).collect()),
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                ("FuzzParse", 4, Some(vec!["[]byte"])),
                ("FuzzPair", 10, Some(vec!["string", "string", "int"])),
                // A named function is passed: its parameters are not here.
                ("FuzzShared", 13, None),
                ("FuzzUnnamed", 16, Some(vec!["[]byte"])),
            ]
        );
    }

    #[test]
    fn only_package_level_fuzz_tests_with_a_plain_name_count() {
        for not_a_fuzz_test in [
            // Go requires the character after `Fuzz` not to be lowercase.
            "func Fuzzy(f *testing.F) {}\n",
            "func FuzzX(t *testing.T) {}\n",
            "func FuzzX(f *testing.F, extra int) {}\n",
            "func (s *Suite) FuzzX(f *testing.F) {}\n",
            "\tfunc FuzzX(f *testing.F) {}\n",
            "// func FuzzX(f *testing.F) {}\n",
            "func FuzzX$(f *testing.F) {}\n",
        ] {
            assert!(fuzz_tests(not_a_fuzz_test).is_empty(), "{not_a_fuzz_test}");
        }
        assert!(is_fuzz_test_name("FuzzReverse"));
        assert!(is_fuzz_test_name("Fuzz_reverse"));
        assert!(is_fuzz_test_name("Fuzz2"));
        // `go test` accepts a test named exactly `Fuzz`.
        assert!(is_fuzz_test_name("Fuzz"));
        assert!(!is_fuzz_test_name("Fuzzy"));
        assert!(!is_fuzz_test_name("Reverse"));
        let bare = fuzz_tests(
            "func Fuzz(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, data []byte) {})\n}\n",
        );
        assert_eq!(bare.len(), 1);
        assert_eq!(bare[0].name, "Fuzz");
        assert!(!is_fuzz_test_name(&format!("Fuzz{}", "A".repeat(200))));
        assert!(is_test_file("reverse_test.go"));
        assert!(!is_test_file("reverse.go"));
    }
}
