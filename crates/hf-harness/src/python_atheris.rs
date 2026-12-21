//! Python (Atheris) harness: the fixed template, its lint, and the
//! syntax-only build.
//!
//! The supported target class is a top-level synchronous function of an
//! importable pure-Python module whose required parameters each take
//! `bytes`, `str`, `int`, `float`, or `bool`. One `bytes` or `str` parameter
//! gets the fuzz input itself; any other accepted list is filled from the
//! input by `atheris.FuzzedDataProvider`. Pure-Python third-party packages
//! the project vendors under `vendor/python` are importable. The harness is
//! generated from the selected function alone, with
//! no model call, and the lint accepts nothing but that generated text: a
//! Python harness runs with the interpreter's full power the moment it is
//! imported, so there is no reviewed subset of edits to allow yet.
//! See `docs/design/python-atheris-fuzzing-design.md`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use hf_core::error::ClassifiedError;
use hf_core::harness::BuildCommand;
use hf_core::target::{TargetCandidate, TargetKind};

use crate::lint::{LintFinding, LintSeverity};

/// The harness source file written at the workspace root for the build.
pub const HARNESS_FILE: &str = "harness.py";

/// The directive line that records what the harness fuzzes:
/// `# oxfuzz:python-target <root> <module>:<function> <types>`, where
/// `<types>` is the comma-separated list of what each required parameter
/// takes (`bytes`, `str`, `int`, `float`, `bool`).
pub const TARGET_DIRECTIVE: &str = "# oxfuzz:python-target ";

/// The directory beside a run's harness script that holds the run's retained
/// project sources. When it exists the script imports from it, so a run and
/// its historical replay use the sources captured at run start.
pub const RETAINED_SOURCES_DIR: &str = "source-context";

/// Where a project keeps the pure-Python third-party packages its modules
/// import (`pip install --target vendor/python ...`). The directory is
/// staged with the project like any other source and is searched after the
/// project's own import root. Nothing is installed or downloaded.
pub const VENDORED_PACKAGES_DIR: &str = "vendor/python";

/// The most bytes a `bytes` or `str` argument that is not the last one
/// takes; the last one takes whatever input is left.
const MAX_INNER_ARGUMENT_BYTES: u32 = 4096;

/// A source directory that is itself the import root (`src/pkg/mod.py` is the
/// module `pkg.mod`).
const SOURCE_ROOT: &str = "src";

/// Marks "the project root is the import root" in the directive.
const PROJECT_ROOT_MARK: &str = ".";

/// Parses the harness and the selected module without importing either, then
/// installs the harness as an executable script. Importing is execution and
/// waits for the smoke approval; a syntax error fails here instead.
const BUILD_SCRIPT: &str = r#"import ast, os, shutil, sys
harness, output, base = sys.argv[1], sys.argv[2], sys.argv[3]
def check(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), path)
check(harness)
candidates = [base + ".py", os.path.join(base, "__init__.py")]
found = [path for path in candidates if os.path.isfile(path)]
if not found:
    sys.exit("oxfuzz: the selected module is not in the staged project: " + " or ".join(candidates))
check(found[0])
shutil.copyfile(harness, output)
os.chmod(output, 0o755)
"#;

const KEYWORDS: [&str; 35] = [
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

fn invalid(message: String) -> ClassifiedError {
    ClassifiedError::Validation(message)
}

/// What the fuzz callback hands the selected function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonInputKind {
    /// The raw fuzz input.
    Bytes,
    /// The input decoded as UTF-8 with replacement.
    Text,
    /// A signed 64-bit integer taken from the input.
    Int,
    /// A float taken from the input, including infinities and NaN.
    Float,
    /// One bit of the input.
    Bool,
    /// Nothing: the function is the callback of a harness script the project
    /// ships, and the script runs as it is. The only entry of its list.
    Script,
}

impl PythonInputKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Text => "str",
            Self::Int => "int",
            Self::Float => "float",
            Self::Bool => "bool",
            Self::Script => "script",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "bytes" => Some(Self::Bytes),
            "str" => Some(Self::Text),
            "int" => Some(Self::Int),
            "float" => Some(Self::Float),
            "bool" => Some(Self::Bool),
            "script" => Some(Self::Script),
            _ => None,
        }
    }

    /// The expression that takes this argument from the data provider. The
    /// last parameter takes all remaining input when it is bytes or text.
    fn consume(self, last: bool) -> String {
        let length = if last {
            "provider.remaining_bytes()".to_owned()
        } else {
            format!("provider.ConsumeIntInRange(0, {MAX_INNER_ARGUMENT_BYTES})")
        };
        match self {
            Self::Bytes => format!("provider.ConsumeBytes({length})"),
            Self::Text => format!("provider.ConsumeUnicodeNoSurrogates({length})"),
            Self::Int => "provider.ConsumeInt(8)".to_owned(),
            Self::Float => "provider.ConsumeFloat()".to_owned(),
            Self::Bool => "provider.ConsumeBool()".to_owned(),
            // Rendered whole by `render_script`; no argument is decoded.
            Self::Script => String::new(),
        }
    }
}

/// The function one harness fuzzes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonTarget {
    /// The import root relative to the project root: empty or `src`.
    pub root: String,
    /// The dotted module path, e.g. `pkg.frames`.
    pub module: String,
    /// The top-level function name.
    pub function: String,
    /// What each of the function's required parameters takes, in order.
    pub inputs: Vec<PythonInputKind>,
    /// Exception classes the target's own module defines, which the harness
    /// catches as the target's deliberate rejection of an input
    /// ([`module_errors`]). Empty: every exception is a finding.
    pub expected_errors: Vec<String>,
    /// Whether the function is a generator (its body yields): the harness
    /// iterates the result, since calling a generator runs none of it.
    pub consume: bool,
}

impl PythonTarget {
    /// The module's path below the workspace without a suffix, e.g.
    /// `src/pkg/frames`; the module is that path plus `.py`, or the package
    /// `__init__.py` inside it.
    #[must_use]
    pub fn module_base(&self) -> String {
        let module = self.module.replace('.', "/");
        if self.root.is_empty() {
            module
        } else {
            format!("{}/{module}", self.root)
        }
    }
}

/// Whether `text` is an ASCII Python identifier that is not a keyword.
#[must_use]
pub fn is_identifier(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
        && !KEYWORDS.contains(&text)
}

/// The import root and dotted module path of a project-relative `.py` file.
///
/// # Errors
/// Returns `ClassifiedError::Validation` when the path is not a `.py` file
/// whose every component is an importable name.
pub fn module_of(relative_file: &Path) -> Result<(String, String), ClassifiedError> {
    let refuse = || {
        invalid(format!(
            "'{}' is not importable as a module: every path component must be a Python \
             identifier and the file must end in .py",
            relative_file.display()
        ))
    };
    if relative_file.extension().and_then(|value| value.to_str()) != Some("py") {
        return Err(refuse());
    }
    let mut parts = Vec::new();
    for component in relative_file.with_extension("").components() {
        let std::path::Component::Normal(part) = component else {
            return Err(refuse());
        };
        parts.push(part.to_str().ok_or_else(refuse)?.to_owned());
    }
    let root = if parts.len() > 1 && parts[0] == SOURCE_ROOT {
        parts.remove(0);
        SOURCE_ROOT.to_owned()
    } else {
        String::new()
    };
    if parts.last().is_some_and(|last| last == "__init__") {
        parts.pop();
    }
    if parts.is_empty() || !parts.iter().all(|part| is_identifier(part)) {
        return Err(refuse());
    }
    Ok((root, parts.join(".")))
}

/// Split a parameter list on its top-level commas.
fn split_parameters(parameters: &str) -> Vec<String> {
    let mut depth = 0_i32;
    let mut current = String::new();
    let mut out = Vec::new();
    for character in parameters.chars() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(current.trim().to_owned());
                current.clear();
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_owned());
    }
    out
}

/// The text between the first `(` and its matching `)`.
fn parameter_list(signature: &str) -> Option<&str> {
    let open = signature.find('(')?;
    let mut depth = 0_i32;
    for (offset, character) in signature[open..].char_indices() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&signature[open + 1..open + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

/// What each of the selected function's required parameters takes, read
/// from its `def` line.
///
/// # Errors
/// Returns `ClassifiedError::Validation` naming the reason the function is
/// outside the supported class.
pub fn input_kinds(signature: &str, symbol: &str) -> Result<Vec<PythonInputKind>, ClassifiedError> {
    let signature = signature.trim();
    if signature.starts_with("async ") {
        return Err(invalid(format!(
            "{symbol} is an async function; the Python harness calls synchronous functions only"
        )));
    }
    let parameters = parameter_list(signature).ok_or_else(|| {
        invalid(format!(
            "the parameter list of {symbol} does not fit on its def line, so its input type \
             cannot be read"
        ))
    })?;
    let mut required = Vec::new();
    let mut keyword_only = false;
    for parameter in split_parameters(parameters) {
        if parameter == "/" {
            continue;
        }
        if parameter == "*" {
            keyword_only = true;
            continue;
        }
        if parameter.starts_with('*') {
            // *args and **kwargs take nothing by default.
            keyword_only = true;
            continue;
        }
        if parameter.contains('=') {
            continue;
        }
        if keyword_only {
            return Err(invalid(format!(
                "{symbol} has the required keyword-only parameter '{parameter}'; the Python \
                 harness passes positional arguments"
            )));
        }
        required.push(parameter);
    }
    if required.is_empty() {
        return Err(invalid(format!(
            "{symbol} has no required parameter for the fuzz input to go to"
        )));
    }
    required
        .iter()
        .map(|parameter| {
            let annotation = parameter.split_once(':').map(|(_, kind)| kind.trim());
            match annotation {
                None | Some("bytes" | "bytearray" | "memoryview") => Ok(PythonInputKind::Bytes),
                Some("str") => Ok(PythonInputKind::Text),
                Some("int") => Ok(PythonInputKind::Int),
                Some("float") => Ok(PythonInputKind::Float),
                Some("bool") => Ok(PythonInputKind::Bool),
                Some(other) => Err(invalid(format!(
                    "{symbol} takes '{other}'; the Python harness supports parameters that are \
                     bytes, str, int, float, bool, or unannotated"
                ))),
            }
        })
        .collect()
}

/// The harness target of a discovered Python candidate.
///
/// # Errors
/// Returns `ClassifiedError::Validation` when the candidate is outside the
/// supported class (a method, an async function, an unsupported parameter
/// list, or a file that is not importable by path).
pub fn target_of(candidate: &TargetCandidate) -> Result<PythonTarget, ClassifiedError> {
    let symbol = candidate.symbol.as_str();
    if symbol.contains('.') {
        return Err(invalid(format!(
            "{symbol} is a method; the Python harness supports top-level functions, because a \
             method needs an object the harness cannot construct"
        )));
    }
    if !is_identifier(symbol) {
        return Err(invalid(format!("'{symbol}' is not a Python function name")));
    }
    let (root, module) = module_of(Path::new(&candidate.relative_file()))?;
    let signature = candidate.signature.as_deref().ok_or_else(|| {
        invalid(format!(
            "{symbol} has no recorded signature to read its input type from"
        ))
    })?;
    let inputs = if candidate.kind == TargetKind::ShippedHarness {
        vec![PythonInputKind::Script]
    } else {
        input_kinds(signature, symbol)?
    };
    Ok(PythonTarget {
        root,
        module,
        function: symbol.to_owned(),
        inputs,
        expected_errors: Vec::new(),
        consume: false,
    })
}

/// The directive token that marks a generator target, iterated by the harness.
const CONSUME_MARK: &str = "consume";

/// Most exception classes one harness catches.
const MAX_EXPECTED_ERRORS: usize = 8;

/// Built-in exceptions that say an input was bad, which a module may raise
/// on purpose to reject one (tomli's nesting limit is `raise
/// RecursionError(...)`). An explicit `raise` of one of these in the target
/// module makes it expected. The others stay findings however they are
/// raised: a module raises `TypeError`, `KeyError` or `IndexError` for API
/// misuse or internal control flow, not to reject input the harness passes,
/// and `AssertionError` or a bare `Exception` is never a contract.
const BUILTIN_REJECTIONS: [&str; 6] = [
    "ValueError",
    "RecursionError",
    "OverflowError",
    "UnicodeError",
    "UnicodeDecodeError",
    "EOFError",
];

/// The exceptions a module uses to reject an input on purpose: the classes
/// it defines at top level whose name, or a base's, ends in `Error` or
/// `Exception` (`class TOMLDecodeError(ValueError):`), then the
/// built-in input errors (`ValueError`, `RecursionError`, `OverflowError`,
/// `UnicodeError`, `UnicodeDecodeError`, `EOFError`) it raises explicitly.
/// A built-in such as
/// `IndexError` that the module never raises itself stays a finding.
#[must_use]
pub fn module_errors(module_source: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for line in module_source.lines() {
        let Some(rest) = line.strip_prefix("class ") else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let bases = rest[name.len()..]
            .trim_start()
            .strip_prefix('(')
            .and_then(|bases| bases.split_once(')'))
            .map_or("", |(bases, _)| bases);
        let error_like = |word: &str| {
            let word = word.trim().rsplit('.').next().unwrap_or_default();
            word.ends_with("Error") || word.ends_with("Exception")
        };
        if is_identifier(&name)
            && (error_like(&name) || bases.split(',').any(error_like))
            && !found.contains(&name)
            && found.len() < MAX_EXPECTED_ERRORS
        {
            found.push(name);
        }
    }
    // Error classes a module imports by name (`from .reader import Reader,
    // ReaderError`) are in its namespace too.
    for line in module_source.lines() {
        let Some(rest) = line.strip_prefix("from ") else {
            continue;
        };
        let Some((_, names)) = rest.split_once(" import ") else {
            continue;
        };
        for name in names.trim_matches(|c| c == '(' || c == ')').split(',') {
            let name = name.split(" as ").last().unwrap_or_default().trim();
            if is_identifier(name)
                && (name.ends_with("Error") || name.ends_with("Exception"))
                && !found.iter().any(|seen| seen == name)
                && found.len() < MAX_EXPECTED_ERRORS
            {
                found.push(name.to_owned());
            }
        }
    }
    for line in module_source.lines() {
        let Some(rest) = line.trim_start().strip_prefix("raise ") else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if BUILTIN_REJECTIONS.contains(&name.as_str())
            && !found.contains(&name)
            && found.len() < MAX_EXPECTED_ERRORS
        {
            found.push(name);
        }
    }
    found
}

/// Whether the top-level function `name` in `module_source` is a generator:
/// its body contains a `yield`. Calling a generator runs none of its body
/// (`PyYAML`'s `yaml.parse`), so the harness iterates the result.
#[must_use]
pub fn is_generator_function(module_source: &str, name: &str) -> bool {
    let mut lines = module_source.lines();
    let header = [format!("def {name}("), format!("async def {name}(")];
    if !lines.any(|line| {
        header
            .iter()
            .any(|header| line.starts_with(header.as_str()))
    }) {
        return false;
    }
    // The indentation of a nested def or class whose body is being skipped: a
    // `yield` there makes the nested function a generator, not this one.
    let mut nested: Option<usize> = None;
    let mut in_string: Option<&str> = None;
    for line in lines {
        let trimmed = line.trim_start();
        if in_string.is_none()
            && !line.is_empty()
            && trimmed.len() == line.len()
            && !trimmed.starts_with('#')
        {
            // The next top-level statement ends the function body.
            if !trimmed.starts_with(')') {
                break;
            }
        }
        let indent = line.len() - trimmed.len();
        if in_string.is_none() {
            if let Some(at) = nested {
                if trimmed.is_empty() || indent > at {
                    continue;
                }
                nested = None;
            }
            if ["def ", "async def ", "class "]
                .iter()
                .any(|keyword| trimmed.starts_with(keyword))
            {
                nested = Some(indent);
                continue;
            }
        }
        let code = code_outside_strings(line, &mut in_string);
        if code
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word == "yield")
        {
            return true;
        }
    }
    false
}

/// `line` without its comment and the text of its string literals.
/// `triple` carries an unclosed triple-quoted string (a docstring) from one
/// line to the next.
fn code_outside_strings(line: &str, triple: &mut Option<&str>) -> String {
    let mut code = String::new();
    let mut rest = line;
    loop {
        if let Some(quote) = *triple {
            let Some(end) = rest.find(quote) else {
                return code;
            };
            rest = &rest[end + 3..];
            *triple = None;
            continue;
        }
        let Some((at, c)) = rest
            .char_indices()
            .find(|(_, c)| matches!(c, '#' | '"' | '\''))
        else {
            code.push_str(rest);
            return code;
        };
        code.push_str(&rest[..at]);
        if c == '#' {
            return code;
        }
        let triple_quote = if c == '"' { "\"\"\"" } else { "'''" };
        if rest[at..].starts_with(triple_quote) {
            *triple = Some(triple_quote);
            rest = &rest[at + 3..];
            continue;
        }
        // A one-line string runs to its closing quote, past escaped quotes.
        let mut escaped = false;
        let mut end = rest.len();
        for (offset, ch) in rest[at + 1..].char_indices() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == c {
                end = at + 1 + offset + 1;
                break;
            }
        }
        rest = &rest[end..];
    }
}

/// The sibling modules `module_source` star-imports with a single-dot
/// relative import (`from .error import *` gives `error`): their public
/// classes land in the target module's namespace, so their error classes are
/// the module's own rejections (`PyYAML`'s `YAMLError`).
#[must_use]
pub fn star_imported_modules(module_source: &str) -> Vec<String> {
    module_source
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("from .")?;
            let (module, names) = rest.split_once(" import ")?;
            (names.trim() == "*" && is_identifier(module)).then(|| module.to_owned())
        })
        .collect()
}

/// [`template`], catching the exception classes `module_source`, the target
/// module's text, defines ([`module_errors`]).
///
/// # Errors
/// See [`target_of`].
pub fn template_with_module(
    candidate: &TargetCandidate,
    module_source: Option<&str>,
) -> Result<String, ClassifiedError> {
    let mut target = target_of(candidate)?;
    if target.inputs == [PythonInputKind::Script] {
        return Ok(render(&target));
    }
    target.expected_errors = module_source.map(module_errors).unwrap_or_default();
    target.consume =
        module_source.is_some_and(|source| is_generator_function(source, &target.function));
    Ok(render(&target))
}

/// Render the harness script of one target. The text is a pure function of
/// the target, which is what lets [`lint`] hold a source to it exactly.
#[must_use]
pub fn render(target: &PythonTarget) -> String {
    if target.inputs == [PythonInputKind::Script] {
        return render_script(target);
    }
    let root_mark = if target.root.is_empty() {
        PROJECT_ROOT_MARK
    } else {
        target.root.as_str()
    };
    let import_root = if target.root.is_empty() {
        "_base".to_owned()
    } else {
        format!("os.path.join(_base, \"{}\")", target.root)
    };
    let kinds: Vec<&str> = target.inputs.iter().map(|kind| kind.as_str()).collect();
    let callback = match target.inputs.as_slice() {
        [PythonInputKind::Bytes] => {
            format!("\x20   oxfuzz_target.{}(data)\n", target.function)
        }
        [PythonInputKind::Text] => format!(
            "\x20   oxfuzz_target.{}(data.decode(\"utf-8\", \"replace\"))\n",
            target.function
        ),
        inputs => {
            let mut body = String::from("\x20   provider = atheris.FuzzedDataProvider(data)\n");
            let mut names = Vec::with_capacity(inputs.len());
            for (index, kind) in inputs.iter().enumerate() {
                let name = format!("a{index}");
                let _ = writeln!(
                    body,
                    "\x20   {name} = {}",
                    kind.consume(index + 1 == inputs.len())
                );
                names.push(name);
            }
            let _ = writeln!(
                body,
                "\x20   oxfuzz_target.{}({})",
                target.function,
                names.join(", ")
            );
            body
        }
    };
    // A generator's body runs only as it is iterated.
    let callback = if target.consume {
        let call_at = callback.rfind("    oxfuzz_target.").unwrap_or(0);
        let (head, call) = callback.split_at(call_at);
        let call = call.trim_start().trim_end();
        format!("{head}\x20   result = {call}\n\x20   for _ in result:\n\x20       pass\n")
    } else {
        callback
    };
    let callback = if target.expected_errors.is_empty() {
        callback
    } else {
        let caught = target
            .expected_errors
            .iter()
            .map(|name| {
                if BUILTIN_REJECTIONS.contains(&name.as_str()) {
                    format!("{name},")
                } else {
                    format!("oxfuzz_target.{name},")
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let mut indented = String::new();
        for line in callback.lines() {
            let _ = writeln!(indented, "    {line}");
        }
        format!("\x20   try:\n{indented}\x20   except ({caught}):\n\x20       pass\n")
    };
    let errors = if target.expected_errors.is_empty() {
        String::new()
    } else {
        format!(" {}", target.expected_errors.join(","))
    };
    let errors = if target.consume {
        format!("{errors} {CONSUME_MARK}")
    } else {
        errors
    };
    let vendored = VENDORED_PACKAGES_DIR
        .split('/')
        .map(|part| format!("\"{part}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{interpreter}\n\
         {directive}{root_mark} {module}:{function} {input}{errors}\n\
         import os\n\
         import sys\n\
         \n\
         _here = os.path.dirname(os.path.abspath(__file__))\n\
         _retained = os.path.join(_here, \"{retained}\")\n\
         _base = _retained if os.path.isdir(_retained) else _here\n\
         sys.path.insert(0, {import_root})\n\
         sys.path.insert(1, os.path.join(_base, {vendored}))\n\
         \n\
         import atheris\n\
         \n\
         with atheris.instrument_imports():\n\
         \x20   import {module} as oxfuzz_target\n\
         \n\
         \n\
         def TestOneInput(data):\n\
         {callback}\
         \n\
         \n\
         atheris.Setup(sys.argv, TestOneInput)\n\
         atheris.Fuzz()\n",
        interpreter = hf_engine::atheris::INTERPRETER_LINE,
        directive = TARGET_DIRECTIVE,
        module = target.module,
        function = target.function,
        input = kinds.join(","),
        retained = RETAINED_SOURCES_DIR,
    )
}

/// The harness that runs a script the project ships. The script calls
/// `atheris.Setup` and `atheris.Fuzz` itself with the engine's own arguments.
fn render_script(target: &PythonTarget) -> String {
    let root_mark = if target.root.is_empty() {
        PROJECT_ROOT_MARK
    } else {
        target.root.as_str()
    };
    let path = target
        .module_base()
        .split('/')
        .map(|part| format!("\"{part}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let import_root = if target.root.is_empty() {
        "_base".to_owned()
    } else {
        format!("os.path.join(_base, \"{}\")", target.root)
    };
    let vendored = VENDORED_PACKAGES_DIR
        .split('/')
        .map(|part| format!("\"{part}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{interpreter}\n\
         {directive}{root_mark} {module}:{function} {kind}\n\
         import os\n\
         import runpy\n\
         import sys\n\
         \n\
         _here = os.path.dirname(os.path.abspath(__file__))\n\
         _retained = os.path.join(_here, \"{retained}\")\n\
         _base = _retained if os.path.isdir(_retained) else _here\n\
         _script = os.path.join(_base, {path}) + \".py\"\n\
         sys.path.insert(0, os.path.dirname(_script))\n\
         sys.path.insert(1, {import_root})\n\
         sys.path.insert(2, os.path.join(_base, {vendored}))\n\
         \n\
         runpy.run_path(_script, run_name=\"__main__\")\n",
        interpreter = hf_engine::atheris::INTERPRETER_LINE,
        directive = TARGET_DIRECTIVE,
        module = target.module,
        function = target.function,
        kind = PythonInputKind::Script.as_str(),
        retained = RETAINED_SOURCES_DIR,
    )
}

/// The harness for a discovered candidate.
///
/// # Errors
/// See [`target_of`].
pub fn template(candidate: &TargetCandidate) -> Result<String, ClassifiedError> {
    Ok(render(&target_of(candidate)?))
}

/// The target a harness source records in its directive line.
///
/// # Errors
/// Returns `ClassifiedError::Validation` when the directive is missing or
/// malformed.
pub fn recorded_target(source: &str) -> Result<PythonTarget, ClassifiedError> {
    let malformed = || {
        invalid(format!(
            "the Python harness has no well-formed '{}<root> <module>:<function> <types>' line",
            TARGET_DIRECTIVE.trim_end()
        ))
    };
    let line = source
        .lines()
        .find_map(|line| line.strip_prefix(TARGET_DIRECTIVE))
        .ok_or_else(malformed)?;
    let fields: Vec<&str> = line.split(' ').collect();
    let (root, target, input, extra) = match fields.as_slice() {
        [root, target, input, extra @ ..] if extra.len() <= 2 => (root, target, input, extra),
        _ => return Err(malformed()),
    };
    let consume = extra.last() == Some(&CONSUME_MARK);
    let errors = match (extra, consume) {
        ([], _) | ([_], true) => None,
        ([errors], false) | ([errors, _], true) => Some(*errors),
        _ => return Err(malformed()),
    };
    let expected_errors: Vec<String> = match errors {
        None => Vec::new(),
        Some(errors) => {
            let names: Vec<String> = errors.split(',').map(str::to_owned).collect();
            if names.len() > MAX_EXPECTED_ERRORS || !names.iter().all(|name| is_identifier(name)) {
                return Err(malformed());
            }
            names
        }
    };
    let root = match *root {
        PROJECT_ROOT_MARK => String::new(),
        SOURCE_ROOT => SOURCE_ROOT.to_owned(),
        _ => return Err(malformed()),
    };
    let (module, function) = target.split_once(':').ok_or_else(malformed)?;
    if !module.split('.').all(is_identifier) || !is_identifier(function) {
        return Err(malformed());
    }
    let inputs = input
        .split(',')
        .map(PythonInputKind::parse)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(malformed)?;
    // A script runs whole: it is fed no argument and no exception of it is
    // expected.
    if inputs.contains(&PythonInputKind::Script) && (inputs.len() > 1 || !extra.is_empty()) {
        return Err(malformed());
    }
    Ok(PythonTarget {
        root,
        module: module.to_owned(),
        function: function.to_owned(),
        inputs,
        expected_errors,
        consume,
    })
}

/// Hold a harness source to the generated template of the selected function.
///
/// `symbol` is the selected function; empty skips the selection check (a
/// source linted without a target in hand).
#[must_use]
pub fn lint(source: &str, symbol: &str) -> Vec<LintFinding> {
    let finding = |line: usize, rule: &str, message: String| LintFinding {
        severity: LintSeverity::Error,
        rule: rule.to_owned(),
        message,
        line: u32::try_from(line).unwrap_or(u32::MAX),
    };
    let target = match recorded_target(source) {
        Ok(target) => target,
        Err(reason) => return vec![finding(1, "python-target-directive", reason.to_string())],
    };
    let mut findings = Vec::new();
    if !symbol.is_empty() && target.function != symbol {
        findings.push(finding(
            2,
            "python-target-mismatch",
            format!(
                "the harness fuzzes {}, but the selected function is {symbol}",
                target.function
            ),
        ));
    }
    let expected = render(&target);
    let mut expected_lines = expected.lines();
    let mut actual_lines = source.lines();
    let mut number = 0_usize;
    loop {
        number += 1;
        match (expected_lines.next(), actual_lines.next()) {
            (None, None) => break,
            (Some(expected), Some(actual)) if expected == actual.trim_end() => {}
            (None, Some(actual)) if actual.trim().is_empty() => {}
            _ => {
                findings.push(finding(
                    number,
                    "python-fixed-template",
                    format!(
                        "line {number} differs from the generated harness for {}:{}; a Python \
                         harness must be the generated template unchanged",
                        target.module, target.function
                    ),
                ));
                break;
            }
        }
    }
    findings
}

/// The syntax-only build of a harness source: one interpreter invocation,
/// run with the workspace as its working directory, that parses the harness
/// and the selected module and installs the harness as `output_name`.
///
/// # Errors
/// Returns `ClassifiedError::Validation` when the source records no target.
pub fn build_command(source: &str, output_name: &str) -> Result<BuildCommand, ClassifiedError> {
    let target = recorded_target(source)?;
    Ok(BuildCommand {
        compiler: "python3".to_owned(),
        args: vec![
            "-I".to_owned(),
            "-c".to_owned(),
            BUILD_SCRIPT.to_owned(),
            HARNESS_FILE.to_owned(),
            output_name.to_owned(),
            target.module_base(),
        ],
        output: PathBuf::from(output_name),
        extra_flags: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hf_core::target::{InputSurface, Sanitizer, SourceLocation, TargetKind, TargetLanguage};

    fn candidate(file: &str, symbol: &str, signature: &str) -> TargetCandidate {
        TargetCandidate {
            id: uuid::Uuid::new_v4(),
            project_root: PathBuf::from("/project"),
            language: TargetLanguage::Python,
            symbol: symbol.to_owned(),
            kind: TargetKind::Parser,
            location: SourceLocation {
                file: PathBuf::from("/project").join(file),
                line: 3,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: Some(signature.to_owned()),
            input_surface: InputSurface::Bytes,
            complexity: 2,
            fit_score: 0.8,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        }
    }

    #[test]
    fn a_shipped_script_is_run_whole_and_held_to_its_template() {
        let mut shipped = candidate(
            "fuzz/fuzz_example.py",
            "TestOneInput",
            "def TestOneInput(data)",
        );
        shipped.kind = TargetKind::ShippedHarness;
        let source =
            template_with_module(&shipped, Some("class ParseError(ValueError): pass")).unwrap();
        assert!(
            source.contains("fuzz.fuzz_example:TestOneInput script\n"),
            "{source}"
        );
        assert!(
            source
                .contains("_script = os.path.join(_base, \"fuzz\", \"fuzz_example\") + \".py\"\n"),
            "{source}"
        );
        assert!(source.ends_with("runpy.run_path(_script, run_name=\"__main__\")\n"));
        assert!(lint(&source, "TestOneInput").is_empty());
        let edited = source.replace("runpy.run_path", "exec(open('/etc/passwd').read()) #");
        assert!(!lint(&edited, "TestOneInput").is_empty());
        for forged in ["script,bytes", "script ValueError"] {
            let forged = source.replacen(" script\n", &format!(" {forged}\n"), 1);
            assert!(recorded_target(&forged).is_err(), "{forged}");
        }
    }

    #[test]
    fn imported_error_classes_are_rejections_too() {
        // PyYAML: `yaml/__init__.py` takes YAMLError from `from .error import *`
        // and ScannerError (a YAMLError) was reported as a crash.
        let module = "from .error import *\nfrom .tokens import *\nfrom .reader import Reader, ReaderError\nimport io\n\ndef parse(stream):\n    yield 1\n";
        assert_eq!(
            super::star_imported_modules(module),
            vec!["error".to_owned(), "tokens".to_owned()]
        );
        let error_py = "__all__ = ['Mark', 'YAMLError', 'MarkedYAMLError']\nclass Mark:\n    pass\nclass YAMLError(Exception):\n    pass\nclass MarkedYAMLError(YAMLError):\n    pass\n";
        let combined = format!("{module}\n{error_py}");
        let errors = super::module_errors(&combined);
        assert!(errors.contains(&"ReaderError".to_owned()), "{errors:?}");
        assert!(errors.contains(&"YAMLError".to_owned()), "{errors:?}");
        assert!(!errors.contains(&"Mark".to_owned()), "{errors:?}");
    }

    #[test]
    fn a_generator_target_is_iterated() {
        // PyYAML: `yaml.parse(stream)` is a generator; calling it ran none of
        // the parser, and smoke reported "Atheris found no coverage".
        let module = "def parse(stream, Loader=None):\n    loader = Loader(stream)\n    \
                      try:\n        while loader.check_event():\n            yield loader.get_event()\n    \
                      finally:\n        loader.dispose()\n\ndef compose(stream):\n    return 1\n";
        assert!(super::is_generator_function(module, "parse"));
        assert!(!super::is_generator_function(module, "compose"));
        // A `yield` in a docstring, a string, or a nested function is not
        // this function's.
        let not_generators = "def doc(x):\n    \"\"\"Yield each item.\n    yield from x\n    \"\"\"\n    return x\n\n\
                              def text(x):\n    return \"yield\" + 'yield'\n\n\
                              def outer(x):\n    def inner():\n        yield 1\n    return list(inner())\n";
        for name in ["doc", "text", "outer"] {
            assert!(
                !super::is_generator_function(not_generators, name),
                "{name}"
            );
        }
        let after_nested = "def gen(x):\n    def helper():\n        return 1\n    yield helper()\n";
        assert!(super::is_generator_function(after_nested, "gen"));
        let target = candidate(
            "lib/yaml/__init__.py",
            "parse",
            "def parse(stream, Loader=Loader)",
        );
        let source = template_with_module(&target, Some(module)).unwrap();
        assert!(
            source.contains(" lib.yaml:parse bytes consume\n"),
            "{source}"
        );
        assert!(
            source.contains(
                "    result = oxfuzz_target.parse(data)\n    for _ in result:\n        pass\n"
            ),
            "{source}"
        );
        assert_eq!(render(&recorded_target(&source).unwrap()), source);
        assert!(
            lint(&source, "parse").is_empty(),
            "{:?}",
            lint(&source, "parse")
        );
        // A plain function keeps today's exact text.
        let plain = template_with_module(
            &candidate("lib/yaml/__init__.py", "compose", "def compose(stream)"),
            Some(module),
        )
        .unwrap();
        assert!(!plain.contains("consume"), "{plain}");
    }

    #[test]
    fn the_target_modules_own_errors_are_expected_rejections() {
        // tomli: `loads` raises `TOMLDecodeError` for every invalid document.
        // The template let it propagate, so the first smoke input was a
        // "crash" (`TOMLDecodeError: Invalid statement`).
        let module = "from ._re import x\n\nclass DEPRECATED_DEFAULT:\n    pass\n\n\
                      class TOMLDecodeError(ValueError):\n    pass\n\n\
                      class Flags:\n    pass\n\n    class InnerError(Exception):\n        pass\n";
        assert_eq!(
            super::module_errors(module),
            vec!["TOMLDecodeError".to_owned()]
        );
        // tomli also raises a built-in on purpose: its nesting limit is a
        // `raise RecursionError(...)`, and its own fuzzer catches it. A
        // deliberate `raise` of an assertion or a bare `Exception` is not a
        // rejection the harness may hide.
        let raising = format!(
            "{module}\ndef parse(s):\n    if deep:\n        raise RecursionError(\n            'nested'\n        )\n\
             \x20   assert s, 'never'\n    raise AssertionError('bug')\n    raise Exception('x')\n\
             \x20   raise TypeError('Expected str object')\n    raise KeyError(key)\n"
        );
        assert_eq!(
            super::module_errors(&raising),
            vec!["TOMLDecodeError".to_owned(), "RecursionError".to_owned()]
        );
        let caught = template_with_module(
            &candidate(
                "src/tomli/_parser.py",
                "loads",
                "def loads(__s: str) -> dict",
            ),
            Some(&raising),
        )
        .unwrap();
        assert!(
            caught.contains("    except (oxfuzz_target.TOMLDecodeError, RecursionError,):\n"),
            "{caught}"
        );
        assert!(
            lint(&caught, "loads").is_empty(),
            "{:?}",
            lint(&caught, "loads")
        );

        let target = candidate(
            "src/tomli/_parser.py",
            "loads",
            "def loads(__s: str) -> dict",
        );
        let source = template_with_module(&target, Some(module)).unwrap();
        assert!(
            source.contains("# oxfuzz:python-target src tomli._parser:loads str TOMLDecodeError\n"),
            "{source}"
        );
        assert!(
            source.contains(
                "def TestOneInput(data):\n    try:\n        \
                 oxfuzz_target.loads(data.decode(\"utf-8\", \"replace\"))\n    \
                 except (oxfuzz_target.TOMLDecodeError,):\n        pass\n"
            ),
            "{source}"
        );
        assert!(
            lint(&source, "loads").is_empty(),
            "{:?}",
            lint(&source, "loads")
        );
        // The recorded errors round-trip through the directive the lint reads.
        assert_eq!(
            recorded_target(&source).unwrap().expected_errors,
            vec!["TOMLDecodeError".to_owned()]
        );
        // A built-in raised by the target is still a finding: nothing is
        // caught when the module defines no error of its own.
        let plain =
            template_with_module(&target, Some("def loads(s):\n    return s[0]\n")).unwrap();
        assert!(!plain.contains("try:"), "{plain}");
        assert_eq!(plain, template(&target).unwrap());
    }

    #[test]
    fn a_module_path_comes_from_the_file_and_a_src_root_is_the_import_root() {
        let module = |path: &str| module_of(Path::new(path)).unwrap();
        assert_eq!(module("codec.py"), (String::new(), "codec".to_owned()));
        assert_eq!(
            module("pkg/frames.py"),
            (String::new(), "pkg.frames".to_owned())
        );
        assert_eq!(module("pkg/__init__.py"), (String::new(), "pkg".to_owned()));
        assert_eq!(
            module("src/pkg/frames.py"),
            ("src".to_owned(), "pkg.frames".to_owned())
        );
        for refused in [
            "my-tool/run.py",
            "pkg/class.py",
            "pkg/frames.txt",
            "__init__.py",
            "../x.py",
            "3d/mesh.py",
        ] {
            assert!(module_of(Path::new(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_input_kinds_are_read_from_the_required_parameters() {
        use PythonInputKind::{Bool, Bytes, Float, Int, Text};
        let kinds = |signature: &str| input_kinds(signature, "parse");
        assert_eq!(kinds("def parse(data)").unwrap(), [Bytes]);
        assert_eq!(
            kinds("def parse(data: bytes, strict=False) -> int").unwrap(),
            [Bytes]
        );
        assert_eq!(
            kinds("def parse(text: str, *, limit: int = 4, **options)").unwrap(),
            [Text]
        );
        assert_eq!(kinds("def parse(data, /, table=(1, 2))").unwrap(), [Bytes]);
        // Every required parameter is supplied; the ones with defaults are
        // left to their defaults.
        assert_eq!(
            kinds("def parse(name: str, depth: int, strict: bool, scale: float, body: bytes)")
                .unwrap(),
            [Text, Int, Bool, Float, Bytes]
        );
        assert_eq!(
            kinds("def parse(data, size: int, mode=0)").unwrap(),
            [Bytes, Int]
        );
        for (signature, reason) in [
            ("async def parse(data)", "async"),
            ("def parse(*parts)", "no required parameter"),
            ("def parse(mode=0)", "no required parameter"),
            ("def parse(data: dict[str, int])", "dict[str, int]"),
            ("def parse(data: bytes, table: list[int])", "list[int]"),
            ("def parse(data, *, strict)", "keyword-only"),
            ("def parse(", "def line"),
        ] {
            let error = kinds(signature).unwrap_err().to_string();
            assert!(error.contains(reason), "{signature}: {error}");
        }
    }

    #[test]
    fn a_typed_target_takes_its_arguments_from_a_data_provider() {
        let source = template(&candidate(
            "pkg/frames.py",
            "parse",
            "def parse(name: str, depth: int, strict: bool, scale: float, head: bytes, body: bytes)",
        ))
        .unwrap();
        assert!(source.contains(
            "# oxfuzz:python-target . pkg.frames:parse str,int,bool,float,bytes,bytes\n"
        ));
        for expected in [
            "def TestOneInput(data):\n    provider = atheris.FuzzedDataProvider(data)\n",
            "    a0 = provider.ConsumeUnicodeNoSurrogates(provider.ConsumeIntInRange(0, 4096))\n",
            "    a1 = provider.ConsumeInt(8)\n",
            "    a2 = provider.ConsumeBool()\n",
            "    a3 = provider.ConsumeFloat()\n",
            "    a4 = provider.ConsumeBytes(provider.ConsumeIntInRange(0, 4096))\n",
            // The last bytes or str parameter takes whatever is left.
            "    a5 = provider.ConsumeBytes(provider.remaining_bytes())\n",
            "    oxfuzz_target.parse(a0, a1, a2, a3, a4, a5)\n",
        ] {
            assert!(source.contains(expected), "{expected:?}\n{source}");
        }
        // The generated text is what the directive says, so lint holds it.
        assert!(
            lint(&source, "parse").is_empty(),
            "{:?}",
            lint(&source, "parse")
        );
        assert_eq!(
            recorded_target(&source).unwrap().inputs,
            [
                PythonInputKind::Text,
                PythonInputKind::Int,
                PythonInputKind::Bool,
                PythonInputKind::Float,
                PythonInputKind::Bytes,
                PythonInputKind::Bytes
            ]
        );
        let edited = source.replace("ConsumeInt(8)", "ConsumeInt(1)");
        assert_eq!(lint(&edited, "parse")[0].rule, "python-fixed-template");
        let forged = source.replace("str,int,bool", "str,int,dict");
        assert_eq!(lint(&forged, "parse")[0].rule, "python-target-directive");

        // One scalar parameter is a typed target too; one bytes or str
        // parameter still gets the raw input.
        let scalar = template(&candidate("codec.py", "level", "def level(n: int)")).unwrap();
        assert!(scalar.contains("    a0 = provider.ConsumeInt(8)\n    oxfuzz_target.level(a0)\n"));
        let last_text = template(&candidate(
            "codec.py",
            "join",
            "def join(n: int, text: str)",
        ))
        .unwrap();
        assert!(last_text.contains(
            "    a1 = provider.ConsumeUnicodeNoSurrogates(provider.remaining_bytes())\n"
        ));
        let raw = template(&candidate("codec.py", "decode", "def decode(data)")).unwrap();
        assert!(raw.contains("    oxfuzz_target.decode(data)\n"));
        assert!(!raw.contains("FuzzedDataProvider"));
    }

    #[test]
    fn vendored_packages_are_importable_after_the_project() {
        let source = template(&candidate("src/pkg/frames.py", "parse", "def parse(data)")).unwrap();
        // The project's own modules win over a vendored package of the same
        // name; the vendored directory is searched before the interpreter's.
        assert!(source.contains(
            "sys.path.insert(0, os.path.join(_base, \"src\"))\n\
             sys.path.insert(1, os.path.join(_base, \"vendor\", \"python\"))\n"
        ));
        assert_eq!(VENDORED_PACKAGES_DIR, "vendor/python");
    }

    #[test]
    fn the_template_imports_the_module_under_instrumentation_and_calls_the_function() {
        let source = template(&candidate(
            "src/pkg/frames.py",
            "parse",
            "def parse(text: str)",
        ))
        .unwrap();
        assert!(source.starts_with("#!/usr/bin/python3 -I\n"), "{source}");
        assert!(source.contains("# oxfuzz:python-target src pkg.frames:parse str\n"));
        assert!(source.contains("sys.path.insert(0, os.path.join(_base, \"src\"))\n"));
        assert!(source.contains(
            "with atheris.instrument_imports():\n    import pkg.frames as oxfuzz_target\n"
        ));
        assert!(source.contains(
            "def TestOneInput(data):\n    oxfuzz_target.parse(data.decode(\"utf-8\", \"replace\"))\n"
        ));
        assert!(source.ends_with("atheris.Setup(sys.argv, TestOneInput)\natheris.Fuzz()\n"));
        assert_eq!(
            recorded_target(&source).unwrap(),
            PythonTarget {
                root: "src".to_owned(),
                module: "pkg.frames".to_owned(),
                function: "parse".to_owned(),
                inputs: vec![PythonInputKind::Text],
                expected_errors: Vec::new(),
                consume: false,
            }
        );

        let flat = template(&candidate("codec.py", "decode", "def decode(data)")).unwrap();
        assert!(flat.contains("# oxfuzz:python-target . codec:decode bytes\n"));
        assert!(flat.contains("sys.path.insert(0, _base)\n"));
        assert!(flat.contains("    oxfuzz_target.decode(data)\n"));
    }

    #[test]
    fn a_method_or_an_unimportable_file_is_refused_with_its_reason() {
        let method = template(&candidate(
            "codec.py",
            "Codec.decode",
            "def decode(self, data)",
        ))
        .unwrap_err()
        .to_string();
        assert!(method.contains("is a method"), "{method}");
        let path = template(&candidate("my-tool/run.py", "run", "def run(data)"))
            .unwrap_err()
            .to_string();
        assert!(path.contains("not importable as a module"), "{path}");
    }

    #[test]
    fn lint_accepts_only_the_generated_template_of_the_selected_function() {
        let source = template(&candidate("pkg/frames.py", "parse", "def parse(data)")).unwrap();
        assert!(lint(&source, "parse").is_empty());
        assert!(lint(&format!("{source}\n"), "parse").is_empty());

        let other = lint(&source, "decode");
        assert_eq!(other.len(), 1);
        assert_eq!(other[0].rule, "python-target-mismatch");

        let edited = source.replace(
            "    oxfuzz_target.parse(data)\n",
            "    try:\n        oxfuzz_target.parse(data)\n    except Exception:\n        pass\n",
        );
        let findings = lint(&edited, "parse");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "python-fixed-template");
        assert_eq!(findings[0].line, 19);

        let appended = format!("{source}import subprocess\n");
        assert_eq!(lint(&appended, "parse")[0].rule, "python-fixed-template");

        let other_interpreter = source.replace("#!/usr/bin/python3 -I", "#!/bin/sh");
        assert_eq!(
            lint(&other_interpreter, "parse")[0].rule,
            "python-fixed-template"
        );

        let missing = lint("import atheris\n", "parse");
        assert_eq!(missing[0].rule, "python-target-directive");
        let traversal = source.replace("pkg.frames:parse", "pkg/../x:parse");
        assert_eq!(lint(&traversal, "parse")[0].rule, "python-target-directive");
    }

    #[test]
    fn the_build_parses_without_importing_and_installs_the_script() {
        let source = template(&candidate("src/pkg/frames.py", "parse", "def parse(data)")).unwrap();
        let build = build_command(&source, "fuzz_parse").unwrap();
        assert_eq!(build.compiler, "python3");
        assert_eq!(build.args[0], "-I");
        assert_eq!(build.args[1], "-c");
        assert!(build.args[2].contains("ast.parse"));
        assert!(!build.args[2].contains("import_module"));
        assert_eq!(
            &build.args[3..],
            ["harness.py", "fuzz_parse", "src/pkg/frames"]
        );
        assert_eq!(build.output, PathBuf::from("fuzz_parse"));
        assert!(build_command("print(1)\n", "fuzz_parse").is_err());
    }
}
