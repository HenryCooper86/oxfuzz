//! JVM (Jazzer) harness: the fixed template class, its lint, and the build
//! script.
//!
//! The supported target class is a `public static` method of a top-level
//! class whose parameters are each a `byte[]`, a `String` or a primitive, in
//! a project that compiles with `javac` and the jars it carries under `lib/`
//! or `libs/`. The harness is generated from the selected method with no
//! model call, and the lint accepts nothing but that generated text.
//! See `docs/design/jvm-jazzer-fuzzing-design.md`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use hf_core::error::ClassifiedError;
use hf_core::harness::BuildCommand;
use hf_core::target::{TargetCandidate, TargetKind};

use crate::lint::{LintFinding, LintSeverity};

/// The harness source file written at the workspace root for the build.
pub const HARNESS_FILE: &str = "OxfuzzFuzzTarget.java";

/// The directive line that records what the harness fuzzes:
/// `// oxfuzz:java-target <qualified class>#<method> <bytes|string>`.
pub const TARGET_DIRECTIVE: &str = "// oxfuzz:java-target ";

/// Scratch directory of one build, inside the container.
const BUILD_DIR: &str = "/tmp/oxfuzz-jvm";

/// The class a decoded harness takes its arguments from.
const DATA_PROVIDER: &str = "com.code_intelligence.jazzer.api.FuzzedDataProvider";

/// The image's Jazzer jar, which carries that class. It is on the compile
/// class path only: at run time Jazzer supplies its own API.
const JAZZER_API_JAR: &str = "/opt/jazzer/jazzer_standalone.jar";

/// The project directories whose jars the build puts on the class path: the
/// places a project keeps the dependency jars it carries with it. Nothing is
/// resolved or downloaded; a Maven or Gradle project supplies its
/// dependencies by copying them here.
pub const LIBRARY_DIRS: [&str; 2] = ["lib", "libs"];

/// Whether `relative` (a project-relative path) is a jar directly inside one
/// of [`LIBRARY_DIRS`].
#[must_use]
pub fn is_vendored_library(relative: &Path) -> bool {
    let mut components = relative.components();
    let (Some(directory), Some(_file), None) =
        (components.next(), components.next(), components.next())
    else {
        return false;
    };
    LIBRARY_DIRS
        .iter()
        .any(|name| directory.as_os_str() == std::ffi::OsStr::new(name))
        && relative
            .extension()
            .and_then(|extension| extension.to_str())
            == Some("jar")
}

const KEYWORDS: [&str; 53] = [
    "abstract",
    "assert",
    "boolean",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "class",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extends",
    "final",
    "finally",
    "float",
    "for",
    "goto",
    "if",
    "implements",
    "import",
    "instanceof",
    "int",
    "interface",
    "long",
    "native",
    "new",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "short",
    "static",
    "strictfp",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "transient",
    "try",
    "void",
    "volatile",
    "while",
    "true",
    "false",
    "null",
];

fn invalid(message: String) -> ClassifiedError {
    ClassifiedError::Validation(message)
}

/// What the fuzz callback hands one parameter of the selected method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JavaInputKind {
    /// A `byte[]`.
    Bytes,
    /// A `String`.
    Text,
    /// A `boolean`.
    Boolean,
    /// A `byte`.
    Byte,
    /// A `short`.
    Short,
    /// An `int`.
    Int,
    /// A `long`.
    Long,
    /// A `char`.
    Char,
    /// A `float`.
    Float,
    /// A `double`.
    Double,
    /// Jazzer's own data provider, handed through to a harness the project
    /// ships. The only entry of its list.
    Provider,
}

/// The longest `byte[]` or `String` a parameter other than the last is
/// given; the last one takes whatever input remains.
const MAX_INNER_LENGTH: u32 = 4096;

impl JavaInputKind {
    const ALL: [Self; 11] = [
        Self::Bytes,
        Self::Text,
        Self::Boolean,
        Self::Byte,
        Self::Short,
        Self::Int,
        Self::Long,
        Self::Char,
        Self::Float,
        Self::Double,
        Self::Provider,
    ];

    /// The name the directive line records.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Text => "string",
            Self::Boolean => "boolean",
            Self::Byte => "byte",
            Self::Short => "short",
            Self::Int => "int",
            Self::Long => "long",
            Self::Char => "char",
            Self::Float => "float",
            Self::Double => "double",
            Self::Provider => "provider",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }

    /// The Java type of a local holding the value.
    const fn java_type(self) -> &'static str {
        match self {
            Self::Bytes => "byte[]",
            Self::Text => "String",
            Self::Boolean => "boolean",
            Self::Byte => "byte",
            Self::Short => "short",
            Self::Int => "int",
            Self::Long => "long",
            Self::Char => "char",
            Self::Float => "float",
            Self::Double => "double",
            Self::Provider => DATA_PROVIDER,
        }
    }

    /// The data-provider call that produces the value. `last` is whether
    /// this is the method's final parameter.
    fn consume(self, last: bool) -> String {
        match (self, last) {
            (Self::Bytes, true) => "data.consumeRemainingAsBytes()".to_owned(),
            (Self::Bytes, false) => {
                format!("data.consumeBytes(data.consumeInt(0, {MAX_INNER_LENGTH}))")
            }
            (Self::Text, true) => "data.consumeRemainingAsString()".to_owned(),
            (Self::Text, false) => {
                format!("data.consumeString(data.consumeInt(0, {MAX_INNER_LENGTH}))")
            }
            (Self::Boolean, _) => "data.consumeBoolean()".to_owned(),
            (Self::Byte, _) => "data.consumeByte()".to_owned(),
            (Self::Short, _) => "data.consumeShort()".to_owned(),
            (Self::Int, _) => "data.consumeInt()".to_owned(),
            (Self::Long, _) => "data.consumeLong()".to_owned(),
            (Self::Char, _) => "data.consumeChar()".to_owned(),
            (Self::Float, _) => "data.consumeFloat()".to_owned(),
            (Self::Double, _) => "data.consumeDouble()".to_owned(),
            (Self::Provider, _) => "data".to_owned(),
        }
    }
}

/// The types a parameter may have, as the refusal messages list them.
const SUPPORTED_TYPES: &str =
    "byte[], String, boolean, byte, short, int, long, char, float or double";

/// The most parameters a harness decodes; a longer list is not a function a
/// byte stream explores usefully.
const MAX_PARAMETERS: usize = 8;

/// The method one harness fuzzes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaTarget {
    /// The qualified class name, e.g. `com.example.Frames`.
    pub class: String,
    /// The static method name.
    pub method: String,
    /// What each of the method's parameters takes, in order.
    pub inputs: Vec<JavaInputKind>,
    /// The method's `throws` clause: `None` without one; otherwise the
    /// qualified exception types it declares, which the harness catches as
    /// the method's rejection of an input. Broad types (`Exception`,
    /// `Throwable`, `RuntimeException`, `Error`) are left out: they would
    /// hide every finding. Any clause makes the entry point `throws
    /// Throwable`, so a checked exception compiles.
    pub throws: Option<Vec<String>>,
    /// Whether the class has a `fuzzerInitialize()` the harness calls once
    /// before fuzzing. Set only for a harness the project ships.
    pub initialize: bool,
}

/// The directive token that records [`JavaTarget::initialize`].
const INITIALIZE_MARK: &str = "initialize";

impl JavaTarget {
    /// The `Class.method` form discovery uses as the candidate symbol.
    #[must_use]
    pub fn symbol(&self) -> String {
        let class = self.class.rsplit('.').next().unwrap_or(&self.class);
        format!("{class}.{}", self.method)
    }
}

/// Whether `text` is an ASCII Java identifier that is not a reserved word.
#[must_use]
pub fn is_identifier(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_' || first == '$')
        && characters
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '$'))
        && !KEYWORDS.contains(&text)
}

/// The package a Java source file declares, or the empty string for the
/// default package. `None` when a `package` clause is present but malformed.
#[must_use]
pub fn package_name(source: &str) -> Option<String> {
    for line in source.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("package ") else {
            // The clause precedes every import and type declaration.
            if line.starts_with("import ")
                || line.contains("class ")
                || line.contains("interface ")
                || line.contains("enum ")
                || line.contains("record ")
            {
                break;
            }
            continue;
        };
        let name = rest.split(';').next()?.trim();
        return name.split('.').all(is_identifier).then(|| name.to_owned());
    }
    Some(String::new())
}

/// What each parameter of the selected method takes, read from its
/// declaration line.
///
/// # Errors
/// Returns `ClassifiedError::Validation` naming the reason the method is
/// outside the supported class.
pub fn input_kinds(signature: &str, symbol: &str) -> Result<Vec<JavaInputKind>, ClassifiedError> {
    let open = signature.find('(');
    let close = signature.rfind(')');
    let (Some(open), Some(close)) = (open, close) else {
        return Err(invalid(format!(
            "the parameter list of {symbol} does not fit on its declaration line, so its input \
             types cannot be read"
        )));
    };
    let head = &signature[..open];
    let modifiers: Vec<&str> = head.split_whitespace().collect();
    if !modifiers.contains(&"static") {
        return Err(invalid(format!(
            "{symbol} is not static; the Java harness calls static methods only, because an \
             instance method needs an object the harness cannot construct"
        )));
    }
    if !modifiers.contains(&"public") {
        return Err(invalid(format!(
            "{symbol} is not public; the Java harness is a separate class and can call public \
             methods only"
        )));
    }
    if head.contains('<') {
        return Err(invalid(format!(
            "{symbol} is generic; the Java harness supports non-generic methods"
        )));
    }
    let parameters = signature[open + 1..close].trim();
    let count = if parameters.is_empty() {
        0
    } else {
        parameters.split(',').count()
    };
    if count == 0 || count > MAX_PARAMETERS {
        return Err(invalid(format!(
            "{symbol} takes {count} parameters; the Java harness supports a method with 1 to \
             {MAX_PARAMETERS}, each {SUPPORTED_TYPES}"
        )));
    }
    parameters
        .split(',')
        .map(|parameter| parameter_kind(parameter.trim(), symbol))
        .collect()
}

/// The kind of one `<type> <name>` parameter.
fn parameter_kind(parameter: &str, symbol: &str) -> Result<JavaInputKind, ClassifiedError> {
    // `final byte[] data`, `byte data[]`, `@Nonnull String text`.
    let words: Vec<&str> = parameter
        .split_whitespace()
        .filter(|word| *word != "final" && !word.starts_with('@'))
        .collect();
    let [kind, name] = words.as_slice() else {
        return Err(invalid(format!(
            "the parameter '{parameter}' of {symbol} is not a plain '<type> <name>'"
        )));
    };
    let found = match (*kind, name.ends_with("[]")) {
        ("byte[]", false) | ("byte", true) => Some(JavaInputKind::Bytes),
        ("String" | "java.lang.String", false) => Some(JavaInputKind::Text),
        (primitive, false) => JavaInputKind::ALL
            .into_iter()
            .filter(|kind| {
                !matches!(
                    kind,
                    JavaInputKind::Bytes | JavaInputKind::Text | JavaInputKind::Provider
                )
            })
            .find(|kind| kind.java_type() == primitive),
        _ => None,
    };
    found.ok_or_else(|| {
        invalid(format!(
            "{symbol} takes '{kind}'; the Java harness supports parameters that are \
             {SUPPORTED_TYPES}"
        ))
    })
}

/// The harness target of a discovered Java candidate. `target_source` is the
/// text of the file that declares it, read for its `package` clause.
///
/// # Errors
/// Returns `ClassifiedError::Validation` when the candidate is outside the
/// supported class.
pub fn target_of(
    candidate: &TargetCandidate,
    target_source: &str,
) -> Result<JavaTarget, ClassifiedError> {
    let symbol = candidate.symbol.as_str();
    let Some((class, method)) = symbol.split_once('.') else {
        return Err(invalid(format!("'{symbol}' is not a Class.method name")));
    };
    if !is_identifier(class) || !is_identifier(method) {
        return Err(invalid(format!(
            "'{symbol}' names a nested class or is not a Class.method name; the Java harness \
             supports methods of top-level classes"
        )));
    }
    let relative = candidate.relative_file();
    let file_class = std::path::Path::new(&relative)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default();
    if file_class != class {
        return Err(invalid(format!(
            "{class} is declared in {relative}; the Java harness supports the public top-level \
             class of a file, which is named after the file"
        )));
    }
    let package = package_name(target_source).ok_or_else(|| {
        invalid(format!(
            "the package clause of {relative} could not be read"
        ))
    })?;
    let signature = candidate.signature.as_deref().ok_or_else(|| {
        invalid(format!(
            "{symbol} has no recorded signature to read its input type from"
        ))
    })?;
    let shipped = candidate.kind == TargetKind::ShippedHarness;
    let inputs = if shipped && signature.contains("FuzzedDataProvider") {
        vec![JavaInputKind::Provider]
    } else {
        input_kinds(signature, symbol)?
    };
    let class = if package.is_empty() {
        // A class in the default package cannot be named from another
        // compilation unit's qualified reference, but the harness is in the
        // default package too, so the simple name resolves.
        class.to_owned()
    } else {
        format!("{package}.{class}")
    };
    if shipped {
        // The harness decides what a finding is: nothing it declares is
        // treated as a rejection, and a checked exception still compiles.
        return Ok(JavaTarget {
            class,
            method: method.to_owned(),
            inputs,
            throws: signature.contains(" throws ").then(Vec::new),
            initialize: declares_initialize(target_source),
        });
    }
    let documented = qualified_exceptions(
        javadoc_throws(target_source, candidate.location.line).into_iter(),
        &package,
        target_source,
    );
    let throws = match declared_throws(signature, &package, target_source) {
        Some(mut declared) => {
            for name in documented {
                if !declared.contains(&name) {
                    declared.push(name);
                }
            }
            Some(declared)
        }
        None if !documented.is_empty() => Some(documented),
        None => None,
    };
    Ok(JavaTarget {
        class,
        method: method.to_owned(),
        inputs,
        throws,
        initialize: false,
    })
}

/// Whether a harness class has the argument-free `fuzzerInitialize`.
fn declares_initialize(source: &str) -> bool {
    source.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("public static void fuzzerInitialize()")
    })
}

/// Exception types too broad to treat as a rejection.
const BROAD_EXCEPTIONS: [&str; 4] = ["Exception", "Throwable", "RuntimeException", "Error"];

/// `java.lang` exception types, which a `throws` clause names unqualified.
const JAVA_LANG_EXCEPTIONS: [&str; 16] = [
    "ArithmeticException",
    "ArrayIndexOutOfBoundsException",
    "ClassCastException",
    "ClassNotFoundException",
    "CloneNotSupportedException",
    "IllegalArgumentException",
    "IllegalStateException",
    "IndexOutOfBoundsException",
    "InterruptedException",
    "NegativeArraySizeException",
    "NullPointerException",
    "NumberFormatException",
    "ReflectiveOperationException",
    "SecurityException",
    "StringIndexOutOfBoundsException",
    "UnsupportedOperationException",
];

/// The `throws` clause of `signature`, each type qualified: as written when
/// it has a package, through an `import` of `target_source`, as `java.lang`,
/// or else in the class's own `package`. `None` without a clause.
fn declared_throws(signature: &str, package: &str, target_source: &str) -> Option<Vec<String>> {
    let close = signature.rfind(')')?;
    let tail = signature[close + 1..].trim_start();
    let clause = tail.strip_prefix("throws")?;
    if !clause.starts_with(char::is_whitespace) {
        return None;
    }
    let clause = clause.split('{').next().unwrap_or_default();
    Some(qualified_exceptions(
        clause.split(',').map(str::trim),
        package,
        target_source,
    ))
}

/// The exception types the Javadoc block directly above the method on
/// 1-based `line` names in `@throws` or `@exception` tags: an unchecked
/// exception a method documents but does not declare (JSON-java's
/// `Cookie.toJSONObject` and its `JSONException`) is still its contract.
fn javadoc_throws(target_source: &str, line: u32) -> Vec<&str> {
    let lines: Vec<&str> = target_source.lines().collect();
    let Some(mut index) = usize::try_from(line)
        .ok()
        .and_then(|line| line.checked_sub(2))
    else {
        return Vec::new();
    };
    // Skip annotations and blank lines between the comment and the method.
    while index > 0 && {
        let text = lines.get(index).map_or("", |text| text.trim());
        text.is_empty() || text.starts_with('@')
    } {
        index -= 1;
    }
    if !lines
        .get(index)
        .is_some_and(|text| text.trim_end().ends_with("*/"))
    {
        return Vec::new();
    }
    let mut names = Vec::new();
    loop {
        let text = lines[index].trim().trim_start_matches('*').trim();
        for tag in ["@throws ", "@exception "] {
            if let Some(rest) = text.strip_prefix(tag) {
                if let Some(name) = rest.split_whitespace().next() {
                    names.push(name);
                }
            }
        }
        if lines[index].contains("/**") || index == 0 {
            break;
        }
        index -= 1;
    }
    names.reverse();
    names
}

/// Each exception name qualified as Java resolves it in `target_source`: as
/// written when it has a package, through an `import`, as `java.lang`, or in
/// the class's own `package`. Broad types are left out.
fn qualified_exceptions<'a>(
    raw: impl Iterator<Item = &'a str>,
    package: &str,
    target_source: &str,
) -> Vec<String> {
    let mut names = Vec::new();
    for name in raw.filter(|name| !name.is_empty()) {
        let simple = name.rsplit('.').next().unwrap_or(name);
        if BROAD_EXCEPTIONS.contains(&simple)
            && (name == simple || name == format!("java.lang.{simple}"))
        {
            continue;
        }
        let qualified = if name.contains('.') {
            name.to_owned()
        } else if let Some(imported) = target_source.lines().find_map(|line| {
            let path = line
                .trim()
                .strip_prefix("import ")?
                .strip_suffix(';')?
                .trim();
            (path.rsplit('.').next() == Some(name)).then(|| path.to_owned())
        }) {
            imported
        } else if JAVA_LANG_EXCEPTIONS.contains(&name) {
            format!("java.lang.{name}")
        } else if package.is_empty() {
            name.to_owned()
        } else {
            format!("{package}.{name}")
        };
        if qualified.split('.').all(is_identifier) && !names.contains(&qualified) {
            names.push(qualified);
        }
    }
    names
}

/// Render the harness class of one target. The text is a pure function of
/// the target, which is what lets [`lint`] hold a source to it exactly.
///
/// A method of one `byte[]` or `String` is handed the raw input. Any other
/// parameter list is decoded from the input through Jazzer's
/// `FuzzedDataProvider`, in declaration order.
#[must_use]
pub fn render(target: &JavaTarget) -> String {
    let kinds = target
        .inputs
        .iter()
        .map(|kind| kind.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let throws = target
        .throws
        .as_ref()
        .map(|names| format!(" throws:{}", names.join(",")))
        .unwrap_or_default();
    let (mark, initializer) = if target.initialize {
        (
            format!(" {INITIALIZE_MARK}"),
            format!(
                "\x20   public static void fuzzerInitialize() throws Throwable {{\n\
                 \x20       {}.fuzzerInitialize();\n\
                 \x20   }}\n\
                 \n",
                target.class
            ),
        )
    } else {
        (String::new(), String::new())
    };
    let header = format!(
        "{TARGET_DIRECTIVE}{class}#{method} {kinds}{throws}{mark}\n\
         public final class {harness} {{\n\
         \x20   private {harness}() {{}}\n\
         \n\
         {initializer}",
        class = target.class,
        method = target.method,
        harness = hf_engine::jazzer::TARGET_CLASS,
    );
    let raw = match target.inputs.as_slice() {
        [JavaInputKind::Bytes] => Some("data"),
        [JavaInputKind::Text] => Some("new String(data, java.nio.charset.StandardCharsets.UTF_8)"),
        _ => None,
    };
    let declares = if target.throws.is_some() {
        " throws Throwable"
    } else {
        ""
    };
    let body = if let Some(argument) = raw {
        let call = format!(
            "{class}.{method}({argument});",
            class = target.class,
            method = target.method,
        );
        format!(
            "\x20   public static void fuzzerTestOneInput(byte[] data){declares} {{\n{}",
            guarded_call(&call, target.throws.as_deref())
        )
    } else {
        let mut body = format!(
            "\x20   public static void fuzzerTestOneInput({DATA_PROVIDER} data){declares} {{\n"
        );
        let last = target.inputs.len().saturating_sub(1);
        for (index, kind) in target.inputs.iter().enumerate() {
            let _ = writeln!(
                body,
                "\x20       {} a{index} = {};",
                kind.java_type(),
                kind.consume(index == last)
            );
        }
        let arguments = (0..target.inputs.len())
            .map(|index| format!("a{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let call = format!(
            "{class}.{method}({arguments});",
            class = target.class,
            method = target.method,
        );
        body.push_str(&guarded_call(&call, target.throws.as_deref()));
        body
    };
    format!("{header}{body}\x20   }}\n}}\n")
}

/// The target call inside the entry point: alone, or, with declared
/// exceptions, wrapped so those are caught and anything else is rethrown.
fn guarded_call(call: &str, throws: Option<&[String]>) -> String {
    match throws {
        Some(names) if !names.is_empty() => {
            let test = names
                .iter()
                .map(|name| format!("e instanceof {name}"))
                .collect::<Vec<_>>()
                .join(" || ");
            format!(
                "\x20       try {{\n\
                 \x20           {call}\n\
                 \x20       }} catch (Throwable e) {{\n\
                 \x20           if (!({test})) {{\n\
                 \x20               throw e;\n\
                 \x20           }}\n\
                 \x20       }}\n"
            )
        }
        _ => format!("\x20       {call}\n"),
    }
}

/// The harness for a discovered candidate.
///
/// # Errors
/// See [`target_of`].
pub fn template(
    candidate: &TargetCandidate,
    target_source: &str,
) -> Result<String, ClassifiedError> {
    Ok(render(&target_of(candidate, target_source)?))
}

/// The target a harness source records in its directive line.
///
/// # Errors
/// Returns `ClassifiedError::Validation` when the directive is missing or
/// malformed.
pub fn recorded_target(source: &str) -> Result<JavaTarget, ClassifiedError> {
    let malformed = || {
        invalid(format!(
            "the Java harness has no well-formed '{}<class>#<method> <types>' line",
            TARGET_DIRECTIVE.trim_end()
        ))
    };
    let line = source
        .lines()
        .find_map(|line| line.strip_prefix(TARGET_DIRECTIVE))
        .ok_or_else(malformed)?;
    let fields: Vec<&str> = line.split(' ').collect();
    let (fields, initialize) = match fields.as_slice() {
        [head @ .., last] if *last == INITIALIZE_MARK => (head, true),
        all => (all, false),
    };
    let (target, input, throws) = match fields {
        [target, input] => (*target, *input, None),
        [target, input, throws] => (*target, *input, Some(*throws)),
        _ => return Err(malformed()),
    };
    let (class, method) = target.split_once('#').ok_or_else(malformed)?;
    if !class.split('.').all(is_identifier) || !is_identifier(method) {
        return Err(malformed());
    }
    let throws = match throws {
        None => None,
        Some(field) => {
            let list = field.strip_prefix("throws:").ok_or_else(malformed)?;
            let names: Vec<String> = list
                .split(',')
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect();
            if !names.iter().all(|name| name.split('.').all(is_identifier)) {
                return Err(malformed());
            }
            Some(names)
        }
    };
    Ok(JavaTarget {
        class: class.to_owned(),
        method: method.to_owned(),
        inputs: recorded_inputs(input).ok_or_else(malformed)?,
        throws,
        initialize,
    })
}

/// The parameter kinds a directive line records: a comma-separated list.
fn recorded_inputs(text: &str) -> Option<Vec<JavaInputKind>> {
    let kinds: Vec<JavaInputKind> = text
        .split(',')
        .map(JavaInputKind::parse)
        .collect::<Option<_>>()?;
    let provider_alone = !kinds.contains(&JavaInputKind::Provider) || kinds.len() == 1;
    (kinds.len() <= MAX_PARAMETERS && provider_alone).then_some(kinds)
}

/// Hold a harness source to the generated template of the selected method.
///
/// `symbol` is the selected `Class.method`; empty skips the selection check.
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
        Err(reason) => return vec![finding(1, "java-target-directive", reason.to_string())],
    };
    let mut findings = Vec::new();
    if !symbol.is_empty() && target.symbol() != symbol {
        findings.push(finding(
            1,
            "java-target-mismatch",
            format!(
                "the harness fuzzes {}, but the selected method is {symbol}",
                target.symbol()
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
                    "java-fixed-template",
                    format!(
                        "line {number} differs from the generated harness for {}#{}; a Java \
                         harness must be the generated template unchanged",
                        target.class, target.method
                    ),
                ));
                break;
            }
        }
    }
    findings
}

/// Whether `name` is safe to place unquoted-equivalent in the build script:
/// one path component of letters, digits, `_`, `-`, and `.`.
fn is_plain_output_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        })
}

/// The build of a harness source, recorded as the compiler it runs and the
/// output it writes. The command that actually runs is [`build_script`].
///
/// # Errors
/// Returns `ClassifiedError::Validation` when the source records no target or
/// the output name is not one plain path component.
pub fn build_command(source: &str, output_name: &str) -> Result<BuildCommand, ClassifiedError> {
    recorded_target(source)?;
    if !is_plain_output_name(output_name) {
        return Err(invalid(format!(
            "'{output_name}' is not a plain file name for a Java harness artifact"
        )));
    }
    Ok(BuildCommand {
        compiler: "javac".to_owned(),
        args: vec![
            "-nowarn".to_owned(),
            "-encoding".to_owned(),
            "UTF-8".to_owned(),
        ],
        output: PathBuf::from(output_name),
        extra_flags: Vec::new(),
    })
}

/// The fixed build script, run with the workspace mounted at `/work`: unpack
/// the project's vendored jars into the class directory, compile every
/// staged `.java` file outside `test` directories and run history together
/// with the harness class against them, pack the classes into a jar, and
/// write the artifact (the launcher stub followed by the jar). The project's
/// own classes are compiled last and so replace a vendored class of the same
/// name.
///
/// Both compiles pass `-proc:none`. A vendored jar can name an annotation
/// processor in its `META-INF/services`, which `javac` 21 loads from the
/// class path and runs during the compile (measured in the sandbox image):
/// project code, run before the smoke approval and with the workspace
/// writable. The flag is in the script, not in the recorded command, so a
/// harness recorded before it builds the same way.
///
/// A class with a `@MethodHook` is one of Jazzer's custom hooks. It goes into a
/// jar of its own inside the artifact, named in that jar's manifest, as the
/// engine's own examples ship it.
///
/// A project often holds sources the selected method does not need and whose
/// libraries it does not carry (Jazzer's own examples do). When compiling
/// everything fails, only the harness and the classes it reaches are compiled,
/// and that attempt's errors are the ones reported.
///
/// # Errors
/// Returns `ClassifiedError::Validation` for an output that is not one plain
/// path component (see [`build_command`]).
pub fn build_script(build: &BuildCommand) -> Result<String, ClassifiedError> {
    let output = build
        .output
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_plain_output_name(name))
        .ok_or_else(|| {
            invalid(format!(
                "'{}' is not a plain file name for a Java harness artifact",
                build.output.display()
            ))
        })?;
    let stub = hf_engine::jazzer::launcher_stub();
    let mut stub_lines = stub.lines();
    let interpreter = stub_lines.next().unwrap_or_default();
    let launcher = stub_lines.next().unwrap_or_default();
    let hook_stub = hf_engine::jazzer::launcher_stub_with_hooks();
    let hook_launcher = hook_stub.lines().nth(1).unwrap_or_default();
    Ok(format!(
        "set -eu\n\
         mkdir -p {dir}/classes\n\
         for jar in {jars}; do\n\
         \x20 if [ -f \"$jar\" ]; then (cd {dir}/classes && jar xf \"$jar\"); fi\n\
         done\n\
         find {dir}/classes -maxdepth 2 -path '*/META-INF/*' \\( -name MANIFEST.MF \
         -o -name '*.SF' -o -name '*.RSA' -o -name '*.DSA' -o -name '*.EC' \\) -delete\n\
         rm -f {dir}/classes/module-info.class\n\
         find /work -type f -name '*.java' -not -name module-info.java \
         -not -path '*/test/*' -not -path '*/tests/*' -not -path '/work/runs/*' \
         -not -path '/work/out/*' -not -path '/work/corpus/*' \
         | LC_ALL=C sort | sed 's/.*/\"&\"/' > {dir}/sources\n\
         : > {dir}/hooks\n\
         tr -d '\"' < {dir}/sources | while IFS= read -r f; do\n\
         \x20 if grep -q '^[[:space:]]*@MethodHook' \"$f\"; then printf '%s\\n' \"$f\" \
         >> {dir}/hooks; fi\n\
         done\n\
         if ! javac -proc:none {flags} -cp {dir}/classes:{api} -d {dir}/classes @{dir}/sources \
         2> {dir}/all.log; then\n\
         \x20 tr -d '\"' < {dir}/sources | while IFS= read -r f; do\n\
         \x20   p=$(sed -n 's/^[[:space:]]*package[[:space:]]\\{{1,\\}}\\([A-Za-z0-9_.]*\\).*/\\1/p' \"$f\" \
         | head -n 1 | tr . /)\n\
         \x20   r=$(dirname \"$f\"); echo \"${{r%/$p}}\"\n\
         \x20 done | LC_ALL=C sort -u | paste -s -d : - > {dir}/roots\n\
         \x20 javac -proc:none {flags} -implicit:class -cp {dir}/classes:{api} \
         -sourcepath \"$(cat {dir}/roots)\" -d {dir}/classes /work/{harness} $(cat {dir}/hooks)\n\
         fi\n\
         mkdir -p {dir}/hookclasses\n\
         while IFS= read -r f; do\n\
         \x20 p=$(sed -n 's/^[[:space:]]*package[[:space:]]\\{{1,\\}}\\([A-Za-z0-9_.]*\\).*/\\1/p' \"$f\" \
         | head -n 1)\n\
         \x20 c=$(basename \"$f\" .java); q=${{p:+$p.}}$c; r=$(echo \"$q\" | tr . /)\n\
         \x20 [ -f \"{dir}/classes/$r.class\" ] || continue\n\
         \x20 mkdir -p \"{dir}/hookclasses/$(dirname \"$r\")\"\n\
         \x20 mv {dir}/classes/\"$r\".class {dir}/hookclasses/\"$(dirname \"$r\")\"/\n\
         \x20 for inner in {dir}/classes/\"$r\"\\$*.class; do\n\
         \x20   if [ -f \"$inner\" ]; then mv \"$inner\" {dir}/hookclasses/\"$(dirname \"$r\")\"/; fi\n\
         \x20 done\n\
         \x20 printf '%s\\n' \"$q\" >> {dir}/hooknames\n\
         done < {dir}/hooks\n\
         if [ -s {dir}/hooknames ]; then\n\
         \x20 printf 'Jazzer-Hook-Classes: %s\\n' \"$(paste -s -d : {dir}/hooknames)\" \
         > {dir}/hooks.mf\n\
         \x20 jar --create --file {dir}/classes/{hooks_entry} --manifest {dir}/hooks.mf \
         -C {dir}/hookclasses .\n\
         \x20 launcher='{hook_launcher}'\n\
         else\n\
         \x20 launcher='{launcher}'\n\
         fi\n\
         jar --create --file {dir}/harness.jar -C {dir}/classes .\n\
         printf '%s\\n' '{interpreter}' \"$launcher\" > /work/{output}\n\
         cat {dir}/harness.jar >> /work/{output}\n\
         chmod 0755 /work/{output}\n",
        dir = BUILD_DIR,
        api = JAZZER_API_JAR,
        harness = HARNESS_FILE,
        hooks_entry = hf_engine::jazzer::HOOKS_ENTRY,
        flags = build.args.join(" "),
        jars = LIBRARY_DIRS
            .iter()
            .map(|directory| format!("/work/{directory}/*.jar"))
            .collect::<Vec<_>>()
            .join(" "),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hf_core::target::{InputSurface, Sanitizer, SourceLocation, TargetKind, TargetLanguage};

    fn candidate(file: &str, symbol: &str, signature: &str) -> TargetCandidate {
        TargetCandidate {
            id: uuid::Uuid::new_v4(),
            project_root: PathBuf::from("/project"),
            language: TargetLanguage::Java,
            symbol: symbol.to_owned(),
            kind: TargetKind::Parser,
            location: SourceLocation {
                file: PathBuf::from("/project").join(file),
                line: 6,
                col: 5,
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

    const FRAMES: &str = "// Frame reader.\npackage com.example;\n\nimport java.util.List;\n\npublic final class Frames {\n}\n";

    #[test]
    fn javadoc_throws_tags_are_rejections_too() {
        // JSON-java: `Cookie.toJSONObject(String)` declares no `throws`, but
        // its Javadoc says `@throws JSONException If there is an error
        // parsing the Cookie String.`, and the first smoke input was a
        // "crash": `JSONException: Cookies must have a 'name'`.
        let source = "package org.json;\n\
                      public class Cookie {\n\
                      \x20   /**\n\
                      \x20    * Convert a cookie.\n\
                      \x20    * @param string The cookie specification string.\n\
                      \x20    * @throws JSONException If there is an error parsing the Cookie String.\n\
                      \x20    * @exception Throwable never a rejection\n\
                      \x20    */\n\
                      \x20   @Deprecated\n\
                      \x20   public static JSONObject toJSONObject(String string) {\n";
        let target = candidate(
            "src/main/java/org/json/Cookie.java",
            "Cookie.toJSONObject",
            "public static JSONObject toJSONObject(String string)",
        );
        let mut target = target;
        target.location.line = 10;
        let rendered = template(&target, source).unwrap();
        assert!(
            rendered.contains(" string throws:org.json.JSONException\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("e instanceof org.json.JSONException"),
            "{rendered}"
        );
        // A method with neither stays a bare call.
        target.location.line = 2;
        let plain = template(
            &target,
            "package org.json;\npublic static JSONObject toJSONObject(String string) {\n",
        )
        .unwrap();
        assert!(!plain.contains("throws"), "{plain}");
    }

    #[test]
    fn the_declared_exceptions_are_the_targets_rejections() {
        // JSON-java: `XML.toJSONObject(String) throws JSONException` throws
        // for every malformed document, and the template let it propagate,
        // so the first smoke input was a finding. A checked `throws` did not
        // compile at all: nothing caught it.
        let target = candidate(
            "src/main/java/org/json/XML.java",
            "XML.toJSONObject",
            "public static JSONObject toJSONObject(String string) throws JSONException",
        );
        let source = template(&target, "package org.json;\nimport java.util.Map;\n").unwrap();
        assert_eq!(
            source,
            "// oxfuzz:java-target org.json.XML#toJSONObject string throws:org.json.JSONException\n\
             public final class OxfuzzFuzzTarget {\n\
             \x20   private OxfuzzFuzzTarget() {}\n\
             \n\
             \x20   public static void fuzzerTestOneInput(byte[] data) throws Throwable {\n\
             \x20       try {\n\
             \x20           org.json.XML.toJSONObject(new String(data, java.nio.charset.StandardCharsets.UTF_8));\n\
             \x20       } catch (Throwable e) {\n\
             \x20           if (!(e instanceof org.json.JSONException)) {\n\
             \x20               throw e;\n\
             \x20           }\n\
             \x20       }\n\
             \x20   }\n\
             }\n"
        );
        assert_eq!(render(&recorded_target(&source).unwrap()), source);
        assert!(lint(&source, "XML.toJSONObject").is_empty());

        // Names resolve through imports and java.lang; a broad type is not a
        // rejection, but still needs the `throws` to compile.
        let io = template(
            &candidate(
                "src/main/java/com/example/Codec.java",
                "Codec.read",
                "public static void read(byte[] data) throws java.io.IOException, ParseError, Exception",
            ),
            "package com.example;\nimport com.other.ParseError;\n",
        )
        .unwrap();
        assert!(
            io.contains("throws:java.io.IOException,com.other.ParseError\n"),
            "{io}"
        );
        assert!(
            io.contains("!(e instanceof java.io.IOException || e instanceof com.other.ParseError)"),
            "{io}"
        );
        let broad = template(
            &candidate(
                "Codec.java",
                "Codec.run",
                "public static void run(String text) throws Exception",
            ),
            "package com.example;\n",
        )
        .unwrap();
        assert!(broad.contains(" throws:\n"), "{broad}");
        assert!(
            broad.contains("fuzzerTestOneInput(byte[] data) throws Throwable {\n"),
            "{broad}"
        );
        assert!(!broad.contains("catch"), "{broad}");
        assert_eq!(render(&recorded_target(&broad).unwrap()), broad);
    }

    #[test]
    fn the_package_clause_is_read_before_any_type() {
        assert_eq!(package_name(FRAMES).as_deref(), Some("com.example"));
        assert_eq!(
            package_name("public class Frames {}\n").as_deref(),
            Some("")
        );
        assert_eq!(
            package_name("import a.B;\npackage late;\n").as_deref(),
            Some("")
        );
        assert_eq!(package_name("package com.1bad;\n"), None);
    }

    #[test]
    fn the_input_kinds_are_read_from_the_parameters_of_a_public_static_method() {
        let kinds = |signature: &str| input_kinds(signature, "Frames.parse");
        assert_eq!(
            kinds("public static int parse(byte[] data) {").unwrap(),
            [JavaInputKind::Bytes]
        );
        assert_eq!(
            kinds("public static void parse(final byte data[]) throws IOException {").unwrap(),
            [JavaInputKind::Bytes]
        );
        assert_eq!(
            kinds("static public Frame parse(@Nonnull String text)").unwrap(),
            [JavaInputKind::Text]
        );
        assert_eq!(
            kinds("public static int parse(byte[] data, int size, final boolean strict) {")
                .unwrap(),
            [
                JavaInputKind::Bytes,
                JavaInputKind::Int,
                JavaInputKind::Boolean
            ]
        );
        assert_eq!(
            kinds("public static void set(byte b, short s, long l, char c, float f, double d)")
                .unwrap(),
            [
                JavaInputKind::Byte,
                JavaInputKind::Short,
                JavaInputKind::Long,
                JavaInputKind::Char,
                JavaInputKind::Float,
                JavaInputKind::Double
            ]
        );
        for (signature, reason) in [
            ("public int parse(byte[] data) {", "not static"),
            ("static int parse(byte[] data) {", "not public"),
            ("public static <T> T parse(byte[] data) {", "generic"),
            ("public static int parse() {", "0 parameters"),
            (
                "public static int parse(int a, int b, int c, int d, int e, int f, int g, int h, int i)",
                "9 parameters",
            ),
            ("public static int parse(InputStream in) {", "'InputStream'"),
            (
                "public static int parse(byte[] data, Options options) {",
                "'Options'",
            ),
            ("public static int parse(int[] values) {", "'int[]'"),
            ("public static int parse(int... values) {", "'int...'"),
            ("public static int parse(", "declaration line"),
        ] {
            let error = kinds(signature).unwrap_err().to_string();
            assert!(error.contains(reason), "{signature}: {error}");
        }
    }

    #[test]
    fn a_typed_method_takes_its_arguments_from_the_data_provider() {
        let source = template(
            &candidate(
                "src/main/java/com/example/Frames.java",
                "Frames.read",
                "public static int read(String name, int offset, boolean strict, byte[] data) {",
            ),
            FRAMES,
        )
        .unwrap();
        assert_eq!(
            source,
            "// oxfuzz:java-target com.example.Frames#read string,int,boolean,bytes\n\
             public final class OxfuzzFuzzTarget {\n\
             \x20   private OxfuzzFuzzTarget() {}\n\
             \n\
             \x20   public static void fuzzerTestOneInput(\
             com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n\
             \x20       String a0 = data.consumeString(data.consumeInt(0, 4096));\n\
             \x20       int a1 = data.consumeInt();\n\
             \x20       boolean a2 = data.consumeBoolean();\n\
             \x20       byte[] a3 = data.consumeRemainingAsBytes();\n\
             \x20       com.example.Frames.read(a0, a1, a2, a3);\n\
             \x20   }\n\
             }\n"
        );
        // The recorded directive reproduces the same text, so the template
        // lint holds a typed harness to it as well.
        let recorded = recorded_target(&source).unwrap();
        assert_eq!(recorded.symbol(), "Frames.read");
        assert_eq!(render(&recorded), source);
        assert!(lint(&source, "Frames.read").is_empty());
        assert!(!lint(
            &source.replace("consumeInt()", "consumeInt(0, 1)"),
            "Frames.read"
        )
        .is_empty());
        // A single primitive is decoded too; only one byte[] or String is raw.
        let single = template(
            &candidate(
                "Codec.java",
                "Codec.step",
                "public static void step(long seed)",
            ),
            "public class Codec {}\n",
        )
        .unwrap();
        assert!(single.contains("long a0 = data.consumeLong();\n"));
        assert!(single.contains("Codec.step(a0);\n"));
    }

    #[test]
    fn the_template_calls_the_qualified_method_from_the_default_package() {
        let source = template(
            &candidate(
                "src/main/java/com/example/Frames.java",
                "Frames.parse",
                "public static int parse(byte[] data) {",
            ),
            FRAMES,
        )
        .unwrap();
        assert_eq!(
            source,
            "// oxfuzz:java-target com.example.Frames#parse bytes\n\
             public final class OxfuzzFuzzTarget {\n\
             \x20   private OxfuzzFuzzTarget() {}\n\
             \n\
             \x20   public static void fuzzerTestOneInput(byte[] data) {\n\
             \x20       com.example.Frames.parse(data);\n\
             \x20   }\n\
             }\n"
        );
        assert_eq!(recorded_target(&source).unwrap().symbol(), "Frames.parse");

        let text = template(
            &candidate(
                "Codec.java",
                "Codec.decode",
                "public static void decode(String text)",
            ),
            "public class Codec {}\n",
        )
        .unwrap();
        assert!(text.contains("// oxfuzz:java-target Codec#decode string\n"));
        assert!(text.contains(
            "Codec.decode(new String(data, java.nio.charset.StandardCharsets.UTF_8));\n"
        ));
    }

    #[test]
    fn a_nested_or_misfiled_class_is_refused_with_its_reason() {
        let nested = template(
            &candidate(
                "Frames.java",
                "Frames.Inner.parse",
                "public static int parse(byte[] d)",
            ),
            FRAMES,
        )
        .unwrap_err()
        .to_string();
        assert!(nested.contains("top-level classes"), "{nested}");
        let misfiled = template(
            &candidate(
                "Other.java",
                "Frames.parse",
                "public static int parse(byte[] d)",
            ),
            FRAMES,
        )
        .unwrap_err()
        .to_string();
        assert!(misfiled.contains("named after the file"), "{misfiled}");
    }

    #[test]
    fn lint_accepts_only_the_generated_template_of_the_selected_method() {
        let source = template(
            &candidate(
                "Frames.java",
                "Frames.parse",
                "public static int parse(byte[] data)",
            ),
            FRAMES,
        )
        .unwrap();
        assert!(lint(&source, "Frames.parse").is_empty());
        assert!(lint(&source, "").is_empty());
        assert_eq!(
            lint(&source, "Frames.decode")[0].rule,
            "java-target-mismatch"
        );

        let edited = source.replace(
            "        com.example.Frames.parse(data);\n",
            "        try { com.example.Frames.parse(data); } catch (Throwable ignored) {}\n",
        );
        let findings = lint(&edited, "Frames.parse");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "java-fixed-template");
        assert_eq!(findings[0].line, 6);

        let appended = format!("{source}class Extra {{ static {{ System.exit(0); }} }}\n");
        assert_eq!(
            lint(&appended, "Frames.parse")[0].rule,
            "java-fixed-template"
        );
        assert_eq!(
            lint("public class OxfuzzFuzzTarget {}\n", "Frames.parse")[0].rule,
            "java-target-directive"
        );
        let injected = source.replace("com.example.Frames#parse", "a;Runtime#exec");
        assert_eq!(lint(&injected, "")[0].rule, "java-target-directive");
    }

    #[test]
    fn a_shipped_jazzer_harness_is_called_through_with_its_initializer() {
        let mut shipped = candidate(
            "src/com/example/ExampleFuzzer.java",
            "ExampleFuzzer.fuzzerTestOneInput",
            "public static void fuzzerTestOneInput(FuzzedDataProvider data) throws IOException",
        );
        shipped.kind = TargetKind::ShippedHarness;
        let text = "package com.example;\n\
                    public class ExampleFuzzer {\n\
                    \x20 public static void fuzzerInitialize() {}\n}\n";
        let source = template(&shipped, text).unwrap();
        assert!(source.contains("com.example.ExampleFuzzer.fuzzerInitialize();\n"));
        assert!(source.contains("com.example.ExampleFuzzer.fuzzerTestOneInput(a0);\n"));
        // What the harness declares is not a rejection: only its own code
        // decides what a finding is.
        assert!(!source.contains("IOException") && !source.contains("catch"));
        assert!(source.contains(" throws Throwable {"));
        assert!(lint(&source, "ExampleFuzzer.fuzzerTestOneInput").is_empty());
        let forged = source.replace(" provider throws:", " provider,int throws:");
        assert_eq!(lint(&forged, "")[0].rule, "java-target-directive");

        let without = template(
            &shipped,
            "package com.example;\npublic class ExampleFuzzer {}\n",
        );
        assert!(!without.unwrap().contains("fuzzerInitialize"));
    }

    #[test]
    fn the_build_compiles_staged_sources_and_writes_a_self_starting_jar() {
        let source = template(
            &candidate(
                "Frames.java",
                "Frames.parse",
                "public static int parse(byte[] data)",
            ),
            FRAMES,
        )
        .unwrap();
        let build = build_command(&source, "fuzz_Frames.parse").unwrap();
        assert_eq!(build.compiler, "javac");
        let script = build_script(&build).unwrap();
        assert!(script.starts_with("set -eu\n"));
        assert!(script.contains("-not -path '*/test/*'"));
        assert!(script.contains("-not -path '/work/runs/*'"));
        assert!(script.contains("-not -name module-info.java"));
        // A vendored jar can name an annotation processor, which `javac`
        // would load and run during the compile: project code, before the
        // smoke approval, with the workspace writable. No compile runs one.
        assert_eq!(
            script.matches("javac ").count(),
            script.matches("javac -proc:none ").count(),
            "{script}"
        );
        assert!(script.contains(
            "javac -proc:none -nowarn -encoding UTF-8 \
             -cp /tmp/oxfuzz-jvm/classes:/opt/jazzer/jazzer_standalone.jar \
             -d /tmp/oxfuzz-jvm/classes @/tmp/oxfuzz-jvm/sources \
             2> /tmp/oxfuzz-jvm/all.log; then\n"
        ));
        // Only what the harness reaches, when the whole project does not
        // compile.
        assert!(script.contains("-sourcepath \"$(cat /tmp/oxfuzz-jvm/roots)\""));
        assert!(script.contains("/work/OxfuzzFuzzTarget.java $(cat"));
        // Its custom hooks are loaded from a jar of their own.
        assert!(script.contains("@MethodHook") && script.contains("Jazzer-Hook-Classes: "));
        assert!(script.contains(hf_engine::jazzer::HOOKS_ENTRY));
        // The project's vendored jars are unpacked into the class directory
        // before the compile, so the project compiles against them and the
        // artifact stays one file that carries them.
        assert_eq!(LIBRARY_DIRS, ["lib", "libs"]);
        let unpack = script
            .find("for jar in /work/lib/*.jar /work/libs/*.jar; do")
            .expect("vendored jars are unpacked");
        assert!(script.contains("(cd /tmp/oxfuzz-jvm/classes && jar xf \"$jar\")"));
        assert!(unpack < script.find("javac ").unwrap());
        // A signed dependency's signature does not cover the merged jar.
        for signature in ["'*.SF'", "'*.RSA'", "'*.DSA'", "'*.EC'", "MANIFEST.MF"] {
            assert!(script.contains(signature), "{signature}");
        }
        assert!(is_vendored_library(Path::new("lib/codec-1.2.jar")));
        assert!(is_vendored_library(Path::new("libs/codec.jar")));
        for other in [
            "codec.jar",
            "lib/nested/codec.jar",
            "target/codec.jar",
            "lib/codec.zip",
            "lib/notes.txt",
        ] {
            assert!(!is_vendored_library(Path::new(other)), "{other}");
        }
        assert!(script.contains(
            "launcher='exec jazzer --cp=\"$0\" --target_class=OxfuzzFuzzTarget \
             --reproducer_path=/tmp \"$@\"'\n"
        ));
        assert!(
            script.contains("printf '%s\\n' '#!/bin/sh' \"$launcher\" > /work/fuzz_Frames.parse\n")
        );
        assert!(script.ends_with("chmod 0755 /work/fuzz_Frames.parse\n"));

        for refused in ["", "a b", "../x", "x;y", ".hidden", "a/b"] {
            assert!(build_command(&source, refused).is_err(), "{refused:?}");
        }
        assert!(build_command("class X {}\n", "fuzz_x").is_err());
    }
}
