//! How a C or C++ project uses a function: who calls it, with what setup, and
//! what its parameter types are.
//!
//! A signature does not say that a handle comes from `parser_new` and goes back
//! to `parser_free`, or that every caller terminates the string first. The
//! project's own callers do. This module reads that out of single source files;
//! the caller decides which files to read and how much of the result to keep.

use hf_core::target::TargetLanguage;
use tree_sitter::{Node, Parser, Tree};

use crate::scanner::{find_parameter_list, function_name_node, walk_nodes};

/// A caller at most this long is shown whole.
const MAX_CALLER_LINES: usize = 40;

/// Lines kept before and after the call of a longer caller. With the caller's
/// first line and a gap mark they stay within [`MAX_CALLER_LINES`].
const LINES_BEFORE_CALL: usize = 24;
const LINES_AFTER_CALL: usize = 12;

/// Lines kept of one type definition.
const MAX_TYPE_LINES: usize = 40;

/// Characters kept of one function declaration.
const MAX_DECLARATION_CHARS: usize = 300;

/// Parameters of one function looked at.
const MAX_PARAMETERS: usize = 64;

/// Words of a function name that say it produces a usable handle.
const CREATE_WORDS: [&str; 7] = ["new", "create", "init", "open", "alloc", "make", "setup"];

/// Words of a function name that say it ends the life of a handle.
const RELEASE_WORDS: [&str; 12] = [
    "free", "destroy", "delete", "release", "close", "unref", "cleanup", "dispose", "fini", "term",
    "deinit", "end",
];

/// One call of a function, shown in the function that makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSite {
    /// The function containing the call.
    pub function: String,
    /// Line of the call, 1-indexed.
    pub line: u32,
    /// Line of the first line of `text`.
    pub first_line: u32,
    /// The containing function, cut around the call when it is long.
    pub text: String,
}

/// What a function does to the life of a handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleRole {
    Creates,
    Releases,
}

/// A declared function that creates or releases a handle type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleFunction {
    pub role: HandleRole,
    /// The declaration on one line.
    pub declaration: String,
}

fn parse(source: &str, language: TargetLanguage) -> Option<Tree> {
    let grammar = match language {
        TargetLanguage::C => tree_sitter_c::LANGUAGE.into(),
        TargetLanguage::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        _ => return None,
    };
    let mut parser = Parser::new();
    parser.set_language(&grammar).ok()?;
    parser.parse(source, None)
}

fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or_default()
}

/// The unqualified name of a symbol: `parse` of `Json::Reader::parse`.
fn last_segment(symbol: &str) -> &str {
    symbol.rsplit("::").next().unwrap_or(symbol).trim()
}

/// The name a call expression calls, without object or namespace.
fn callee<'a>(call: Node<'_>, source: &'a str) -> &'a str {
    let Some(mut function) = call.child_by_field_name("function") else {
        return "";
    };
    loop {
        let next = match function.kind() {
            "field_expression" => function.child_by_field_name("field"),
            "qualified_identifier" | "template_function" | "template_method" => {
                function.child_by_field_name("name")
            }
            _ => None,
        };
        match next {
            Some(inner) => function = inner,
            None => return text(function, source),
        }
    }
}

/// A function definition the walk is inside of.
struct EnclosingFunction {
    caller: String,
    first: usize,
    last: usize,
    end_byte: usize,
    /// Whether one of its calls is already listed.
    listed: bool,
}

/// The calls of `symbol` in one C or C++ source file, one per calling
/// function, in file order.
///
/// A recursive call is left out: it shows no caller's setup.
#[must_use]
pub fn call_sites(source: &str, language: TargetLanguage, symbol: &str) -> Vec<CallSite> {
    let name = last_segment(symbol);
    if name.is_empty() {
        return Vec::new();
    }
    let Some(tree) = parse(source, language) else {
        return Vec::new();
    };
    let rows: Vec<&str> = source.lines().collect();
    let mut found: Vec<CallSite> = Vec::new();
    // The walk visits a function before its body, so the functions around a
    // call are the ones not yet ended. Asking each call for its ancestors
    // instead costs the square of the nesting depth.
    let mut enclosing: Vec<EnclosingFunction> = Vec::new();
    walk_nodes(tree.root_node(), &mut |node| {
        while enclosing
            .last()
            .is_some_and(|function| function.end_byte <= node.start_byte())
        {
            enclosing.pop();
        }
        if node.kind() == "function_definition" {
            enclosing.push(EnclosingFunction {
                caller: node
                    .child_by_field_name("declarator")
                    .and_then(function_name_node)
                    .map_or("", |name| text(name, source))
                    .to_owned(),
                first: node.start_position().row,
                last: node.end_position().row,
                end_byte: node.end_byte(),
                listed: false,
            });
            return;
        }
        if node.kind() != "call_expression" {
            return;
        }
        let Some(function) = enclosing.last_mut() else {
            return;
        };
        if function.listed || function.caller == name || callee(node, source) != name {
            return;
        }
        function.listed = true;
        let call = node.start_position().row;
        found.push(CallSite {
            function: function.caller.clone(),
            line: line_number(call),
            first_line: line_number(function.first),
            text: caller_text(&rows, function.first, call, function.last),
        });
    });
    found.sort_by_key(|site| site.first_line);
    found
}

fn line_number(row: usize) -> u32 {
    u32::try_from(row + 1).unwrap_or(u32::MAX)
}

/// Rows `first..=last`, or the first row and the rows around `call`.
fn caller_text(source: &[&str], first: usize, call: usize, last: usize) -> String {
    let rows = |from: usize, to: usize| {
        source
            .get(from..source.len().min(to + 1))
            .unwrap_or_default()
            .join("\n")
    };
    if last - first < MAX_CALLER_LINES {
        return rows(first, last);
    }
    let from = call.saturating_sub(LINES_BEFORE_CALL).max(first);
    let to = (call + LINES_AFTER_CALL).min(last);
    let mut shown = String::new();
    if from > first {
        shown.push_str(&rows(first, first));
        shown.push_str("\n  /* ... */\n");
    }
    shown.push_str(&rows(from, to));
    if to < last {
        shown.push_str("\n  /* ... */");
    }
    shown
}

/// The project-defined type names among the parameters of `signature`, in
/// order, each once.
///
/// Built-in and `std` types are left out. The text before the parameter list
/// is ignored, so a signature with or without a return type reads the same.
#[must_use]
pub fn parameter_types(signature: &str) -> Vec<String> {
    let Some(open) = signature.find('(') else {
        return Vec::new();
    };
    let source = format!("void f{};", signature[open..].trim_end_matches(';'));
    let Some(tree) = parse(&source, TargetLanguage::Cpp) else {
        return Vec::new();
    };
    let Some(list) = find_parameter_list(tree.root_node()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    for index in 0..list.named_child_count().min(MAX_PARAMETERS) {
        let Some(name) = u32::try_from(index)
            .ok()
            .and_then(|index| list.named_child(index))
            .and_then(|parameter| parameter.child_by_field_name("type"))
            .and_then(|kind| named_type(kind, &source))
        else {
            continue;
        };
        if !names.iter().any(|known| known == name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// The name of a user-defined type node: `parser` of both `parser` and
/// `struct parser`. `None` for a built-in type or one from `std`.
fn named_type<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    match node.kind() {
        "type_identifier" => Some(text(node, source)),
        "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier" => node
            .child_by_field_name("name")
            .map(|name| text(name, source)),
        "qualified_identifier" => {
            let scope = node.child_by_field_name("scope")?;
            if text(scope, source) == "std" {
                return None;
            }
            named_type(node.child_by_field_name("name")?, source)
        }
        _ => None,
    }
}

/// The definition of type `name` in one source file, cut to a bounded number
/// of lines. A declaration without a body is not a definition.
#[must_use]
pub fn type_definition(source: &str, language: TargetLanguage, name: &str) -> Option<String> {
    let tree = parse(source, language)?;
    let mut found: Option<(usize, usize)> = None;
    walk_nodes(tree.root_node(), &mut |node| {
        if found.is_some() {
            return;
        }
        let matches = match node.kind() {
            "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier" => {
                node.child_by_field_name("body").is_some()
                    && node
                        .child_by_field_name("name")
                        .is_some_and(|tag| text(tag, source) == name)
            }
            "type_definition" => {
                node.child_by_field_name("type")
                    .is_some_and(|kind| kind.child_by_field_name("body").is_some())
                    && node
                        .child_by_field_name("declarator")
                        .is_some_and(|alias| text(alias, source) == name)
            }
            _ => false,
        };
        if matches {
            let end = if node.kind() == "type_definition" {
                node.end_byte()
            } else {
                // Include the `;`, or a declarator that follows the body.
                source[node.end_byte()..]
                    .find(';')
                    .map_or(node.end_byte(), |offset| node.end_byte() + offset + 1)
            };
            found = Some((node.start_byte(), end));
        }
    });
    let (start, end) = found?;
    let definition = source.get(start..end)?;
    let mut lines: Vec<&str> = definition.lines().take(MAX_TYPE_LINES).collect();
    if definition.lines().count() > MAX_TYPE_LINES {
        lines.push("  /* ... */");
    }
    Some(lines.join("\n"))
}

/// The functions one header or source file declares that create or release a
/// `handle`, in file order.
///
/// A function creates a handle when it returns a pointer to one without taking
/// one, or takes one and is named like an initializer. It releases one when it
/// takes one and is named like a destructor.
#[must_use]
pub fn handle_functions(
    source: &str,
    language: TargetLanguage,
    handle: &str,
) -> Vec<HandleFunction> {
    let Some(tree) = parse(source, language) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    walk_nodes(tree.root_node(), &mut |node| {
        if node.kind() != "declaration" {
            return;
        }
        let Some(declarator) = node.child_by_field_name("declarator") else {
            return;
        };
        let (Some(name), Some(parameters)) = (
            function_name_node(declarator),
            find_parameter_list(declarator),
        ) else {
            return;
        };
        let returns_handle = declarator.kind() == "pointer_declarator"
            && node
                .child_by_field_name("type")
                .and_then(|kind| named_type(kind, source))
                == Some(handle);
        let takes_handle = (0..parameters.named_child_count().min(MAX_PARAMETERS))
            .filter_map(|index| parameters.named_child(u32::try_from(index).ok()?))
            .filter_map(|parameter| parameter.child_by_field_name("type"))
            .any(|kind| named_type(kind, source) == Some(handle));
        let words = name_words(text(name, source));
        let named = |known: &[&str]| words.iter().any(|word| known.contains(&word.as_str()));
        let role = if returns_handle && !takes_handle || takes_handle && named(&CREATE_WORDS) {
            HandleRole::Creates
        } else if takes_handle && named(&RELEASE_WORDS) {
            HandleRole::Releases
        } else {
            return;
        };
        let declaration = text(node, source)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if declaration.chars().count() <= MAX_DECLARATION_CHARS {
            found.push(HandleFunction { role, declaration });
        }
    });
    found
}

/// The lowercase words of a `snake_case` or `CamelCase` name.
fn name_words(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut previous_lower = false;
    for character in name.chars() {
        if !character.is_alphanumeric() {
            words.push(String::new());
            previous_lower = false;
            continue;
        }
        if words.is_empty() || (character.is_uppercase() && previous_lower) {
            words.push(String::new());
        }
        previous_lower = character.is_lowercase() || character.is_numeric();
        if let Some(word) = words.last_mut() {
            word.extend(character.to_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Whether a project-relative path lies in a directory of tests, examples,
/// benchmarks or fuzzers: code that uses the library rather than being it.
#[must_use]
pub fn is_auxiliary_path(relative: &std::path::Path) -> bool {
    relative.parent().is_some_and(|parent| {
        parent.components().any(|component| {
            component.as_os_str().to_str().is_some_and(|name| {
                crate::scanner::AUXILIARY_DIRS.contains(&name.to_ascii_lowercase().as_str())
            })
        })
    })
}
