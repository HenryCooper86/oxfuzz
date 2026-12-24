//! Build and Reproduce steps of a reproduction bundle for the languages whose
//! program is not a compiler line.
//!
//! A Go, Python, Java, JavaScript or Rust harness is started by its own
//! toolchain, and the bundle carries only the harness and the crash input, not
//! the project it exercises. Each recipe therefore says what the bundle lacks
//! and prints the steps the service itself runs, restated for a person with
//! only the language's toolchain and the public fuzzing package. The pinned
//! versions are the sandbox image's, and a test holds them to the Dockerfile.

use std::fmt::Write as _;

use hf_core::target::TargetLanguage;

use crate::repro::ReproReplay;

/// Atheris, as the sandbox image installs it.
const ATHERIS_VERSION: &str = "3.0.0";
/// Jazzer, as the sandbox image installs it.
const JAZZER_VERSION: &str = "0.30.0";
/// Jazzer.js (`@jazzer.js/core`), as the sandbox image installs it.
const JAZZERJS_VERSION: &str = "4.0.0";
/// cargo-fuzz, as the sandbox image installs it.
const CARGO_FUZZ_VERSION: &str = "0.13.2";

/// What a bundle prints for one managed language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Recipe {
    /// The Build block: comments in plain words, then the commands.
    pub(crate) build: String,
    /// The Reproduce block.
    pub(crate) replay: ReproReplay,
}

/// The files of one bundle a recipe names.
pub(crate) struct BundleFiles<'a> {
    /// The harness source the run used.
    pub(crate) harness_source: &'a str,
    /// The harness file's name in the bundle.
    pub(crate) harness_filename: &'a str,
    /// The crash input's name in the bundle.
    pub(crate) input_filename: &'a str,
    /// The name the recipe gives the built program.
    pub(crate) binary_name: &'a str,
    /// The `[package] name` of the Rust crate under test, when the staged
    /// project had a readable manifest.
    pub(crate) rust_crate: Option<&'a str>,
    /// The variables the service's replay of the finding sets, in the order
    /// they are printed. A recipe prints them when its run line starts a
    /// libFuzzer binary or a launcher that hands its arguments to one: all
    /// but the Go recipe, which replays through `go test`.
    pub(crate) replay_environment: &'a [(String, String)],
    /// The libFuzzer flags the service's replay passes before the input,
    /// printed by the same recipes.
    pub(crate) replay_flags: &'a [String],
}

impl BundleFiles<'_> {
    /// The run line of a recipe: `program`, a shell command, under the
    /// variables of the service's replay and with its flags before the
    /// input. The service replays a finding of every libFuzzer-based engine
    /// this way: without leak detection where the run had none, and under
    /// the per-allocation limit of an out-of-memory finding.
    fn run_line(&self, program: &str) -> String {
        self.replay_environment
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .chain(std::iter::once(program.to_owned()))
            .chain(self.replay_flags.iter().cloned())
            .chain(std::iter::once(self.input_filename.to_owned()))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The recipe for `language`, or `None` for C and C++, whose bundle documents
/// a compiler line.
pub(crate) fn managed_recipe(language: TargetLanguage, files: &BundleFiles<'_>) -> Option<Recipe> {
    match language {
        TargetLanguage::C | TargetLanguage::Cpp => None,
        TargetLanguage::Go => Some(go(files)),
        TargetLanguage::Python => Some(python(files)),
        TargetLanguage::Java => Some(java(files)),
        TargetLanguage::JavaScript => Some(javascript(files)),
        TargetLanguage::Rust => Some(rust(files)),
    }
}

/// The sentence every recipe opens with: the bundle does not hold the project.
const NOT_THE_PROJECT: &str = "# This bundle holds the harness and the crash input, not the project. \
Copy its files into a\n# checkout of the project at the revision that was fuzzed and run the steps there.";

/// `word` as one shell word: bare when it holds only characters a shell reads
/// literally, in single quotes otherwise (the Go test selectors hold `$`).
fn shell_word(word: &str) -> String {
    let plain = word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '=' | ':' | '+' | '-'));
    if plain {
        word.to_owned()
    } else {
        format!("'{word}'")
    }
}

fn shell_line(words: &[String]) -> String {
    words
        .iter()
        .map(|word| shell_word(word))
        .collect::<Vec<_>>()
        .join(" ")
}

fn steps(text: String) -> ReproReplay {
    ReproReplay::Steps(text)
}

/// Go: the service builds with `go test -c` from the module root and replays a
/// saved failing input by name from the directory holding its `testdata/fuzz`
/// tree (`hf_engine::go_native::build_replay_args`).
fn go(files: &BundleFiles<'_>) -> Recipe {
    let source = files.harness_source;
    let planned = hf_harness::go_native::fuzz_test(source).and_then(|test| {
        let build = hf_harness::go_native::build_command(source, files.binary_name)?;
        let placed = hf_harness::go_native::harness_path(source)?;
        Ok((test, build, placed))
    });
    let Ok((test, build, placed)) = planned else {
        let text = format!(
            "{NOT_THE_PROJECT}\n\
             # oxfuzz could not read the fuzz test name and the package directory from \
             this harness,\n\
             # so no build command is printed. Place {harness} in the package it tests and \
             build it\n\
             # with `go test -c` and a -fuzz selector for its fuzz test.\n",
            harness = files.harness_filename
        );
        return Recipe {
            build: text.clone(),
            replay: steps(text),
        };
    };
    let binary = format!("./{}", files.binary_name);
    let mut arguments = build.args;
    // The service writes the binary under its sandbox workspace; here it is
    // written beside the module root.
    if let Some(at) = arguments.iter().position(|argument| argument == "-o") {
        if let Some(output) = arguments.get_mut(at + 1) {
            output.clone_from(&binary);
        }
    }
    let mut script = String::from(NOT_THE_PROJECT);
    script.push_str(
        "\n# It needs the project's own Go dependencies (`go mod download`); the sandbox \
         builds offline from\n# the staged tree.\n",
    );
    let placed = placed.to_string_lossy().replace('\\', "/");
    if placed != files.harness_filename {
        let directory = placed
            .rsplit_once('/')
            .map_or(".", |(directory, _)| directory);
        let _ = writeln!(script, "mkdir -p {directory}");
        let _ = writeln!(script, "cp {} {placed}", files.harness_filename);
    }
    let _ = writeln!(script, "go {}", shell_line(&arguments));
    let replay = hf_engine::go_native::build_replay_args(&binary, &test, files.input_filename);
    let mut run = format!(
        "# Go replays a saved failing input by name from testdata/fuzz/{test}/; the input \
         is already in Go's\n# corpus format. Run this from the directory the binary was \
         built in.\n\
         mkdir -p testdata/fuzz/{test}\n\
         cp {input} testdata/fuzz/{test}/{input}\n",
        input = files.input_filename
    );
    run.push_str(&shell_line(&replay));
    Recipe {
        build: script,
        replay: steps(run),
    }
}

/// Python: the harness is the executable script the service starts as
/// `./harness input`, whose first line is `python3 -I`
/// (`hf_engine::atheris::INTERPRETER_LINE`); the libFuzzer inside Atheris
/// replays the file named on its command line.
fn python(files: &BundleFiles<'_>) -> Recipe {
    let build = format!(
        "{NOT_THE_PROJECT}\n\
         # {harness} finds the target module relative to its own location, so put it in the \
         project root.\n\
         # Install the project's own dependencies into the same interpreter first: the harness \
         runs\n\
         # isolated (-I), which ignores PYTHON* variables and the user site directory.\n\
         # Atheris has no wheel for every platform; pip builds it from source and needs clang.\n\
         pip install atheris=={ATHERIS_VERSION}\n",
        harness = files.harness_filename
    );
    Recipe {
        build,
        replay: steps(files.run_line(&format!("python3 -I {}", files.harness_filename))),
    }
}

/// Java: the service compiles the harness class against the project's classes
/// and Jazzer's API jar, then starts `jazzer` through the launcher stub
/// (`hf_engine::jazzer::launcher_stub`, `hf_harness::jvm_jazzer::build_script`).
fn java(files: &BundleFiles<'_>) -> Recipe {
    let build = format!(
        "{NOT_THE_PROJECT}\n\
         # Build the project's classes as the project documents (a class directory or a jar) and \
         name them here.\n\
         PROJECT_CLASSES=/path/to/the/projects/classes\n\
         # Unpack Jazzer {JAZZER_VERSION} from \
         https://github.com/CodeIntelligenceTesting/jazzer/releases/tag/v{JAZZER_VERSION}\n\
         # (the jazzer-linux-* archive for this machine) and name its directory here.\n\
         JAZZER_DIR=/path/to/unpacked/jazzer\n\
         mkdir -p classes\n\
         javac -proc:none -nowarn -encoding UTF-8 -cp \"$PROJECT_CLASSES:$JAZZER_DIR/jazzer_standalone.jar\" \
         -d classes {harness}\n",
        harness = files.harness_filename
    );
    Recipe {
        build,
        replay: steps(format!(
            "# Set PROJECT_CLASSES and JAZZER_DIR as in the Build section.\n{}",
            files.run_line(&format!(
                "\"$JAZZER_DIR/jazzer\" --cp=\"classes:$PROJECT_CLASSES\" \
                 --target_class={class} --reproducer_path=/tmp",
                class = hf_engine::jazzer::TARGET_CLASS,
            ))
        )),
    }
}

/// JavaScript: the harness file is a shell script and an ES module in one. Its
/// second line starts `jazzer-js`, the sandbox image's wrapper around the
/// Jazzer.js command line, and the service runs the file as
/// `./harness input` (`hf_engine::jazzerjs::launcher_lines`).
fn javascript(files: &BundleFiles<'_>) -> Recipe {
    let build = format!(
        "{NOT_THE_PROJECT}\n\
         # {harness} loads the target file relative to its own location, so put it in the \
         project root.\n\
         # Install the project's own dependencies there (npm install), then Jazzer.js:\n\
         npm install --no-save @jazzer.js/core@{JAZZERJS_VERSION}\n\
         # The harness starts a command named jazzer-js. The sandbox image provides it as a \
         wrapper around\n\
         # Jazzer.js's command line; make the same wrapper beside the project.\n\
         mkdir -p .oxfuzz-bin\n\
         printf '#!/bin/sh\\nexec node \"%s/node_modules/@jazzer.js/core/dist/cli.js\" \
         \"$@\"\\n' \"$PWD\" > .oxfuzz-bin/jazzer-js\n\
         chmod 755 .oxfuzz-bin/jazzer-js\n",
        harness = files.harness_filename
    );
    Recipe {
        build,
        replay: steps(files.run_line(&format!(
            "PATH=\"$PWD/.oxfuzz-bin:$PATH\" sh ./{}",
            files.harness_filename
        ))),
    }
}

/// Rust: the service lays out a cargo-fuzz crate beside the staged crate under
/// test, runs `cargo fuzz build`, and replays with the built libFuzzer binary
/// (`hf_harness::cargo_fuzz::build_script`, `fuzz_cargo_toml`).
fn rust(files: &BundleFiles<'_>) -> Recipe {
    let target = hf_harness::cargo_fuzz::sanitize_target_name(files.binary_name);
    let mut build = format!(
        "{NOT_THE_PROJECT}\n\
         # cargo-fuzz needs a nightly toolchain. The project's dependencies resolve through \
         its own\n\
         # Cargo.toml and Cargo.lock; the sandbox builds them offline from a vendored tree.\n\
         rustup toolchain install nightly\n\
         cargo install cargo-fuzz --version {CARGO_FUZZ_VERSION} --locked\n\
         mkdir -p fuzz/fuzz_targets\n\
         cp {harness} fuzz/fuzz_targets/{target}.rs\n",
        harness = files.harness_filename
    );
    if let Some(crate_name) = files.rust_crate {
        let manifest = hf_harness::cargo_fuzz::fuzz_cargo_toml(crate_name, &target);
        let _ = write!(
            build,
            "# This replaces fuzz/Cargo.toml; the sandbox writes the same file.\n\
             cat > fuzz/Cargo.toml <<'EOF'\n{manifest}EOF\n"
        );
    } else {
        build.push_str(
            "# Write fuzz/Cargo.toml: a package depending on libfuzzer-sys = \"0.4\" and on the \
             crate under\n\
             # test by path (path = \"..\"), with one [[bin]] named ",
        );
        let _ = writeln!(
            build,
            "{target} whose path is fuzz_targets/{target}.rs, and an empty [workspace].",
        );
    }
    let _ = writeln!(build, "cargo +nightly fuzz build {target}");
    // A cargo-fuzz binary is a libFuzzer binary, and the service replays it
    // as one.
    let run = files.run_line(&format!("./fuzz/target/*/release/{target}"));
    Recipe {
        build,
        replay: steps(run),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GO_HARNESS: &str = "// oxfuzz:package-dir internal/parse\n\
                              package parse\n\
                              \n\
                              func FuzzParse(f *testing.F) {\n}\n";

    fn files<'a>(harness_source: &'a str, harness_filename: &'a str) -> BundleFiles<'a> {
        BundleFiles {
            harness_source,
            harness_filename,
            input_filename: "crash_input",
            binary_name: "fuzz_bin",
            rust_crate: None,
            replay_environment: &[],
            replay_flags: &[],
        }
    }

    fn steps(recipe: &Recipe) -> &str {
        match &recipe.replay {
            ReproReplay::Steps(text) => text,
            other => panic!("a managed language prints its own steps, got {other:?}"),
        }
    }

    #[test]
    fn c_and_cpp_keep_their_compiler_line() {
        for language in [TargetLanguage::C, TargetLanguage::Cpp] {
            assert_eq!(
                managed_recipe(language, &files("", "harness.c")),
                None,
                "{language:?}"
            );
        }
    }

    /// Go replays a saved failing input by name from the directory that holds
    /// its `testdata/fuzz` tree, as `triage` does, never by a path argument.
    #[test]
    fn go_builds_the_test_binary_and_replays_the_saved_input_by_name() {
        let recipe = managed_recipe(
            TargetLanguage::Go,
            &files(GO_HARNESS, "oxfuzz_fuzz_test.go"),
        )
        .unwrap();
        assert!(
            recipe
                .build
                .contains("go test -c '-fuzz=^FuzzParse$' -o ./fuzz_bin ./internal/parse"),
            "{}",
            recipe.build
        );
        assert!(
            recipe
                .build
                .contains("cp oxfuzz_fuzz_test.go internal/parse/oxfuzz_fuzz_test.go"),
            "{}",
            recipe.build
        );
        assert!(
            recipe.build.contains("not the project"),
            "the missing project is said plainly: {}",
            recipe.build
        );
        let replay = steps(&recipe);
        assert!(
            replay.contains("mkdir -p testdata/fuzz/FuzzParse"),
            "{replay}"
        );
        assert!(
            replay.contains("cp crash_input testdata/fuzz/FuzzParse/crash_input"),
            "{replay}"
        );
        assert!(
            replay.contains("./fuzz_bin '-test.run=^FuzzParse$/^crash_input$' -test.v"),
            "{replay}"
        );
        assert!(!replay.contains("./fuzz_bin crash_input"), "{replay}");
    }

    #[test]
    fn go_in_the_root_package_copies_nothing() {
        let source = "// oxfuzz:package-dir .\npackage p\n\nfunc FuzzRead(f *testing.F) {\n}\n";
        let recipe =
            managed_recipe(TargetLanguage::Go, &files(source, "oxfuzz_fuzz_test.go")).unwrap();
        assert!(
            recipe.build.contains("-o ./fuzz_bin ./."),
            "{}",
            recipe.build
        );
        assert!(!recipe.build.contains("\ncp "), "{}", recipe.build);
    }

    #[test]
    fn go_with_an_unreadable_harness_prints_no_invented_command() {
        let recipe = managed_recipe(
            TargetLanguage::Go,
            &files("package p\n", "oxfuzz_fuzz_test.go"),
        )
        .unwrap();
        assert!(
            recipe.build.lines().all(|line| line.starts_with('#')),
            "only comments, no command: {}",
            recipe.build
        );
        assert!(recipe.build.contains("could not read"), "{}", recipe.build);
    }

    #[test]
    fn python_runs_the_harness_script_under_the_isolated_interpreter() {
        let recipe = managed_recipe(TargetLanguage::Python, &files("", "harness.py")).unwrap();
        assert!(
            recipe.build.contains("pip install atheris==3.0.0"),
            "{}",
            recipe.build
        );
        assert!(recipe.build.contains("not the project"), "{}", recipe.build);
        assert!(
            recipe.build.contains("dependencies"),
            "the project's own dependencies are named: {}",
            recipe.build
        );
        assert!(
            steps(&recipe).ends_with("python3 -I harness.py crash_input"),
            "{}",
            steps(&recipe)
        );
    }

    #[test]
    fn java_compiles_the_harness_class_and_starts_jazzer_on_it() {
        let recipe =
            managed_recipe(TargetLanguage::Java, &files("", "OxfuzzFuzzTarget.java")).unwrap();
        assert!(recipe.build.contains("not the project"), "{}", recipe.build);
        assert!(
            recipe.build.contains(
                "javac -proc:none -nowarn -encoding UTF-8 -cp \"$PROJECT_CLASSES:$JAZZER_DIR/jazzer_standalone.jar\" \
                 -d classes OxfuzzFuzzTarget.java"
            ),
            "{}",
            recipe.build
        );
        assert!(recipe.build.contains("v0.30.0"), "{}", recipe.build);
        assert!(
            steps(&recipe).ends_with(
                "\"$JAZZER_DIR/jazzer\" --cp=\"classes:$PROJECT_CLASSES\" \
                 --target_class=OxfuzzFuzzTarget --reproducer_path=/tmp crash_input"
            ),
            "{}",
            steps(&recipe)
        );
    }

    #[test]
    fn javascript_provides_the_launcher_the_harness_starts() {
        let recipe = managed_recipe(TargetLanguage::JavaScript, &files("", "harness.mjs")).unwrap();
        assert!(
            recipe
                .build
                .contains("npm install --no-save @jazzer.js/core@4.0.0"),
            "{}",
            recipe.build
        );
        assert!(recipe.build.contains("jazzer-js"), "{}", recipe.build);
        assert!(recipe.build.contains("not the project"), "{}", recipe.build);
        assert!(
            steps(&recipe).ends_with("sh ./harness.mjs crash_input"),
            "{}",
            steps(&recipe)
        );
        assert!(steps(&recipe).contains(".oxfuzz-bin"), "{}", steps(&recipe));
    }

    #[test]
    fn rust_lays_out_a_cargo_fuzz_crate_and_runs_the_built_binary() {
        let mut bundle = files("", "harness.rs");
        bundle.rust_crate = Some("libfoo");
        let recipe = managed_recipe(TargetLanguage::Rust, &bundle).unwrap();
        assert!(recipe.build.contains("not the project"), "{}", recipe.build);
        assert!(
            recipe
                .build
                .contains("cargo install cargo-fuzz --version 0.13.2 --locked"),
            "{}",
            recipe.build
        );
        assert!(
            recipe
                .build
                .contains("cp harness.rs fuzz/fuzz_targets/fuzz_bin.rs"),
            "{}",
            recipe.build
        );
        assert!(
            recipe.build.contains("[dependencies.libfoo]"),
            "the manifest names the crate: {}",
            recipe.build
        );
        assert!(
            recipe.build.contains("cargo +nightly fuzz build fuzz_bin"),
            "{}",
            recipe.build
        );
        assert_eq!(
            steps(&recipe),
            "./fuzz/target/*/release/fuzz_bin crash_input"
        );
    }

    /// A cargo-fuzz binary is a libFuzzer binary: the service replays it
    /// under the leak setting of the run and, for an out-of-memory finding,
    /// under the per-allocation limit. The printed line ran it plainly, so
    /// it exited 0 on an input the service had confirmed.
    #[test]
    fn rust_runs_the_binary_under_the_settings_of_the_service_replay() {
        let environment = [("ASAN_OPTIONS".to_owned(), "detect_leaks=0".to_owned())];
        let flags = ["-malloc_limit_mb=1024".to_owned()];
        let mut bundle = files("", "harness.rs");
        bundle.replay_flags = &flags;
        let recipe = managed_recipe(TargetLanguage::Rust, &bundle).unwrap();
        assert_eq!(
            steps(&recipe),
            "./fuzz/target/*/release/fuzz_bin -malloc_limit_mb=1024 crash_input"
        );
        bundle.replay_environment = &environment;
        let recipe = managed_recipe(TargetLanguage::Rust, &bundle).unwrap();
        assert_eq!(
            steps(&recipe),
            "ASAN_OPTIONS=detect_leaks=0 ./fuzz/target/*/release/fuzz_bin \
             -malloc_limit_mb=1024 crash_input"
        );
    }

    /// Atheris, Jazzer and Jazzer.js hand their arguments to the libFuzzer
    /// inside them, and the service replays their findings as it replays a
    /// libFuzzer binary: its launchers pass the flags on. The printed lines
    /// ran the harness plainly.
    #[test]
    fn the_launcher_recipes_run_under_the_settings_of_the_service_replay() {
        let environment = [("ASAN_OPTIONS".to_owned(), "detect_leaks=0".to_owned())];
        let flags = ["-malloc_limit_mb=384".to_owned()];
        let run_line = |language, harness| {
            let mut bundle = files("", harness);
            bundle.replay_environment = &environment;
            bundle.replay_flags = &flags;
            let recipe = managed_recipe(language, &bundle).unwrap();
            steps(&recipe).lines().last().unwrap().to_owned()
        };
        assert_eq!(
            run_line(TargetLanguage::Python, "harness.py"),
            "ASAN_OPTIONS=detect_leaks=0 python3 -I harness.py -malloc_limit_mb=384 crash_input"
        );
        assert_eq!(
            run_line(TargetLanguage::Java, "OxfuzzFuzzTarget.java"),
            "ASAN_OPTIONS=detect_leaks=0 \"$JAZZER_DIR/jazzer\" --cp=\"classes:$PROJECT_CLASSES\" \
             --target_class=OxfuzzFuzzTarget --reproducer_path=/tmp -malloc_limit_mb=384 \
             crash_input"
        );
        assert_eq!(
            run_line(TargetLanguage::JavaScript, "harness.mjs"),
            "ASAN_OPTIONS=detect_leaks=0 PATH=\"$PWD/.oxfuzz-bin:$PATH\" sh ./harness.mjs \
             -malloc_limit_mb=384 crash_input"
        );
    }

    #[test]
    fn rust_without_a_readable_manifest_says_how_to_write_it() {
        let recipe = managed_recipe(TargetLanguage::Rust, &files("", "harness.rs")).unwrap();
        assert!(
            !recipe.build.contains("cat > fuzz/Cargo.toml"),
            "{}",
            recipe.build
        );
        assert!(recipe.build.contains("libfuzzer-sys"), "{}", recipe.build);
    }

    /// The versions printed are the sandbox image's: a bump of the image that
    /// leaves the bundle behind would print a build the image no longer runs.
    #[test]
    fn the_printed_versions_are_the_sandbox_images() {
        let dockerfile = include_str!("../../../docker/sandbox/Dockerfile");
        for (name, version) in [
            ("ATHERIS_VERSION", ATHERIS_VERSION),
            ("JAZZER_VERSION", JAZZER_VERSION),
            ("CARGO_FUZZ_VERSION", CARGO_FUZZ_VERSION),
        ] {
            assert!(
                dockerfile.contains(&format!("ARG {name}={version}\n")),
                "{name} {version} is not the Dockerfile's pin"
            );
        }
        let package = include_str!("../../../docker/sandbox/jazzerjs/package.json");
        assert!(
            package.contains(&format!("\"@jazzer.js/core\": \"{JAZZERJS_VERSION}\"")),
            "{package}"
        );
    }
}
