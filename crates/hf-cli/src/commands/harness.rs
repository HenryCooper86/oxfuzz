use hf_service::{EngineKind, ServiceContainer, TargetLanguage, VerdictLevel};
use std::path::PathBuf;

use crate::ai_policy::apply_ai_policy;
use crate::args::{AiOption, CorpusOp};
use crate::parse::{parse_duration, parse_engine, parse_lang, parse_sanitizer};

pub(crate) enum HarnessOutput {
    Text,
    Json,
}

pub(crate) async fn cmd_harness(
    project: PathBuf,
    target: &str,
    engine: &str,
    lang: &str,
    draft: crate::args::HarnessDraftArgs,
    ai: AiOption,
    repair: usize,
    refine: bool,
    adopt: Option<uuid::Uuid>,
    promote: bool,
    review_bypass: hf_service::HarnessReviewBypass,
    build: &crate::args::HarnessBuildArgs,
) -> anyhow::Result<()> {
    let engine = parse_engine(engine)?;
    let lang = parse_lang(lang)?;
    let crate::args::HarnessBuildArgs {
        sanitizer,
        cmplog,
        persistent,
    } = build;
    let sanitizer = sanitizer.as_deref().map(parse_sanitizer).transpose()?;
    let cmplog = *cmplog;
    let persistent = *persistent;
    let crate::args::HarnessDraftArgs { draft_only, json } = draft;
    let output = if json {
        HarnessOutput::Json
    } else {
        HarnessOutput::Text
    };
    // --draft-only stops before compile/smoke/promotion, so flags that only
    // take effect in those stages must not be silently ignored. (--refine is
    // exempt: it honors --repair during its recompile.)
    if draft_only && !refine && repair > 0 {
        eprintln!("warning: --repair is ignored with --draft-only (the harness is not compiled)");
    }
    if draft_only && promote {
        eprintln!("warning: --promote is ignored with --draft-only (no smoke qualification runs)");
    }
    if draft_only && review_bypass == hf_service::HarnessReviewBypass::Requested {
        eprintln!(
            "warning: --no-llm-review is ignored with --draft-only (no smoke qualification runs)"
        );
    }
    if draft_only && cmplog {
        eprintln!("warning: --cmplog is ignored with --draft-only (the harness is not compiled)");
    }
    let container = crate::approval::bootstrap().await;

    // With --adopt, take a stored revision (for example a campaign's refine
    // proposal) into the target workspace and qualify it. Clap refuses the
    // flags that would choose another source or build identity.
    if let Some(harness_id) = adopt {
        println!("--- Adopting harness revision {harness_id} ---");
        let outcome = container
            .harness_adopt_revision(&project, target, engine, lang, harness_id)
            .await?;
        println!(
            "compile: status={:?} revision={}",
            outcome.status, outcome.harness_id
        );
        print_lint_findings(&outcome.lint);
        qualify_harness(
            &container,
            &project,
            target,
            engine,
            lang,
            promote,
            review_bypass,
            repair,
            ai,
        )
        .await?;
        return Ok(());
    }

    // With --refine, reshape the existing harness toward uncovered reachable
    // functions (coverage-guided), then recompile with auto-repair.
    if refine {
        if sanitizer.is_some() {
            // Refinement rebuilds the SAME harness identity: it keeps the
            // active revision's sanitizer rather than taking a new one, so a
            // requested sanitizer here would be silently ignored.
            anyhow::bail!(
                "--sanitizer does not combine with --refine: refinement keeps the active \
                 revision's build sanitizer; use a fresh `oxfuzz harness --sanitizer ...` to \
                 change it"
            );
        }
        if cmplog {
            // Same identity rule: refinement keeps the active revision's
            // CmpLog setup (rebuilding the companion when it has one), so a
            // requested --cmplog here would be silently ignored.
            anyhow::bail!(
                "--cmplog does not combine with --refine: refinement keeps the active \
                 revision's CmpLog setup; use a fresh `oxfuzz harness --cmplog` to add a \
                 companion"
            );
        }
        if persistent {
            // Same identity rule: refinement keeps the active revision's
            // driver/persistent shape (the build derives it from the refined
            // source), so a requested --persistent here would be silently
            // ignored.
            anyhow::bail!(
                "--persistent does not combine with --refine: refinement keeps the active \
                 revision's harness shape; use a fresh `oxfuzz harness --persistent` to switch \
                 to AFL++ persistent mode"
            );
        }
        println!("--- Refining harness (coverage-guided) ---");
        let outcome = container
            .harness_refine(&project, target, engine, lang, repair.max(1), ai.into())
            .await?;
        println!(
            "refined: status={:?} repairs_used={}",
            outcome.status, outcome.repairs_used
        );
        // Refine must recompile to measure coverage, but --draft-only still means
        // "stop before smoke qualification and promotion".
        if draft_only {
            println!(
                "--draft-only: refined and recompiled; skipping smoke qualification and promotion."
            );
            return Ok(());
        }
        qualify_harness(
            &container,
            &project,
            target,
            engine,
            lang,
            promote,
            review_bypass,
            repair,
            ai,
        )
        .await?;
        return Ok(());
    }

    // With --repair, use the draft -> compile -> repair loop, which recovers
    // harnesses that fail to build on the first draft.
    if repair > 0 && !draft_only {
        println!("--- Generating harness (auto-repair up to {repair}x) ---");
        let outcome = container
            .harness_generate(
                &project,
                target,
                engine,
                lang,
                repair,
                sanitizer,
                cmplog,
                persistent,
                ai.into(),
            )
            .await?;
        println!(
            "compile: status={:?} repairs_used={}",
            outcome.status, outcome.repairs_used
        );
        print_lint_findings(&outcome.lint);
        qualify_harness(
            &container,
            &project,
            target,
            engine,
            lang,
            promote,
            review_bypass,
            repair,
            ai,
        )
        .await?;
        return Ok(());
    }

    let draft = container
        .harness_draft_with_policy(
            &project,
            target,
            engine,
            lang,
            ai.into(),
            sanitizer,
            persistent,
        )
        .await?;
    if matches!(output, HarnessOutput::Json) {
        println!("{}", serde_json::to_string_pretty(&draft)?);
        return Ok(());
    }
    println!("--- Harness draft ---");
    println!("{}", draft.source);
    // Say which generator answered. Under `auto` a provider outage silently
    // substitutes the template, and the two are materially different: the
    // template writes a signature-driven call and nothing else.
    match draft.generator {
        hf_service::DraftGenerator::Llm => println!("generator: llm"),
        hf_service::DraftGenerator::Shipped => {
            println!("generator: none (the project's own fuzz harness, unchanged)");
        }
        hf_service::DraftGenerator::Heuristic if ai == AiOption::Off => {
            println!("generator: heuristic (--ai off)");
        }
        hf_service::DraftGenerator::Heuristic => {
            println!("generator: heuristic");
            eprintln!(
                "note: no model wrote this harness (no provider configured, or the call \
                 failed); pass --ai require to make that an error"
            );
        }
    }
    if draft_only {
        return Ok(());
    }
    println!("\n--- Compiling in sandbox ---");
    let outcome = container
        .harness_compile(
            draft.source,
            &project,
            engine,
            target,
            lang,
            sanitizer,
            cmplog,
        )
        .await?;
    println!("compile: status={:?}", outcome.status);
    print_lint_findings(&outcome.lint);
    qualify_harness(
        &container,
        &project,
        target,
        engine,
        lang,
        promote,
        review_bypass,
        0,
        ai,
    )
    .await?;
    Ok(())
}

/// Print a campaign's coverage-plateau refine proposal and, when it
/// compiled, the command that adopts it. The proposal never replaced the
/// promoted revision, so nothing changes until the operator adopts it.
pub(crate) fn print_refine_proposal(
    note: &str,
    harness_id: Option<uuid::Uuid>,
    project: &std::path::Path,
    target: &str,
    engine: EngineKind,
) {
    println!("  coverage-plateau refine: {note}");
    if let Some(id) = harness_id {
        println!(
            "  adopt it: oxfuzz harness {} --target {target} --engine {} --adopt {id}",
            project.display(),
            engine.as_str()
        );
    }
}

/// Print non-blocking harness lint findings. A blocking finding never reaches
/// here: it fails the compile with the same text in the error.
fn print_lint_findings(findings: &[hf_service::LintFinding]) {
    for finding in findings {
        let severity = match finding.severity {
            hf_service::LintSeverity::Error => "error",
            hf_service::LintSeverity::Warning => "warning",
        };
        println!(
            "lint {severity} {} (line {}): {}",
            finding.rule, finding.line, finding.message
        );
    }
}

fn promotion_required_message() -> &'static str {
    "promotion required: review this harness before a full campaign; rerunning `oxfuzz harness` creates a new draft. To approve a retained source after separate review, use the Work Order import/qualify flow and `oxfuzz work-order promote --attempt <attempt UUID>`"
}

/// What the operator can do when the smoke run itself crashed. Promotion from
/// the command line takes clean smoke evidence only; approving a harness with
/// known findings is a desktop-app decision.
fn smoke_crash_guidance(
    project: &std::path::Path,
    target: &str,
    engine: &str,
    crashes: u32,
) -> String {
    let noun = if crashes == 1 { "crash" } else { "crashes" };
    let project = project.display();
    format!(
        "not promoted: the smoke run found {crashes} {noun}, and `--promote` takes clean smoke \
         evidence only. Inspect the finding with `oxfuzz triage {project} --target {target}`; then \
         fix the bug and rerun, or approve this revision with its known findings: `oxfuzz harness \
         {project} --target {target} --engine {engine} --promote-with-findings`."
    )
}

/// `oxfuzz harness --promote-with-findings`: approve the active revision for
/// full campaigns while retaining the crashes its smoke run found. Drafts,
/// compiles and runs nothing; the service refuses a revision whose smoke run
/// was clean or whose qualification evidence no longer matches.
pub(crate) async fn cmd_harness_promote_with_findings(
    project: PathBuf,
    target: &str,
    engine: &str,
) -> anyhow::Result<()> {
    let engine = parse_engine(engine)?;
    let container = crate::approval::bootstrap().await;
    let harness = container
        .harness_promote_with_findings(&project, target, engine)
        .await?;
    println!(
        "promotion: {:?} with known findings ({})",
        harness.status, harness.id
    );
    Ok(())
}

/// Smoke-qualify the active harness. `smoke_repairs` is the number of
/// smoke-failure repairs the service may make (the `--repair` budget; 0 on a
/// plain draft); each repaired revision is reviewed and approved again. `ai`
/// is the policy those repairs run under.
async fn qualify_harness(
    container: &ServiceContainer,
    project: &std::path::Path,
    target: &str,
    engine: EngineKind,
    lang: TargetLanguage,
    promote: bool,
    review_bypass: hf_service::HarnessReviewBypass,
    smoke_repairs: usize,
    ai: AiOption,
) -> anyhow::Result<()> {
    if review_bypass == hf_service::HarnessReviewBypass::Requested {
        eprintln!(
            "WARNING: --no-llm-review: smoke-qualifying WITHOUT the independent LLM review; \
             the lexical lint gate and the human promotion decision are the only remaining \
             checks before sandboxed execution."
        );
    }
    println!("\n--- Smoke qualification ---");
    let report_repair = |attempt: usize, diagnostics: &str| {
        println!(
            "smoke failed; repairing ({attempt}/{smoke_repairs}): {}",
            diagnostics.lines().next().unwrap_or_default()
        );
    };
    let qualified = container
        .harness_smoke_with_repair(
            project,
            target,
            engine,
            lang,
            review_bypass,
            smoke_repairs,
            &report_repair,
            ai.into(),
        )
        .await?;
    if qualified.smoke_repairs > 0 {
        println!("smoke repairs used: {}", qualified.smoke_repairs);
    }
    let smoke = qualified.smoke;
    println!(
        "smoke: execs/sec={:.0} crashes={} passed={}",
        smoke.summary.execs_per_sec, smoke.summary.crashes, smoke.summary.passed
    );
    println!(
        "behavior: {}",
        serde_json::json!({
            "run_id": smoke.behavior.run_id,
            "input_sensitivity": smoke.behavior.input_sensitivity,
            "entry_rejection": smoke.behavior.entry_rejection,
            "repeated_input_stability": smoke.behavior.repeated_input_stability,
            "persistent_state": smoke.behavior.persistent_state,
            "target_coverage_growth": smoke.behavior.target_coverage_growth,
        })
    );
    // Surface the deterministic verdict so a hollow pass -- compiled and "passed"
    // yet never actually exercising the target -- is not silently promoted.
    match smoke.verdict.level {
        VerdictLevel::Pass => {}
        VerdictLevel::Suspect => println!(
            "  SUSPECT (verify before promoting): {}",
            smoke.verdict.reasons.join("; ")
        ),
        VerdictLevel::Fail => {
            println!("  FAIL: {}", smoke.verdict.reasons.join("; "));
        }
    }
    if promote {
        let harness = container.harness_promote(project, target, engine).await?;
        println!("promotion: {:?} ({})", harness.status, harness.id);
    } else if smoke.summary.crashes > 0 {
        println!(
            "{}",
            smoke_crash_guidance(project, target, engine.as_str(), smoke.summary.crashes)
        );
    } else {
        println!("{}", promotion_required_message());
    }
    Ok(())
}

pub(crate) async fn cmd_run(
    project: PathBuf,
    target: Option<&str>,
    engine: Option<&str>,
    lang: Option<&str>,
    duration: Option<&str>,
    requested_cpus: Option<u32>,
    timeout_ms: Option<u64>,
    resume: bool,
    sanitizer: Option<&str>,
    cmplog: bool,
    seed: Option<u64>,
    replay: Option<&str>,
    ai: AiOption,
) -> anyhow::Result<()> {
    let on_progress = crate::commands::status::printing_sink();

    let summary = if let Some(run_id) = replay {
        // Replay pins the recorded engine/duration/seed; target/engine/duration
        // flags are intentionally not required in this mode.
        let run_id = uuid::Uuid::parse_str(run_id)
            .map_err(|e| anyhow::anyhow!("invalid --replay run id {run_id:?}: {e}"))?;
        let container = std::sync::Arc::new(crate::approval::bootstrap().await);
        println!("\n--- Replaying run {run_id} (live, Ctrl-C to stop) ---");
        let mut handle = {
            let container = std::sync::Arc::clone(&container);
            tokio::spawn(async move { container.replay_run(run_id, &on_progress).await })
        };
        tokio::select! {
            res = &mut handle => res?,
            _ = tokio::signal::ctrl_c() => {
                eprintln!("\n--- Ctrl-C received: cancelling run ---");
                container.cancel_all_runs();
                handle.await?
            }
        }?
    } else {
        let (Some(target), Some(engine)) = (target, engine) else {
            anyhow::bail!("--target and --engine are required unless --replay is given");
        };
        let engine_kind = parse_engine(engine)?;
        // `run` drives the already-built harness, which carries its own
        // language; an explicit `--lang` overrides only seed-target lookup, and
        // omitting it inherits the active harness's language so Go/Python/Java/
        // JavaScript/Rust/C++ runs seed without a redundant `--lang`.
        let explicit_lang = lang.map(parse_lang).transpose()?;
        let sanitizer = sanitizer.map(parse_sanitizer).transpose()?;
        let requested_duration = duration.map(parse_duration).transpose()?;
        // An absent flag defers to the configured `fuzzing.default_resume`;
        // the flag only ever requests resume, never forces a cold start.
        let resume = resume.then_some(true);
        // CmpLog has no configured default: the flag is the only opt-in.
        let cmplog = cmplog.then_some(true);
        let resolved = hf_service::config::resolve_fuzzing_run(
            Some(engine_kind),
            requested_duration,
            requested_cpus,
            timeout_ms,
            resume,
            sanitizer,
            cmplog,
            // An explicit --seed pins the run's RNG; omitted, the service
            // derives a fresh nonzero seed from the run id.
            seed,
        )
        .map_err(anyhow::Error::msg)?;
        let duration_secs = resolved.duration_secs;
        // The flag governs the two model sites of a live run -- the LLM seeds
        // and the dictionary augmentation inside the run -- with the same
        // whole-flow treatment `campaign`/`fuzz` give it. A replay consults
        // no model, and the parser refuses the flag there.
        let container = std::sync::Arc::new(
            apply_ai_policy(crate::approval::bootstrap().await, ai, "this run").await?,
        );
        if ai == AiOption::Off {
            println!("--ai off: no model is called at any step of this run.");
        }
        println!("Checking the active harness of {target} for a {engine} run for {duration_secs}s");
        // Before the seeds: a model draft for a harness this engine cannot run
        // costs minutes and calls for nothing.
        let harness_lang = container
            .check_run_harness(&project, target, engine_kind)
            .await?;
        let seed_lang = explicit_lang.unwrap_or(harness_lang);
        // Ensure a seed corpus exists before running: format-aware LLM seeds
        // when a provider is configured, the service's heuristic seeds
        // otherwise (the same seeding a campaign does). A failure here is not
        // fatal (the engine can still run on an empty corpus) but must not be
        // silent.
        // Announced first: a model draft can take minutes, and without this
        // line the command sits silent before the run header appears.
        println!("\n--- Seeding the corpus for {target} ---");
        if ai != AiOption::Off {
            println!(
                "  asking the model for format-aware seed inputs (this can take a few minutes)"
            );
        }
        match container
            .generate_seeds_llm(&project, target, seed_lang, hf_service::LLM_SEED_COUNT)
            .await
        {
            Ok(seeds) => println!("  {} seed input(s) written to the corpus", seeds.len()),
            Err(e) => eprintln!("warning: could not generate seed corpus: {e}"),
        }

        println!("\n--- Running {engine} for {duration_secs}s (live, Ctrl-C to stop) ---");
        // Run on a task so a Ctrl-C can cancel it cooperatively: the run keeps
        // executing long enough to tear down the sandbox cleanly and return its
        // partial results, rather than being dropped mid-flight.
        let mut handle = {
            let container = std::sync::Arc::clone(&container);
            let project = project.clone();
            let target = target.to_owned();
            tokio::spawn(async move {
                container
                    .run_fuzzer(
                        &project,
                        &target,
                        engine_kind,
                        duration_secs,
                        requested_cpus,
                        timeout_ms,
                        resume,
                        sanitizer,
                        cmplog,
                        seed,
                        &on_progress,
                        ai.into(),
                    )
                    .await
            })
        };
        tokio::select! {
            res = &mut handle => res?,
            _ = tokio::signal::ctrl_c() => {
                eprintln!("\n--- Ctrl-C received: cancelling run ---");
                container.cancel_all_runs();
                handle.await?
            }
        }?
    };
    println!("\n--- Run summary ---");
    match summary.execs {
        Some(rate) => println!("  execs/sec (peak): {rate:.0}"),
        None => println!("  execs/sec: not measured (the engine reported no rate)"),
    }
    if let Some(total) = summary.execs_total {
        println!("  total executions: {total}");
    }
    // These are saved crashing inputs, not distinct bugs: one shallow bug can
    // leave hundreds (a fork-mode libFuzzer run writes one per job), and the
    // artifact scan stops at its safety limit. Triage groups them.
    if summary.crashes > 0 {
        println!(
            "  crashing inputs saved: {} (`oxfuzz triage` groups them into findings)",
            summary.crashes
        );
    } else {
        println!("  crashing inputs saved: 0");
    }
    if let Some(hangs) = summary.hangs {
        println!("  hangs (per-input timeouts): {hangs}");
    }
    println!("  edges covered: {}", summary.edges);
    if summary.stopped_at_first_crash {
        // Single-process libFuzzer exits at its first crash; without this
        // line a near-zero run reads like a full campaign that found little.
        println!(
            "  stopped at the first crash: libFuzzer ends a single-process run there, so the \
             rest of the budget went unused. Fix that crash and rerun, or rerun with --cpus 2 \
             or more: fork mode continues past crashes (fuzzing.sandbox.max_cpus caps it)."
        );
    }
    if summary.cmplog {
        // Cost visibility: the companion ran on interesting inputs, so this
        // run's exec/s is not comparable with a plain run's.
        println!(
            "  cmplog (redqueen input-to-state): active -- expect lower exec/s than a plain run"
        );
    }
    if let Some(proposal) = &summary.stagnation {
        println!("  coverage stalled: {}", stagnation_advice(proposal));
    }
    Ok(())
}

/// The operator-facing advice for a coverage-plateau proposal. The proposal
/// escalates with how long coverage stayed flat, so each tier names its own
/// next step instead of printing the enum's debug name.
fn stagnation_advice(proposal: &hf_service::StagnationProposal) -> &'static str {
    match proposal {
        hf_service::StagnationProposal::CustomMutator => {
            "improve the inputs -- add seeds (`oxfuzz corpus --op llmseed`), a dictionary \
             (`oxfuzz dict --set`), or a custom mutator (`oxfuzz mutator`)"
        }
        hf_service::StagnationProposal::NewHarness => {
            "regenerate the harness to reach new code (`oxfuzz harness --refine`)"
        }
        hf_service::StagnationProposal::Stop => {
            "flat for a long time -- this target looks exhausted; consider stopping it"
        }
    }
}

#[cfg(test)]
mod stagnation_advice_tests {
    use hf_service::StagnationProposal;

    #[test]
    fn each_tier_names_its_own_next_step_not_a_debug_name() {
        let inputs = super::stagnation_advice(&StagnationProposal::CustomMutator);
        assert!(
            inputs.contains("--op llmseed") && inputs.contains("dict"),
            "{inputs}"
        );
        assert!(super::stagnation_advice(&StagnationProposal::NewHarness).contains("--refine"));
        assert!(super::stagnation_advice(&StagnationProposal::Stop).contains("stopping"));
        for proposal in [
            StagnationProposal::CustomMutator,
            StagnationProposal::NewHarness,
            StagnationProposal::Stop,
        ] {
            let advice = super::stagnation_advice(&proposal);
            assert!(!advice.contains("CustomMutator") && !advice.contains("NewHarness"));
        }
    }
}

/// Ask for a harness repair from one finding and print how to adopt it.
#[cfg(feature = "finding-repair")]
pub(crate) async fn cmd_finding_repair(
    project: PathBuf,
    finding: uuid::Uuid,
    ai: AiOption,
) -> anyhow::Result<()> {
    /// Compile repairs a proposal may use, as for `--refine`.
    const COMPILE_ATTEMPTS: usize = 2;
    let container = crate::approval::bootstrap().await;
    let repair = container
        .finding_harness_repair(&project, finding, COMPILE_ATTEMPTS, ai.into())
        .await?;
    println!("{}", repair.detail);
    if let Some(harness_id) = repair.harness_id {
        println!(
            "adopt it: oxfuzz harness {} --target {} --engine {} --lang {} --adopt {harness_id}",
            project.display(),
            repair.target,
            repair.engine,
            repair.lang,
        );
    }
    Ok(())
}

/// Explain that finding-driven repair was excluded from this build.
#[cfg(not(feature = "finding-repair"))]
pub(crate) async fn cmd_finding_repair(
    _project: PathBuf,
    _finding: uuid::Uuid,
    _ai: AiOption,
) -> anyhow::Result<()> {
    anyhow::bail!("finding-driven harness repair is not included in this build")
}

/// Record or withdraw the review that releases a held finding to exports.
#[cfg(feature = "triage-disposition")]
pub(crate) async fn cmd_usage_review(
    project: PathBuf,
    finding: uuid::Uuid,
    accepted: bool,
) -> anyhow::Result<()> {
    let container = crate::approval::bootstrap().await;
    let item = container
        .finding_usage_review(&project, finding, accepted)
        .await?;
    if accepted {
        println!("Finding {finding} is released to SARIF and DefectDojo.");
    } else {
        println!("Finding {finding} is held until its harness usage is reviewed.");
    }
    println!("{}", item.disposition.action_detail);
    Ok(())
}

/// Explain that finding review was excluded from this build.
#[cfg(not(feature = "triage-disposition"))]
pub(crate) async fn cmd_usage_review(
    _project: PathBuf,
    _finding: uuid::Uuid,
    _accepted: bool,
) -> anyhow::Result<()> {
    anyhow::bail!("finding review is not included in this build")
}

pub(crate) async fn cmd_triage(project: PathBuf, target: &str, ai: AiOption) -> anyhow::Result<()> {
    let container = crate::approval::bootstrap().await;
    let crashes = container.triage(&project, target, ai.into()).await?;
    if crashes.is_empty() {
        println!("No findings to triage.");
        return Ok(());
    }
    println!("{} unique crash(es) after dedup.", crashes.len());
    // Advisory per-crash LLM verdict: `None` for every crash under `--ai off`
    // or with no provider configured; `require` turns a missing provider or a
    // failed call into an error. The verdict never reclassifies a crash, only
    // informs review.
    let verdicts = container
        .verify_crashes(target, &project, &crashes, ai.into())
        .await?;
    let reports: Vec<serde_json::Value> = crashes
        .iter()
        .zip(verdicts)
        .map(|(c, verdict)| {
            serde_json::json!({
                "id": c.id,
                "kind": format!("{:?}", c.kind),
                "summary": c.summary,
                "stack_signature": c.stack_signature,
                "input_path": c.input_path,
                "minimized": c.minimized,
                "verdict": verdict,
            })
        })
        .collect();
    println!("\n{}", serde_json::to_string_pretty(&reports)?);
    Ok(())
}

pub(crate) async fn cmd_corpus(
    project: PathBuf,
    target: &str,
    op: CorpusOp,
    lang: &str,
    from: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    if from.is_some() && op != CorpusOp::Import {
        anyhow::bail!("--from is only read by `--op import`; it has no effect on this operation");
    }
    // The LLM paths discover and resolve the target in this language, so it
    // is parsed once up front (2.14: reject the value at the boundary) even
    // for ops that never use it.
    let lang = parse_lang(lang)?;
    let container = crate::approval::bootstrap().await;
    match op {
        CorpusOp::Seed => {
            let change = container.corpus_seed(&project, target).await?;
            println!(
                "Seeded {} new entries ({} in the corpus).",
                change.added, change.total
            );
        }
        CorpusOp::Llmseed => {
            let entries = container
                .generate_seeds_llm(&project, target, lang, hf_service::LLM_SEED_COUNT)
                .await?;
            println!("Generated {} LLM seed(s).", entries.len());
        }
        CorpusOp::Grow => {
            let change = container.corpus_grow(&project, target).await?;
            println!(
                "Added {} entries; corpus now has {} entries.",
                change.added, change.total
            );
        }
        CorpusOp::Prune => {
            let outcome = container.corpus_prune(&project, target).await?;
            println!(
                "Removed byte duplicates: {} -> {} entries ({} -> {} bytes).",
                outcome.before, outcome.after, outcome.before_bytes, outcome.after_bytes
            );
        }
        CorpusOp::Cprune => {
            let outcome = container.corpus_prune_coverage(&project, target).await?;
            println!(
                "Coverage-pruned {} -> {} entries.",
                outcome.before, outcome.after
            );
        }
        CorpusOp::AflCmin => {
            let outcome = container.corpus_afl_cmin(&project, target).await?;
            println!(
                "afl-cmin distilled {} -> {} entries ({} -> {} bytes).",
                outcome.before, outcome.after, outcome.before_bytes, outcome.after_bytes
            );
        }
        CorpusOp::Survival => {
            let report = container.seed_survival(&project, target).await?;
            let ratio = report.survival_ratio.map_or_else(
                || "n/a".to_owned(),
                |ratio| format!("{:.0}%", ratio * 100.0),
            );
            println!(
                "Seed survival for '{target}': {} survive, {} die at entry, {} not measured, of {} seeds (ratio {ratio}).",
                report.survives, report.dies_at_entry, report.not_measured, report.total
            );
        }
        CorpusOp::Regen => {
            let outcome = container
                .regenerate_dead_seeds(&project, target, lang)
                .await?;
            println!(
                "Regenerated {}/{} dying seed(s); {} replacement(s) written: {} survive, {} die at entry, {} not measured.",
                outcome.removed_dead,
                outcome.replacements_requested,
                outcome.replacements_added,
                outcome.replacement_survives,
                outcome.replacement_dies_at_entry,
                outcome.replacement_not_measured
            );
        }
        CorpusOp::Import => {
            let source =
                from.ok_or_else(|| anyhow::anyhow!("corpus import requires --from <directory>"))?;
            let outcome = container.corpus_import(&project, target, source).await?;
            println!(
                "Imported {} input(s) / {} bytes; {} duplicate(s), {} skipped; corpus {} -> {} inputs ({} -> {} bytes).",
                outcome.added,
                outcome.added_bytes,
                outcome.duplicates,
                outcome.skipped,
                outcome.before.inputs,
                outcome.after.inputs,
                outcome.before.bytes,
                outcome.after.bytes
            );
        }
        CorpusOp::Minimize => {
            let outcome = container.corpus_minimize(&project, target).await?;
            println!("Minimized {} -> {} entries.", outcome.before, outcome.after);
        }
        CorpusOp::Absorb => {
            let n = container.corpus_absorb_crashes(&project, target).await?;
            println!("Absorbed {n} crash reproducer(s) into the corpus.");
        }
        #[cfg(feature = "concolic-enrichment")]
        CorpusOp::Concolic => {
            let outcome = container.corpus_concolic(&project, target).await?;
            println!(
                "Explored {} input(s), skipped {} ({:?}).",
                outcome.inputs_explored, outcome.inputs_skipped, outcome.stop_reason
            );
            println!(
                "Solver produced {} input(s), {} of them novel.",
                outcome.inputs_solved, outcome.inputs_novel
            );
            println!(
                "Corpus {} -> {} entries.",
                outcome.corpus_size_before, outcome.corpus_size_after
            );
        }
        CorpusOp::List => {
            let corpus = container.corpus_inventory(&project, target).await?;
            println!("{}", serde_json::to_string_pretty(&corpus.entries)?);
        }
    }
    Ok(())
}

/// Print the entry points no retained measurement has covered.
///
/// Rendering only: the ranking, the attempt history, and the unavailable
/// reason all arrive decided by `hf-service` (Engineering Protocol 2.9).
#[cfg(feature = "unreached-surface")]
pub(crate) async fn cmd_unreached(project: PathBuf, lang: &str) -> anyhow::Result<()> {
    use hf_service::SurfaceMeasurement;

    let language = parse_lang(lang)?;
    let container = crate::approval::bootstrap().await;
    let view = container.unreached_surface(&project, language).await?;

    match &view.measurement {
        SurfaceMeasurement::Unavailable { reason }
            if reason == hf_service::unreached_surface::LANGUAGE_NOT_MEASURED =>
        {
            eprintln!(
                "Coverage is measured for C, C++ and Rust harnesses, so a {} project has no \
                 coverage measurement to read; each run summary reports its engine's own \
                 coverage counter as edges.",
                language.as_str()
            );
            return Ok(());
        }
        SurfaceMeasurement::Unavailable { reason } => {
            eprintln!(
                "No coverage measurement is retained for this project ({reason}); \
                 nothing can be called unreached until something has been measured."
            );
            return Ok(());
        }
        SurfaceMeasurement::Retained { measurements } => {
            println!(
                "Unreached entry points (absent from {measurements} retained measurement(s)):"
            );
        }
    }
    if view.candidates.is_empty() {
        println!("  none -- every discovered candidate has been covered.");
        return Ok(());
    }
    for candidate in &view.candidates {
        println!(
            "  {:<40} score {:.2}  {:?}",
            candidate.symbol, candidate.discovery_score, candidate.attempt
        );
    }
    Ok(())
}

/// Rendering only: the attribution tiers and ordering arrive decided by
/// `hf-service` (Engineering Protocol 2.9).
#[cfg(feature = "unreached-surface")]
pub(crate) async fn cmd_attribution(project: PathBuf, lang: &str) -> anyhow::Result<()> {
    use hf_service::{AttributionTier, SurfaceMeasurement};

    let language = parse_lang(lang)?;
    let container = crate::approval::bootstrap().await;
    let view = container.coverage_attribution(&project, language).await?;

    match &view.measurement {
        SurfaceMeasurement::Unavailable { reason }
            if reason == hf_service::unreached_surface::LANGUAGE_NOT_MEASURED =>
        {
            eprintln!(
                "Coverage is measured for C, C++ and Rust harnesses, so a {} project has no \
                 coverage measurement to read; each run summary reports its engine's own \
                 coverage counter as edges.",
                language.as_str()
            );
            return Ok(());
        }
        SurfaceMeasurement::Unavailable { reason } => {
            eprintln!(
                "No coverage measurement is retained for this project ({reason}); \
                 nothing can be attributed until something has been measured."
            );
            return Ok(());
        }
        SurfaceMeasurement::Retained { measurements } => {
            println!(
                "Coverage attribution over {measurements} retained measurement(s), \
                 ordered for the next harness:"
            );
        }
    }
    if view.candidates.is_empty() {
        println!("  none -- no discovered candidates.");
        return Ok(());
    }
    for candidate in &view.candidates {
        let tier = match &candidate.tier {
            AttributionTier::Untouched => "untouched".to_owned(),
            AttributionTier::Partial { covered, total } => {
                format!("partial {covered}/{total}")
            }
            AttributionTier::Saturated { covered, total } => {
                format!("saturated {covered}/{total}")
            }
        };
        println!(
            "  {:<40} score {:.2}  covered {:.0}%  {}",
            candidate.symbol,
            candidate.discovery_score,
            candidate.covered_share * 100.0,
            tier
        );
    }
    Ok(())
}

#[cfg(test)]
mod promotion_guidance_tests {
    use super::{promotion_required_message, smoke_crash_guidance};

    #[test]
    fn a_crashing_smoke_run_is_not_pointed_at_a_promotion_that_will_refuse() {
        // `work-order promote` accepts clean smoke evidence only, so naming it
        // after a crashing smoke run sent the operator to a refusal.
        let message = smoke_crash_guidance(
            std::path::Path::new("/proj"),
            "parse_number",
            "libfuzzer",
            1,
        );

        assert!(message.contains("found 1 crash"), "{message}");
        assert!(
            message.contains("oxfuzz triage /proj --target parse_number"),
            "{message}"
        );
        assert!(message.contains("known findings"), "{message}");
        assert!(
            message.contains(
                "oxfuzz harness /proj --target parse_number --engine libfuzzer --promote-with-findings"
            ),
            "the command line names its own way to approve the findings: {message}"
        );
        assert!(!message.contains("work-order promote"), "{message}");
        assert!(
            smoke_crash_guidance(std::path::Path::new("/p"), "t", "afl++", 2).contains("2 crashes")
        );
    }

    #[test]
    fn non_promoting_harness_run_explains_that_rerunning_creates_a_new_draft() {
        let message = promotion_required_message();

        assert!(message.contains("rerunning `oxfuzz harness` creates a new draft"));
        assert!(message.contains("work-order promote --attempt"));
        assert!(!message.contains("rerun this command with --promote"));
    }
}

#[cfg(test)]
mod corpus_from_tests {
    use crate::args::CorpusOp;

    #[tokio::test]
    async fn from_is_rejected_for_an_operation_that_ignores_it() {
        let error = super::cmd_corpus(
            std::path::PathBuf::from("/p"),
            "t",
            CorpusOp::Grow,
            "c",
            Some(std::path::Path::new("/seeds")),
        )
        .await
        .expect_err("--from must be rejected for grow");
        assert!(error.to_string().contains("--from"), "{error}");
    }
}
