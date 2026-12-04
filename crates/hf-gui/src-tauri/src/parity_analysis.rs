//! Desktop wrappers for analysis operations the command line already offers:
//! bisection, regression replay, corpus maintenance, coverage reports, the
//! trust audit, and edge-set comparison. Thin adapters over `hf-service`.

use std::path::PathBuf;

use hf_service::TargetLanguage;

use crate::state::AppState;
use crate::workflow_approval::{with_user_approval, ExplicitAction};

fn json<T: serde::Serialize>(value: T) -> Result<serde_json::Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

/// Find the first commit at which a triaged crash input crashes.
#[cfg(feature = "crash-bisection")]
#[tauri::command]
pub async fn bisect_crash(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    target: String,
    crash_id: String,
    good: String,
    bad: Option<String>,
) -> Result<serde_json::Value, String> {
    let outcome = with_user_approval(&state.container, ExplicitAction::RunHarness)
        .bisect_crash(
            &project,
            &target,
            &crash_id,
            &good,
            bad.as_deref().filter(|revision| !revision.is_empty()),
        )
        .await
        .map_err(|error| error.to_string())?;
    json(outcome)
}

/// Replay the stored crashes of a target against its current harness.
#[tauri::command]
pub async fn verify_regressions(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    target: String,
) -> Result<serde_json::Value, String> {
    let results = with_user_approval(&state.container, ExplicitAction::Triage)
        .verify_regressions(&project, &target)
        .await
        .map_err(|error| error.to_string())?;
    json(results)
}

/// Minimize the corpus with `afl-cmin` in the sandbox.
#[tauri::command]
pub async fn corpus_afl_cmin(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    target: String,
) -> Result<serde_json::Value, String> {
    let outcome = with_user_approval(&state.container, ExplicitAction::RunFuzzer)
        .corpus_afl_cmin(&project, &target)
        .await
        .map_err(|error| error.to_string())?;
    json(outcome)
}

/// Replace seeds that never survived into the fuzzer's queue.
#[tauri::command]
pub async fn corpus_regenerate_dead_seeds(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    target: String,
    lang: Option<String>,
) -> Result<serde_json::Value, String> {
    let lang: TargetLanguage = lang.as_deref().map_or(Ok(TargetLanguage::C), str::parse)?;
    let outcome = with_user_approval(&state.container, ExplicitAction::RunFuzzer)
        .regenerate_dead_seeds(&project, &target, lang)
        .await
        .map_err(|error| error.to_string())?;
    json(outcome)
}

/// Add the minimized crash inputs of a target to its corpus. Returns the
/// number of inputs absorbed.
#[tauri::command]
pub async fn corpus_absorb_crashes(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    target: String,
) -> Result<usize, String> {
    with_user_approval(&state.container, ExplicitAction::RunFuzzer)
        .corpus_absorb_crashes(&project, &target)
        .await
        .map_err(|error| error.to_string())
}

/// Whether concolic enrichment can run in this sandbox image.
#[cfg(feature = "concolic-enrichment")]
#[tauri::command]
pub async fn concolic_availability(
    state: tauri::State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    json(state.container.concolic_availability().await)
}

/// Grow the corpus with inputs a concolic executor derives.
#[cfg(feature = "concolic-enrichment")]
#[tauri::command]
pub async fn corpus_concolic(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    target: String,
) -> Result<serde_json::Value, String> {
    let outcome = with_user_approval(&state.container, ExplicitAction::RunConcolic)
        .corpus_concolic(&project, &target)
        .await
        .map_err(|error| error.to_string())?;
    json(outcome)
}

/// Line, function and region coverage of a target's corpus. Without
/// `measure` it only reads a measurement already held, and answers `None`
/// when there is none; with it, it measures in the sandbox first.
#[tauri::command]
pub async fn coverage_summary(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    target: String,
    measure: Option<bool>,
) -> Result<Option<hf_service::CoverageSummaryView>, String> {
    let summary = if measure.unwrap_or(false) {
        // Measuring compiles and executes the harness. "Measure coverage" is
        // the click that names it; the default gate would decline unasked and
        // record a refusal nobody made.
        with_user_approval(&state.container, ExplicitAction::RunHarness)
            .coverage_summary(&project, &target)
            .await
    } else {
        // Opening the Corpus view only reads what was already measured.
        state
            .container
            .coverage_summary_cached(&project, &target)
            .await
    };
    Ok(summary
        .map_err(|error| error.to_string())?
        .map(hf_service::CoverageSummaryView::from))
}

fn line_report_file(target: &str, format: &str) -> Result<(String, &'static str), String> {
    let stem: String = target
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    match format {
        "lcov" => Ok((format!("oxfuzz_{stem}.lcov.info"), "info")),
        "html" => Ok((format!("oxfuzz_{stem}_coverage.html"), "html")),
        other => Err(format!(
            "unknown coverage report format '{other}'; expected lcov or html"
        )),
    }
}

/// Measure line coverage and save it as an lcov tracefile or an HTML report
/// through a native save dialog. Returns the counts and the saved path
/// (`null` when the dialog was cancelled).
#[tauri::command]
pub async fn export_coverage_line_report<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    target: String,
    format: String,
) -> Result<serde_json::Value, String> {
    use tauri_plugin_dialog::DialogExt;

    let (file_name, extension) = line_report_file(&target, &format)?;
    // "Save lcov" names the measurement it starts: the click approves it.
    let report = with_user_approval(&state.container, ExplicitAction::RunHarness)
        .coverage_line_report(&project, &target)
        .await
        .map_err(|error| error.to_string())?;
    let saved = match app
        .dialog()
        .file()
        .set_file_name(file_name)
        .add_filter("Coverage report", &[extension])
        .blocking_save_file()
    {
        Some(path) => {
            let path = path
                .into_path()
                .map_err(|error| format!("invalid save path: {error}"))?;
            let document = if format == "lcov" {
                &report.lcov
            } else {
                &report.html
            };
            std::fs::write(&path, document)
                .map_err(|error| format!("write {}: {error}", path.display()))?;
            Some(path.display().to_string())
        }
        None => None,
    };
    Ok(serde_json::json!({
        "path": saved,
        "lines_hit": report.lines_hit,
        "lines_total": report.lines_total,
        "files": report.files,
        "skipped_files": report.skipped_files,
    }))
}

/// Entry points no retained coverage measurement has covered, ranked.
#[cfg(feature = "unreached-surface")]
#[tauri::command]
pub async fn unreached_surface(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    lang: String,
) -> Result<serde_json::Value, String> {
    let lang: TargetLanguage = lang.parse()?;
    let view = state
        .container
        .unreached_surface(&project, lang)
        .await
        .map_err(|error| error.to_string())?;
    json(view)
}

/// Every discovered target attributed against retained coverage, ordered
/// for the next harness.
#[cfg(feature = "unreached-surface")]
#[tauri::command]
pub async fn coverage_attribution(
    state: tauri::State<'_, AppState>,
    project: PathBuf,
    lang: String,
) -> Result<serde_json::Value, String> {
    let lang: TargetLanguage = lang.parse()?;
    let view = state
        .container
        .coverage_attribution(&project, lang)
        .await
        .map_err(|error| error.to_string())?;
    json(view)
}

/// Which claims about a finished run its retained evidence supports.
#[cfg(feature = "campaign-trust")]
#[tauri::command]
pub async fn campaign_trust_report(
    state: tauri::State<'_, AppState>,
    run_id: uuid::Uuid,
) -> Result<serde_json::Value, String> {
    let report = state
        .container
        .campaign_trust_report(run_id)
        .await
        .map_err(|error| error.to_string())?;
    json(report)
}

/// Compare the retained covered edge sets of two runs.
#[cfg(feature = "run-closeout")]
#[tauri::command]
pub async fn run_edge_diff(
    state: tauri::State<'_, AppState>,
    baseline_id: uuid::Uuid,
    result_id: uuid::Uuid,
) -> Result<serde_json::Value, String> {
    let report = state
        .container
        .coverage_diff(baseline_id, result_id)
        .await
        .map_err(|error| error.to_string())?;
    json(report)
}

/// Capture a finished AFL++ run's covered edge set by replaying its corpus.
#[cfg(feature = "run-closeout")]
#[tauri::command]
pub async fn capture_run_edges(
    state: tauri::State<'_, AppState>,
    run_id: uuid::Uuid,
) -> Result<serde_json::Value, String> {
    let capture = with_user_approval(&state.container, ExplicitAction::RunFuzzer)
        .capture_run_edge_set(run_id)
        .await
        .map_err(|error| error.to_string())?;
    json(capture)
}

#[cfg(test)]
mod tests {
    use super::line_report_file;

    #[test]
    fn coverage_summary_measures_only_on_the_operators_click() {
        // Measuring compiles and executes the harness. The container's default
        // gate declines without asking and recorded `denied_by_operator` each
        // time the Corpus view opened: opening must only read, and measuring
        // must be the explicit, approved click.
        let source = include_str!("parity_analysis.rs");
        let start = source
            .find("pub async fn coverage_summary(")
            .expect("coverage_summary command");
        let rest = &source[start..];
        let end = rest
            .find("#[tauri::command]")
            .expect("a following command delimits coverage_summary");
        let command = &rest[..end];
        assert!(
            command.contains("with_user_approval(&state.container, ExplicitAction::RunHarness)"),
            "measuring must be the operator's approved click:\n{command}"
        );
        assert!(
            command.contains(".coverage_summary_cached(&project, &target)"),
            "opening the view must only read a held measurement:\n{command}"
        );
    }

    #[test]
    fn a_line_report_is_named_after_the_target_and_only_known_formats_are_accepted() {
        assert_eq!(
            line_report_file("ns::parse/1", "lcov").unwrap(),
            ("oxfuzz_ns__parse_1.lcov.info".to_owned(), "info")
        );
        assert_eq!(line_report_file("p", "html").unwrap().1, "html");
        assert!(line_report_file("p", "pdf")
            .unwrap_err()
            .contains("expected lcov or html"));
    }
}
