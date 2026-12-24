//! `oxfuzz` GUI -- Tauri v2 desktop app.
//!
//! Thin Tauri command wrappers around `hf-service::ServiceContainer`. No
//! domain logic here (Engineering Protocol 2.9). All builds and fuzz runs go through
//! `hf-runtime` sandboxing (Engineering Protocol 2.12).

// The desktop test fixture writes a config that enables function coverage,
// which the service accepts only with `proof-carrying`.
#[cfg(all(test, feature = "proof-carrying"))]
mod ai_policy_ipc_tests;
#[cfg(all(test, feature = "proof-carrying"))]
mod approval_ipc_tests;
mod closeout_commands;
mod commands;
#[cfg(all(test, feature = "proof-carrying"))]
mod history_ipc_tests;
mod parity_analysis;
#[cfg(feature = "binary-only-fuzzing")]
mod parity_binary;
mod parity_discovery;
mod parity_harness;
#[cfg(all(test, feature = "proof-carrying"))]
mod parity_ipc_tests;
mod parity_run;
mod parity_settings;
#[cfg(feature = "ai-target-ranking")]
mod ranked_discovery_commands;
#[cfg(feature = "rest-server")]
mod rest_server;
mod state;
mod work_order_commands;
mod workflow_approval;
#[cfg(all(test, feature = "proof-carrying"))]
mod workflow_approval_tests;

#[cfg(feature = "ai-target-ranking")]
use ranked_discovery_commands::{
    ranked_discovery_cancel, ranked_discovery_result, ranked_discovery_retry,
    ranked_discovery_start, ranked_discovery_status,
};
use state::AppState;
use tauri::Manager;

use closeout_commands::{run_closeout, run_closeout_report};
use commands::{
    agent_info, agent_tools, all_corpus, all_crashes, allocation_candidates, allocation_propose,
    allocation_review, allocation_status, app_paths, approve_remediation_operation,
    artifact_summary, attach_managed_mutator, auto_revert_events, automotive_analyze_capture,
    automotive_build_replay_plan, automotive_capabilities, automotive_diff_captures,
    automotive_execute_replay, automotive_generate_mutations, automotive_import_capture,
    automotive_lab_coverage, automotive_lab_plan, automotive_lab_reset, automotive_lab_simulate,
    automotive_live_monitor, automotive_mint_approval, automotive_scan_uds, build_diagnose,
    build_history, build_profile, build_profile_clear, build_profile_set, build_run,
    cancel_crash_scan, cancel_run, change_compare, change_impact, change_publish, chat_agent,
    chat_answer_permission, chat_branch, chat_branches, chat_cancel, chat_checkpoints,
    chat_history, chat_rollback, chat_rollback_to, clear_all_artifacts, clear_all_runs,
    clear_knowledge, clear_project_auto_revert_override, clear_workspace, config_toml_to_value,
    config_value_to_toml, corpus_capabilities, corpus_grow, corpus_import, corpus_list,
    corpus_minimize, corpus_prune, corpus_prune_coverage, corpus_seed, coverage_blockers,
    coverage_functions, create_remediation_operation, create_session, defectdojo_configured,
    defectdojo_embed, defectdojo_embed_close, defectdojo_embed_reload, defectdojo_start,
    defectdojo_status, defectdojo_stop, defectdojo_test_connection, delete_agent,
    delete_corpus_entry, delete_crash, delete_project, delete_report_draft, delete_run,
    delete_session, delete_skill, diagnostics_cost_summary, discover, dismiss_interrupted_run,
    effective_auto_revert_policy, ensure_docker, export_markdown, export_project_data,
    export_report, export_repro, export_sarif, file_issue, finding_harness_repair, finding_review,
    finding_review_queue, finding_usage_review, fuzz_prepare, generate_automotive_report,
    generate_report, generate_seeds, generate_seeds_llm, get_automotive_settings,
    get_defectdojo_config, get_fuzzing_settings, get_issue_tracker_config, get_providers,
    harness_active_review, harness_compile, harness_draft, harness_promote,
    harness_promote_with_findings, harness_review_queue, harness_smoke, harness_tournament,
    host_arch, initialize_provider, interrupted_runs, issue_export, issue_tracker_test_connection,
    knowledge_index, knowledge_ingest, knowledge_search, knowledge_stats, knowledge_summary,
    list_agents, list_automotive_operations, list_automotive_state_corpus, list_models,
    list_report_drafts, list_skills, managed_mutator_status, model_budget_view, open_defectdojo,
    open_file_dialog, open_folder_dialog, open_url, oracle_scaffold, patch_defectdojo_config,
    patch_issue_tracker_config, policy_decisions, project_auto_revert_override,
    project_auto_revert_overrides, project_language, promote_automotive_state_artifact,
    provider_test, push_report_to_defectdojo, push_to_defectdojo, read_config, read_skill,
    remediation_operation, remediation_operation_for_finding, replay_review, replay_run,
    report_formats, reveal_path, revert_harness_from_run, run_comparison, run_coverage_series,
    run_function_coverage, run_fuzzer, run_harness_behavior, run_harness_source, run_history,
    run_owner, run_syzkaller, save_agent, save_report_draft, save_skill, scan_crashes,
    schedule_arm, schedule_concurrency_limits, schedule_concurrency_set, schedule_create,
    schedule_delete, schedule_disarm, schedule_history, schedule_history_clear, schedule_list,
    schedule_recovery_acknowledge, schedule_recovery_list, schedule_runtime, schedule_set_enabled,
    schedule_targets, seed_survival, semgrep_available, set_automotive_settings,
    set_project_auto_revert_override, set_providers, setup_providers, setup_readiness,
    start_remediation_verification, system_snapshot, system_status_cmd, triage, verify_crash,
    workbench_dashboard, write_config,
};
use work_order_commands::{
    work_order_attempts, work_order_export, work_order_import, work_order_list, work_order_promote,
    work_order_qualify, work_order_rank, work_order_submissions,
};

#[cfg(feature = "semgrep-enrichment")]
use commands::{semgrep_cancel, semgrep_enrich, semgrep_status};

#[cfg(feature = "campaign-health")]
use commands::{
    campaign_health_events, campaign_health_report, campaign_telemetry, morning_health_summary,
};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
/// Run the Tauri GUI application.
///
/// # Panics
/// Panics if the Tauri runtime fails to initialize.
pub fn run() {
    let context = tauri::generate_context!();
    let app_state = match build_app_state() {
        Ok(state) => state,
        Err(error) => {
            eprintln!("failed to initialize oxfuzz application state: {error}");
            report_startup_failure(context, error);
            return;
        }
    };
    let builder = with_rest_server(
        tauri::Builder::default()
            .plugin(tauri_plugin_dialog::init())
            .plugin(tauri_plugin_opener::init())
            .manage(app_state),
    )
    .invoke_handler(command_handler());
    configure_application_setup(builder, |app| {
        let main_window = app.get_webview_window("main").expect("no main window");

        // macOS: apply native frosted-glass vibrancy (Apple-style layered
        // chrome) behind the transparent webview. Requires the
        // `macos-private-api` feature and a transparent app background in CSS.
        #[cfg(target_os = "macos")]
        {
            use tauri::utils::config::WindowEffectsConfig;
            use tauri::utils::{WindowEffect, WindowEffectState};

            let effects = WindowEffectsConfig {
                effects: vec![WindowEffect::Sidebar],
                state: Some(WindowEffectState::FollowsWindowActiveState),
                radius: None,
                color: None,
            };
            if let Err(e) = main_window.set_effects(Some(effects)) {
                eprintln!("Failed to apply vibrancy effects: {e}");
            }
        }

        main_window.show().expect("failed to show window");

        // Bind the scheduler's crash notifier now that we have an AppHandle:
        // a headless scheduled campaign that finds crashes emits a
        // `campaign:crash` event the frontend toasts on.
        {
            use tauri::{Emitter, Manager};
            let emitter = app.handle().clone();
            let state = app.state::<AppState>();
            state.scheduler.set_notifier(std::sync::Arc::new(
                move |notice: hf_service::scheduler::CampaignNotice| {
                    let _ = emitter.emit("campaign:crash", notice);
                },
            ));
        }

        // On launch, bring Docker up and ensure the sandbox image is loaded
        // in the background so the first compile/run "just works". Progress
        // is reported to the UI via `docker:status` events. DefectDojo rides
        // on the back of that: it is a Docker stack too, so it can only start
        // once the daemon is up.
        let handle = app.handle().clone();
        tauri::async_runtime::spawn(async move {
            let _ = commands::ensure_docker_ready(&handle, None).await;
            commands::autostart_defectdojo(&handle).await;
        });

        Ok(())
    })
    .run(context)
    .expect("error while running oxfuzz GUI");
}

/// Show why the app cannot open, then exit.
///
/// A double-clicked app has no terminal, so the error on stderr alone would
/// leave the user with an app that never appears. The main window is not
/// created: its commands need the state that failed to build.
fn report_startup_failure(mut context: tauri::Context<tauri::Wry>, message: String) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogKind};

    context.config_mut().app.windows.clear();
    let shown = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let handle = app.handle().clone();
            app.dialog()
                .message(message)
                .title("oxfuzz cannot start")
                .kind(MessageDialogKind::Error)
                .show(move |_| handle.exit(1));
            Ok(())
        })
        .run(context);
    if let Err(error) = shown {
        eprintln!("could not show the startup error: {error}");
    }
}

/// The startup error a desktop user can act on.
fn scheduler_startup_error(error: &hf_service::scheduler::CampaignSchedulerError) -> String {
    match error {
        hf_service::scheduler::CampaignSchedulerError::OwnedByAnotherProcess { path } => format!(
            "Another oxfuzz process owns the scheduled campaigns in {}: an `oxfuzz serve` \
             server or a second copy of this app. Quit that process, then open oxfuzz again.",
            path.display()
        ),
        other => other.to_string(),
    }
}

/// The command registration list. A flat list with one entry per command is
/// clearer as a macro body than as a function that exceeds the line limit.
macro_rules! webview_commands {
    () => {
        tauri::generate_handler![
            discover,
            project_language,
            #[cfg(feature = "ai-target-ranking")]
            ranked_discovery_start,
            #[cfg(feature = "ai-target-ranking")]
            ranked_discovery_status,
            #[cfg(feature = "ai-target-ranking")]
            ranked_discovery_result,
            #[cfg(feature = "ai-target-ranking")]
            ranked_discovery_cancel,
            #[cfg(feature = "ai-target-ranking")]
            ranked_discovery_retry,
            semgrep_available,
            #[cfg(feature = "semgrep-enrichment")]
            semgrep_enrich,
            #[cfg(feature = "semgrep-enrichment")]
            semgrep_status,
            #[cfg(feature = "semgrep-enrichment")]
            semgrep_cancel,
            open_folder_dialog,
            open_file_dialog,
            harness_draft,
            harness_compile,
            attach_managed_mutator,
            managed_mutator_status,
            harness_smoke,
            harness_promote,
            harness_promote_with_findings,
            work_order_export,
            work_order_list,
            work_order_import,
            work_order_submissions,
            work_order_qualify,
            work_order_attempts,
            work_order_rank,
            work_order_promote,
            generate_seeds,
            generate_seeds_llm,
            corpus_list,
            corpus_seed,
            corpus_grow,
            corpus_prune,
            corpus_import,
            seed_survival,
            corpus_prune_coverage,
            corpus_minimize,
            corpus_capabilities,
            all_crashes,
            all_corpus,
            triage,
            scan_crashes,
            cancel_crash_scan,
            verify_crash,
            system_status_cmd,
            setup_readiness,
            setup_providers,
            initialize_provider,
            ensure_docker,
            app_paths,
            host_arch,
            list_models,
            get_fuzzing_settings,
            get_automotive_settings,
            set_automotive_settings,
            automotive_capabilities,
            automotive_analyze_capture,
            automotive_generate_mutations,
            automotive_build_replay_plan,
            automotive_execute_replay,
            automotive_mint_approval,
            list_automotive_operations,
            promote_automotive_state_artifact,
            list_automotive_state_corpus,
            generate_automotive_report,
            automotive_import_capture,
            automotive_diff_captures,
            automotive_live_monitor,
            automotive_scan_uds,
            get_defectdojo_config,
            patch_defectdojo_config,
            get_issue_tracker_config,
            patch_issue_tracker_config,
            get_providers,
            set_providers,
            provider_test,
            read_config,
            write_config,
            model_budget_view,
            config_toml_to_value,
            config_value_to_toml,
            run_function_coverage,
            run_harness_behavior,
            replay_review,
            replay_run,
            run_fuzzer,
            run_syzkaller,
            cancel_run,
            run_owner,
            #[cfg(feature = "campaign-health")]
            campaign_health_report,
            #[cfg(feature = "campaign-health")]
            campaign_telemetry,
            #[cfg(feature = "campaign-health")]
            campaign_health_events,
            #[cfg(feature = "campaign-health")]
            morning_health_summary,
            generate_report,
            export_report,
            export_repro,
            run_comparison,
            allocation_candidates,
            allocation_status,
            allocation_propose,
            allocation_review,
            automotive_lab_coverage,
            automotive_lab_plan,
            automotive_lab_simulate,
            automotive_lab_reset,
            build_diagnose,
            build_profile,
            build_profile_set,
            build_profile_clear,
            build_history,
            harness_tournament,
            coverage_blockers,
            oracle_scaffold,
            build_run,
            change_impact,
            change_compare,
            change_publish,
            create_remediation_operation,
            approve_remediation_operation,
            start_remediation_verification,
            remediation_operation,
            remediation_operation_for_finding,
            finding_review_queue,
            finding_review,
            finding_usage_review,
            finding_harness_repair,
            export_markdown,
            export_project_data,
            report_formats,
            reveal_path,
            open_url,
            open_defectdojo,
            run_history,
            run_coverage_series,
            run_harness_source,
            run_closeout_report,
            run_closeout,
            revert_harness_from_run,
            project_auto_revert_override,
            project_auto_revert_overrides,
            effective_auto_revert_policy,
            auto_revert_events,
            policy_decisions,
            set_project_auto_revert_override,
            clear_project_auto_revert_override,
            chat_agent,
            create_session,
            delete_session,
            chat_answer_permission,
            chat_cancel,
            chat_rollback,
            chat_checkpoints,
            chat_rollback_to,
            chat_branch,
            chat_branches,
            coverage_functions,
            chat_history,
            knowledge_summary,
            clear_knowledge,
            clear_workspace,
            delete_project,
            delete_crash,
            delete_corpus_entry,
            clear_all_artifacts,
            delete_run,
            clear_all_runs,
            diagnostics_cost_summary,
            artifact_summary,
            system_snapshot,
            workbench_dashboard,
            harness_review_queue,
            harness_active_review,
            issue_export,
            file_issue,
            issue_tracker_test_connection,
            defectdojo_configured,
            defectdojo_embed,
            defectdojo_embed_close,
            defectdojo_embed_reload,
            defectdojo_status,
            defectdojo_start,
            defectdojo_stop,
            defectdojo_test_connection,
            push_to_defectdojo,
            list_report_drafts,
            save_report_draft,
            delete_report_draft,
            push_report_to_defectdojo,
            interrupted_runs,
            dismiss_interrupted_run,
            schedule_list,
            schedule_recovery_list,
            schedule_recovery_acknowledge,
            schedule_history,
            schedule_history_clear,
            schedule_targets,
            schedule_runtime,
            export_sarif,
            fuzz_prepare,
            schedule_arm,
            schedule_disarm,
            schedule_concurrency_limits,
            schedule_concurrency_set,
            schedule_create,
            schedule_delete,
            schedule_set_enabled,
            knowledge_index,
            knowledge_ingest,
            knowledge_search,
            knowledge_stats,
            agent_info,
            list_skills,
            read_skill,
            save_skill,
            delete_skill,
            list_agents,
            agent_tools,
            save_agent,
            delete_agent,
            parity_harness::harness_refine,
            parity_harness::harness_adopt_revision,
            parity_harness::harness_smoke_with_options,
            #[cfg(feature = "managed-mutators")]
            parity_harness::grammar_mutator_source,
            #[cfg(feature = "managed-mutators")]
            parity_harness::attach_grammar_mutator,
            parity_run::run_campaign,
            parity_run::run_ci_gate,
            parity_run::save_text_file,
            parity_run::user_dictionary,
            parity_run::set_user_dictionary,
            parity_run::clear_user_dictionary,
            parity_run::fuzzing_preflight,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_fuzz,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_issue_export,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_file_issue,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_inspect,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_seed_drafts,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_dictionary_refine,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_progress,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_stop,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_sessions,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_session,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_finding_explanation,
            #[cfg(feature = "binary-only-fuzzing")]
            parity_binary::binary_finding_explain,
            #[cfg(feature = "crash-bisection")]
            parity_analysis::bisect_crash,
            parity_analysis::verify_regressions,
            parity_analysis::corpus_afl_cmin,
            parity_analysis::corpus_regenerate_dead_seeds,
            parity_analysis::corpus_absorb_crashes,
            #[cfg(feature = "concolic-enrichment")]
            parity_analysis::concolic_availability,
            #[cfg(feature = "concolic-enrichment")]
            parity_analysis::corpus_concolic,
            parity_analysis::coverage_summary,
            parity_analysis::export_coverage_line_report,
            #[cfg(feature = "unreached-surface")]
            parity_analysis::unreached_surface,
            #[cfg(feature = "unreached-surface")]
            parity_analysis::coverage_attribution,
            #[cfg(feature = "campaign-trust")]
            parity_analysis::campaign_trust_report,
            #[cfg(feature = "run-closeout")]
            parity_analysis::run_edge_diff,
            #[cfg(feature = "run-closeout")]
            parity_analysis::capture_run_edges,
            #[cfg(feature = "crash-alerts")]
            parity_settings::notifications_test,
            #[cfg(feature = "crash-alerts")]
            parity_settings::notify_latest_run,
            parity_settings::thaw_provider,
            parity_discovery::clang_available,
            #[cfg(feature = "rest-server")]
            rest_server::rest_server_start,
            #[cfg(feature = "rest-server")]
            rest_server::rest_server_stop,
            #[cfg(feature = "rest-server")]
            rest_server::rest_server_status,
            #[cfg(feature = "clang-analysis")]
            parity_discovery::clang_analysis_start,
            #[cfg(feature = "clang-analysis")]
            parity_discovery::clang_analysis_status,
            #[cfg(feature = "clang-analysis")]
            parity_discovery::clang_analysis_result,
            #[cfg(feature = "clang-analysis")]
            parity_discovery::clang_analysis_cancel,
            parity_discovery::run_detail,
            parity_discovery::remote_schedule_arm,
        ]
    };
}

/// Every command the webview may invoke.
fn command_handler() -> impl Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static {
    webview_commands!()
}

fn configure_application_setup<R, F>(builder: tauri::Builder<R>, setup: F) -> tauri::Builder<R>
where
    R: tauri::Runtime,
    F: FnOnce(&mut tauri::App<R>) -> Result<(), Box<dyn std::error::Error>> + Send + 'static,
{
    builder.setup(move |app| {
        #[cfg(feature = "campaign-health")]
        {
            use tauri::Emitter as _;
            let handle = app.handle().clone();
            app.state::<AppState>()
                .container
                .bind_campaign_health_delivery(std::sync::Arc::new(move |owner, event| {
                    let _event_has_no_listener = handle.emit(
                        "campaign:health",
                        serde_json::json!({ "owner": owner, "event": event }),
                    );
                }));
        }
        setup(app)
    })
}

/// Give the app the state of the REST server it can host.
#[cfg(feature = "rest-server")]
fn with_rest_server<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder.manage(rest_server::RestServerState::default())
}

/// The variables that answer an approval from the environment, for the CLI
/// and for a headless server.
const APPROVAL_ENVIRONMENT: [&str; 2] = ["HF_AUTO_APPROVE", "HF_GUARDRAILS"];

/// Remove `names` from the process environment, returning those that were set.
///
/// The desktop app asks for approval in its own dialogs, and its scheduler
/// runs only what the operator authorized there. The service, the scheduler
/// and the embedded REST server each read the approval variables on their
/// own; a value exported for the CLI in the shell the app was started from
/// would answer for the operator in all three. Dropping them once, here,
/// leaves no reader that sees them.
fn drop_environment<'n>(names: &[&'n str]) -> Vec<&'n str> {
    names
        .iter()
        .copied()
        .filter(|name| std::env::var_os(name).is_some())
        .inspect(|name| std::env::remove_var(name))
        .collect()
}

/// A build without the REST server has no state for it.
#[cfg(not(feature = "rest-server"))]
fn with_rest_server<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder
}

/// Build the `AppState` from the canonical [`hf_service::ServiceContainer::bootstrap`]:
/// a Docker (or stub) runtime, an LLM provider pool from the environment, and
/// the `HF_DB_PATH` persistence store -- the same construction the CLI and web
/// API use.
fn build_app_state() -> Result<AppState, String> {
    // Before the service starts and before any thread of the app reads the
    // environment.
    for name in drop_environment(&APPROVAL_ENVIRONMENT) {
        eprintln!(
            "{name} is set and ignored: the desktop app asks for approval in its own dialogs"
        );
    }
    pin_user_data_dirs()?;
    tauri::async_runtime::block_on(async {
        let container = hf_service::ServiceContainer::bootstrap().await;
        // The scheduler runs campaigns headlessly; persist schedules under the
        // user data dir so they survive restarts.
        let store_path = hf_service::init::user_app_dir().join("schedules.json");
        let scheduler = std::sync::Arc::new(
            hf_service::scheduler::CampaignScheduler::try_start(
                container.clone(),
                store_path,
                None,
            )
            .await
            .map_err(|error| scheduler_startup_error(&error))?,
        );
        Ok(AppState::new(container, scheduler))
    })
}

/// Pin the desktop app's config and data to the writable per-user directory so
/// the Settings panel is the single source of truth.
///
/// The desktop app is the user-facing surface: whatever its Settings panel saves
/// must be exactly what the app loads. Without this, `config_dir()` prefers
/// `<repo>/config` whenever the binary sits inside a source checkout (e.g. a
/// bundle built into `target/`), so Settings edits (written under Application
/// Support) would be silently ignored. Pinning `HF_CONFIG_DIR` + `HF_DB_PATH`
/// here makes reads and writes align on the per-user directory in every launch
/// mode. Explicit env overrides are respected. The CLI/web do not run this:
/// they resolve the per-user config dir themselves once it holds live config
/// files, and otherwise fall back to `<repo>/config` in a source checkout
/// (with a stderr warning naming the binding).
///
/// On first run the per-user config is seeded from `<repo>/config` when present,
/// so a developer's existing providers carry over into the GUI.
fn pin_user_data_dirs() -> Result<(), String> {
    let base = hf_service::init::user_app_dir();

    let cfg_dir = base.join("config");
    if std::env::var_os("HF_CONFIG_DIR").is_none() {
        std::fs::create_dir_all(&cfg_dir).map_err(|error| error.to_string())?;
        // Seed from the source checkout's config on first run (only when the
        // per-user file does not exist yet -- never clobber the user's edits).
        let user_providers = cfg_dir.join("providers.toml");
        let repo_providers =
            hf_service::repo_root().map(|root| root.join("config").join("providers.toml"));
        seed_user_provider_config(repo_providers.as_deref(), &user_providers)?;
        std::env::set_var("HF_CONFIG_DIR", &cfg_dir);
    }

    let data = base.join("data");
    std::fs::create_dir_all(&data).map_err(|error| error.to_string())?;
    if std::env::var_os("HF_DB_PATH").is_none() {
        std::env::set_var("HF_DB_PATH", data.join("oxfuzz.db"));
    }
    // Fail at launch when an explicit config override names a path that is not
    // a directory, rather than degrading into I/O errors on first use
    // (Engineering Protocol 2.16).
    hf_service::config_resolution().map_err(|error| error.to_string())?;
    Ok(())
}

fn seed_user_provider_config(
    repo_providers: Option<&std::path::Path>,
    user_providers: &std::path::Path,
) -> Result<bool, String> {
    let Some(repo_providers) = repo_providers else {
        return Ok(false);
    };
    match std::fs::symlink_metadata(repo_providers) {
        Ok(metadata) if metadata.file_type().is_file() => {
            hf_service::config::copy_private_config_if_missing(repo_providers, user_providers)
        }
        Ok(_) => Err(format!(
            "provider seed is not a regular file: {}",
            repo_providers.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::{commands, drop_environment, seed_user_provider_config, APPROVAL_ENVIRONMENT};

    /// The approvals of the desktop app come from its dialogs. A variable
    /// exported for the CLI in the shell the app was started from must not
    /// answer them. This checks the two names and that a named variable is
    /// removed; that `build_app_state` does it before anything reads the
    /// environment is its first statement, which no test here runs.
    #[test]
    fn the_approval_variables_are_named_and_a_named_variable_is_removed() {
        assert_eq!(APPROVAL_ENVIRONMENT, ["HF_AUTO_APPROVE", "HF_GUARDRAILS"]);

        // A name of this test's own: other tests read the real ones.
        let name = "OXFUZZ_TEST_VARIABLE_THE_DESKTOP_DROPS";
        std::env::set_var(name, "1");
        assert_eq!(
            drop_environment(&[name, "OXFUZZ_TEST_VARIABLE_NEVER_SET"]),
            [name]
        );
        assert!(std::env::var_os(name).is_none());
        assert!(drop_environment(&[name]).is_empty());
    }

    #[cfg(not(feature = "campaign-health"))]
    #[test]
    fn startup_initializes_without_campaign_health() {
        use std::sync::{atomic::AtomicBool, atomic::Ordering, Arc};
        use tauri::Manager;

        let started = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&started);
        let app = super::configure_application_setup(tauri::test::mock_builder(), move |app| {
            tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::default()).build()?;
            observed.store(true, Ordering::SeqCst);
            Ok(())
        })
        .build(tauri::test::mock_context(tauri::test::noop_assets()))
        .unwrap();
        app.run_return(|app, event| {
            if matches!(event, tauri::RunEvent::Ready) {
                app.get_webview_window("main").unwrap().destroy().unwrap();
            }
        });
        assert!(started.load(Ordering::SeqCst));
    }

    #[cfg(feature = "campaign-health")]
    #[tokio::test(flavor = "multi_thread")]
    async fn startup_delivers_persisted_campaign_health() {
        use std::sync::{Arc, Mutex};
        use tauri::{Listener, Manager};

        let (directory, project, run_id, container) =
            hf_service::test_support::campaign_health_presentation_fixture()
                .await
                .unwrap();
        let scheduler = Arc::new(
            hf_service::scheduler::CampaignScheduler::try_start(
                container.clone(),
                directory.path().join("schedules.json"),
                None,
            )
            .await
            .unwrap(),
        );
        let app = super::configure_application_setup(
            tauri::test::mock_builder().manage(super::AppState::new(
                container.clone(),
                Arc::clone(&scheduler),
            )),
            |app| {
                tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::default())
                    .build()?;
                Ok(())
            },
        )
        .build(tauri::test::mock_context(tauri::test::noop_assets()))
        .unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::clone(&received);
        app.listen("campaign:health", move |event| {
            events
                .lock()
                .unwrap()
                .push(serde_json::from_str::<serde_json::Value>(event.payload()).unwrap());
        });
        app.run_return(|app, event| {
            if matches!(event, tauri::RunEvent::Ready) {
                app.get_webview_window("main").unwrap().destroy().unwrap();
            }
        });

        let retained = container
            .assess_and_emit_campaign_health(run_id, chrono::Utc::now())
            .await
            .unwrap();
        scheduler.stop().await;

        assert_eq!(retained.len(), 1);
        let received = received.lock().unwrap();
        assert_eq!(
            received.len(),
            1,
            "startup must bind native health delivery"
        );
        assert_eq!(
            received[0]["owner"]["project_root"],
            project.to_str().unwrap()
        );
        assert_eq!(received[0]["owner"]["run_id"], run_id.to_string());
        assert_eq!(
            received[0]["event"]["id"],
            retained[0].id.unwrap().to_string()
        );
    }

    #[test]
    fn a_scheduler_owned_elsewhere_names_the_process_to_quit() {
        let path = std::path::PathBuf::from("/data/oxfuzz/schedules.json");
        let message = super::scheduler_startup_error(
            &hf_service::scheduler::CampaignSchedulerError::OwnedByAnotherProcess {
                path: path.clone(),
            },
        );
        assert!(message.contains("oxfuzz serve"), "{message}");
        assert!(message.contains(&path.display().to_string()), "{message}");
        assert!(message.contains("Quit"), "{message}");

        let other = hf_service::scheduler::CampaignSchedulerError::Startup("boom".to_owned());
        assert_eq!(super::scheduler_startup_error(&other), other.to_string());
    }

    #[test]
    fn semgrep_availability_requires_the_feature_and_a_unix_host() {
        assert_eq!(
            commands::semgrep_available(),
            cfg!(all(feature = "semgrep-enrichment", unix))
        );
    }

    #[test]
    fn first_run_provider_seed_is_private_and_never_clobbers() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("repo-providers.toml");
        let destination = dir.path().join("user/config/providers.toml");
        std::fs::write(&source, "api_key = \"first\"\n").unwrap();

        assert!(seed_user_provider_config(Some(&source), &destination).unwrap());
        std::fs::write(&source, "api_key = \"replacement\"\n").unwrap();
        assert!(!seed_user_provider_config(Some(&source), &destination).unwrap());
        assert_eq!(
            std::fs::read_to_string(&destination).unwrap(),
            "api_key = \"first\"\n"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(destination).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
