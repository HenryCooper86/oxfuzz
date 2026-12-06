//! oxfuzz CLI entry point.
//!
//! The CLI is a thin presentation layer (Engineering Protocol 2.9): every command builds
//! the canonical [`hf_service::ServiceContainer`] via [`approval::bootstrap`] -- the
//! canonical bootstrap with the CLI's approval gate installed -- and calls
//! service methods through it. No domain logic lives here.

mod ai_policy;
mod approval;
mod args;
mod commands;
mod parse;
mod tui;
#[cfg(feature = "harness-work-order")]
mod work_order;

// work_order.rs imports these from the crate root (`crate::parse_engine`).
#[cfg(feature = "harness-work-order")]
pub(crate) use parse::{parse_engine, parse_lang};

use clap::Parser;

use crate::args::{Cli, Commands};
#[cfg(feature = "automotive-scapy")]
use crate::commands::automotive::cmd_automotive;
#[cfg(feature = "run-closeout")]
use crate::commands::campaign::cmd_closeout;
#[cfg(feature = "campaign-health")]
use crate::commands::campaign::cmd_health;
#[cfg(feature = "campaign-trust")]
use crate::commands::campaign::cmd_trust;
use crate::commands::campaign::{
    cmd_campaign, cmd_ci, cmd_coverage, cmd_defectdojo, cmd_ingest, cmd_issue, cmd_regress,
    cmd_report, cmd_repro, cmd_sarif,
};
use crate::commands::discovery::cmd_discover;
use crate::commands::fuzz::cmd_fuzz;
#[cfg(feature = "unreached-surface")]
use crate::commands::harness::{cmd_attribution, cmd_unreached};
use crate::commands::harness::{
    cmd_corpus, cmd_finding_repair, cmd_harness, cmd_run, cmd_triage, cmd_usage_review,
};
#[cfg(feature = "run-closeout")]
use crate::commands::runs::{cmd_runs_capture_edges, cmd_runs_diff};
use crate::commands::runs::{cmd_runs_list, cmd_runs_status, cmd_runs_stop};
use crate::commands::system::{
    cmd_agent, cmd_arm, cmd_doctor, cmd_export, cmd_knowledge, cmd_policy, cmd_providers,
    cmd_schedule, cmd_session,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // An explicit `RUST_LOG` wins; otherwise the command picks the default.
    let filter = match std::env::var("RUST_LOG") {
        Ok(directives) => tracing_subscriber::EnvFilter::new(directives),
        Err(_) => tracing_subscriber::EnvFilter::new(default_log_filter(&cli.command)),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        // Colour codes only on a terminal, not in CI logs or redirected files.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
    // Resolve the config directory before any command runs so an invalid
    // explicit choice (`--config`/`HF_CONFIG_DIR` naming a non-directory)
    // fails here with the operator's own words rather than deep in a command
    // (Engineering Protocol 2.16), and so an implicit binding is announced once.
    if let Some(dir) = &cli.config {
        hf_service::set_cli_config_dir(dir.clone())?;
    }
    let resolution = hf_service::config_resolution()?;
    // `init` is how the resolved directory comes to exist; warning about where
    // config resolved to while it is being written would be noise.
    if !matches!(cli.command, Commands::Init) {
        if let Some(warning) = &resolution.warning {
            eprintln!("warning: {warning}");
        }
    }
    // The dispatch future is enormous: every command arm's state machine nests
    // the service bootstrap inline, and `block_on` would hold all of it on the
    // main-thread stack for the process's lifetime. Boxing keeps startup within
    // a small RLIMIT_STACK (crates/hf-cli/tests/startup.rs runs with 1 MiB).
    Box::pin(dispatch(cli.command)).await
}

/// The tracing filter when `RUST_LOG` is unset. Warnings are shown: they carry
/// operator-facing causes such as "Skipping provider: API key not found", and
/// an errors-only default left only the bare consequence. `sqlx` stays at
/// error because it reports slow statements as warnings. The TUI keeps stderr
/// quiet: it draws on the alternate screen, which a stray line would garble.
fn default_log_filter(command: &Commands) -> &'static str {
    match command {
        Commands::Tui(_) => "error",
        _ => "warn,sqlx=error",
    }
}

/// Print the model budget status as JSON, with a note on standard error when
/// there is nothing to report.
#[cfg(feature = "model-budgets")]
async fn print_model_budget_status() -> anyhow::Result<()> {
    let status = hf_service::model_budget::model_budget_status()
        .await
        .map_err(anyhow::Error::msg)?;
    if status.is_none() {
        let settings =
            hf_service::config::effective_model_budget_settings().map_err(anyhow::Error::msg)?;
        match settings.scope_id {
            Some(scope) => {
                eprintln!("No spending is recorded yet for model budget workflow '{scope}'.");
            }
            None => eprintln!(
                "No [model_budget] workflow is configured in oxfuzz.toml; there is no spending to report."
            ),
        }
    }
    println!("{}", serde_json::to_string_pretty(&status)?);
    Ok(())
}

async fn dispatch(command: Commands) -> anyhow::Result<()> {
    match command {
        #[cfg(feature = "managed-mutators")]
        Commands::Mutator(args) => commands::mutator::run(args).await?,
        #[cfg(feature = "model-budgets")]
        Commands::ModelBudget => print_model_budget_status().await?,
        Commands::Init => {
            let report = hf_service::init_workspace().await?;
            println!("Initialized oxfuzz workspace.");
            println!("  config dir: {}", report.config_dir.display());
            if report.created_configs.is_empty() {
                println!("  config: all files already present");
            } else {
                println!("  created: {}", report.created_configs.join(", "));
            }
            println!("  database: {}", report.db_path.display());
        }
        Commands::Doctor(args::DoctorArgs {
            json,
            engine,
            duration,
            require_provider,
            build_image,
        }) => {
            cmd_doctor(
                json,
                engine.as_deref(),
                duration.as_deref(),
                require_provider,
                build_image,
            )
            .await?;
        }
        Commands::Build(args::BuildArgs { command }) => commands::build::run(command).await?,
        Commands::Discover(args::DiscoverArgs {
            project,
            lang,
            rank,
            ai,
            #[cfg(any(feature = "clang-analysis", feature = "semgrep-enrichment"))]
            analyzers,
            json,
        }) => {
            #[cfg(feature = "clang-analysis")]
            if analyzers.clang {
                commands::discovery::cmd_discover_clang(project, &lang).await?;
                return Ok(());
            }
            let table = !json && std::io::IsTerminal::is_terminal(&std::io::stdout());
            cmd_discover(
                project,
                &lang,
                rank,
                ai,
                #[cfg(feature = "semgrep-enrichment")]
                analyzers.semgrep,
                table,
            )
            .await?;
        }
        Commands::Harness(args::HarnessArgs {
            project,
            target,
            engine,
            lang,
            draft,
            ai,
            repair,
            refine,
            adopt,
            promotion,
            no_llm_review,
            build,
        }) => {
            if promotion.promote_with_findings {
                commands::harness::cmd_harness_promote_with_findings(project, &target, &engine)
                    .await?;
                return Ok(());
            }
            let review_bypass = if no_llm_review {
                hf_service::HarnessReviewBypass::Requested
            } else {
                hf_service::HarnessReviewBypass::NotRequested
            };
            cmd_harness(
                project,
                &target,
                &engine,
                &lang,
                draft,
                ai,
                repair,
                refine,
                adopt,
                promotion.promote,
                review_bypass,
                &build,
            )
            .await?;
        }
        Commands::Run(args::RunArgs {
            project,
            target,
            engine,
            lang,
            duration,
            cpus,
            timeout_ms,
            seed,
            resume,
            sanitizer,
            cmplog,
            replay,
            ai,
            dict,
        }) => {
            if let (Some(file), Some(target)) = (dict.as_deref(), target.as_deref()) {
                commands::campaign::cmd_dict_before_run(&project, target, file).await?;
            }
            cmd_run(
                project,
                target.as_deref(),
                engine.as_deref(),
                lang.as_deref(),
                duration.as_deref(),
                cpus,
                timeout_ms,
                resume,
                sanitizer.as_deref(),
                cmplog,
                seed,
                replay.as_deref(),
                ai,
            )
            .await?;
        }
        Commands::Runs(args::RunsArgs { op }) => match op {
            args::RunsOp::List {
                project,
                active,
                json,
                limit,
            } => cmd_runs_list(project, active, json, limit).await?,
            args::RunsOp::Status { id, json } => cmd_runs_status(&id, json).await?,
            args::RunsOp::Stop { id } => cmd_runs_stop(&id).await?,
            #[cfg(feature = "run-closeout")]
            args::RunsOp::Diff { a, b, json } => cmd_runs_diff(&a, &b, json).await?,
            #[cfg(feature = "run-closeout")]
            args::RunsOp::CaptureEdges { id, json } => cmd_runs_capture_edges(&id, json).await?,
        },
        Commands::Campaign(args::CampaignArgs {
            project,
            target,
            engine,
            lang,
            duration_secs,
            timeout_ms,
            resume,
            sanitizer,
            cmplog,
            seed,
            iterations,
            ai,
        }) => {
            Box::pin(cmd_campaign(
                project,
                target.as_deref(),
                &engine,
                &lang,
                duration_secs,
                timeout_ms,
                resume,
                sanitizer.as_deref(),
                cmplog,
                seed,
                iterations,
                ai,
            ))
            .await?;
        }
        Commands::Fuzz(fuzz_args) => {
            cmd_fuzz(fuzz_args).await?;
        }
        Commands::Triage(args::TriageArgs {
            project,
            target,
            ai,
            accept_usage,
            hold_usage,
            repair_harness,
        }) => match (accept_usage, hold_usage, repair_harness) {
            (Some(finding), _, _) => cmd_usage_review(project, finding, true).await?,
            (_, Some(finding), _) => cmd_usage_review(project, finding, false).await?,
            (_, _, Some(finding)) => Box::pin(cmd_finding_repair(project, finding, ai)).await?,
            (None, None, None) => cmd_triage(project, &target, ai).await?,
        },
        Commands::Corpus(args::CorpusArgs {
            project,
            target,
            op,
            lang,
            from,
        }) => cmd_corpus(project, &target, op, &lang, from.as_deref()).await?,
        Commands::Coverage(args) => cmd_coverage(args).await?,
        #[cfg(feature = "campaign-trust")]
        Commands::Trust(args::TrustArgs { run }) => cmd_trust(&run).await?,
        #[cfg(feature = "unreached-surface")]
        Commands::Unreached(args::UnreachedArgs { project, lang }) => {
            cmd_unreached(project, &lang).await?;
        }
        #[cfg(feature = "unreached-surface")]
        Commands::Attribution(args::AttributionArgs { project, lang }) => {
            cmd_attribution(project, &lang).await?;
        }
        #[cfg(feature = "campaign-health")]
        Commands::Health(args::HealthArgs { run }) => cmd_health(&run).await?,
        #[cfg(feature = "run-closeout")]
        Commands::Closeout(args::CloseoutArgs { run }) => cmd_closeout(&run).await?,
        #[cfg(feature = "harness-work-order")]
        Commands::WorkOrder(args::WorkOrderArgs { command }) => work_order::run(command).await?,
        Commands::Ci(args::CiArgs {
            project,
            target,
            engine,
            duration,
            sarif,
            ai,
        }) => cmd_ci(project, &target, &engine, &duration, &sarif, ai).await?,
        Commands::Regress(args::RegressArgs { project, target }) => {
            cmd_regress(project, &target).await?;
        }
        Commands::Ingest(args::IngestArgs { project, file }) => cmd_ingest(project, &file).await?,
        Commands::Sarif(args::SarifArgs {
            project,
            target,
            out,
        }) => cmd_sarif(project, &target, out.as_deref()).await?,
        Commands::Repro(args::ReproArgs {
            project,
            target,
            engine,
            lang,
            crash,
            out,
        }) => cmd_repro(project, &target, &engine, &lang, crash.as_deref(), &out).await?,
        Commands::Defectdojo(args::DefectdojoArgs {
            project,
            target,
            test,
        }) => cmd_defectdojo(project, target.as_deref(), test).await?,
        Commands::Issue(args) => cmd_issue(args).await?,
        Commands::Dict(args) => commands::campaign::cmd_dict(args).await?,
        Commands::Kernel(args) => commands::campaign::cmd_kernel(args).await?,
        #[cfg(feature = "binary-only-fuzzing")]
        Commands::Binary(args) => commands::campaign::cmd_binary(args).await?,
        #[cfg(feature = "binary-only-fuzzing")]
        Commands::BinaryIssue(args) => commands::campaign::cmd_binary_issue(args).await?,
        #[cfg(feature = "crash-bisection")]
        Commands::Bisect(args) => commands::campaign::cmd_bisect(args).await?,
        #[cfg(feature = "crash-alerts")]
        Commands::Notify(args) => commands::campaign::cmd_notify(args).await?,
        Commands::Export(args::ExportArgs { project, output }) => {
            cmd_export(project, output).await?;
        }
        Commands::Report(args::ReportArgs {
            project,
            target,
            out,
            report_lang,
        }) => cmd_report(project, &target, out.as_deref(), &report_lang).await?,
        Commands::Serve(args::ServeArgs { host, port }) => {
            // Resolve the security policy before binding: an explicitly
            // configured but weak `HF_WEB_TOKEN` must fail startup rather than
            // silently serving every request a 401.
            let security = hf_web::WebSecurityConfig::try_from_env()?;
            let addr = std::net::SocketAddr::new(host, port);
            hf_web::validate_bind_addr(addr, security.token_configured())?;
            let app = hf_web::build_bootstrapped_with_security(security).await?;
            println!("oxfuzz web server listening on http://{addr}");
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app).await?;
        }
        Commands::Arm(args::ArmArgs { url, off, status }) => cmd_arm(&url, off, status).await?,
        Commands::Tui(args::TuiArgs { project, lang }) => {
            tui::Tui::run(&project, lang).await?;
        }
        Commands::Agent(args::AgentArgs {
            message,
            project,
            agent,
        }) => cmd_agent(&message, project, agent.as_deref()).await?,
        Commands::Knowledge(args::KnowledgeArgs { op }) => cmd_knowledge(op)?,
        Commands::Schedule(args::ScheduleArgs { op }) => cmd_schedule(op).await?,
        Commands::Session(args::SessionArgs { op }) => cmd_session(op).await?,
        Commands::Providers(args::ProvidersArgs { op }) => cmd_providers(op).await?,
        Commands::Policy(args::PolicyArgs { op }) => cmd_policy(op).await?,
        #[cfg(feature = "automotive-scapy")]
        Commands::Automotive(args::AutomotiveArgs { op }) => cmd_automotive(op).await?,
    }
    Ok(())
}

#[cfg(test)]
mod log_filter_tests {
    use clap::Parser as _;

    use super::default_log_filter;
    use crate::args::Cli;

    fn command(argv: &[&str]) -> crate::args::Commands {
        Cli::try_parse_from(argv).unwrap().command
    }

    #[test]
    fn warnings_are_shown_by_default() {
        // "Skipping provider: API key not found" is a warning; an errors-only
        // default left the operator with a bare "no provider available".
        let filter = default_log_filter(&command(&["oxfuzz", "doctor"]));
        assert!(filter.starts_with("warn"), "{filter}");
    }

    #[test]
    fn the_terminal_ui_keeps_stderr_quiet() {
        // The TUI draws on the alternate screen; a stderr line garbles it.
        assert_eq!(
            default_log_filter(&command(&["oxfuzz", "tui", "/p"])),
            "error"
        );
    }
}
