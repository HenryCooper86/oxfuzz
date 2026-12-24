use hf_service::scheduler::{
    CampaignScheduleSnapshot, CampaignScheduler, CampaignSchedulerError, CampaignView,
};
use hf_service::SessionId;
use std::path::PathBuf;

use crate::args::{KnowledgeOp, PolicyOp, ProvidersOp, ScheduleOp, ScheduleRecoveryOp, SessionOp};
use crate::parse::parse_duration;

fn doctor_lines(status: &hf_service::SystemStatus) -> Vec<String> {
    let required =
        |ready: bool, label: &str| format!("{}  {label}", if ready { "READY" } else { "MISSING" });
    // Everything below the daemon is probed inside Docker; with the daemon
    // down those lines are unknown, not missing.
    let docker = status.docker.is_ready();
    let probed = |line: String, label: &str| {
        if docker {
            line
        } else {
            format!("UNKNOWN  {label}")
        }
    };
    let engine = |ready: bool, label: &str| {
        probed(
            format!("{}  {label}", if ready { "READY" } else { "UNAVAILABLE" }),
            label,
        )
    };

    let mut lines = vec![
        required(docker, "Docker daemon"),
        probed(
            required(status.sandbox_image.is_ready(), "sandbox image"),
            "sandbox image",
        ),
        engine(status.libfuzzer.is_ready(), "libFuzzer"),
        engine(status.aflplusplus.is_ready(), "AFL++"),
        engine(status.honggfuzz.is_ready(), "honggfuzz"),
        engine(status.syzkaller.is_ready(), "syzkaller"),
        engine(status.go_native.is_ready(), "Go native fuzzing"),
        engine(status.atheris.is_ready(), "Atheris (Python)"),
        engine(status.jazzer.is_ready(), "Jazzer (Java)"),
        engine(status.jazzer_js.is_ready(), "Jazzer.js (JavaScript)"),
        format!(
            "{}  DefectDojo",
            if status.defectdojo.is_ready() {
                "READY"
            } else {
                "OPTIONAL"
            }
        ),
    ];
    if !docker {
        lines.push(
            "Docker not available: start Docker (`HF_USE_DOCKER=0` also turns it off), \
             then run `oxfuzz doctor` again"
                .to_owned(),
        );
    }
    // A failed probe must not read as "the image bundles no engine": the
    // availability flags above are unknown, and only this line says so.
    if status.engine_probe_failed.is_ready() {
        lines.push("engine probe failed: availability above is unknown".to_owned());
    }
    // A missing image must name its remedy, not just its absence.
    if let Some(remedy) = &status.sandbox_image_remedy {
        lines.push(format!("sandbox image missing: {remedy}"));
    }
    lines
}

/// One line per provider: readiness state, id, cumulative request/error
/// counts, and the freeze reason when frozen (mirrors `doctor_lines`).
fn provider_status_lines(statuses: &[hf_service::ProviderStatus]) -> Vec<String> {
    statuses
        .iter()
        .map(|s| {
            let state = if s.is_frozen { "FROZEN" } else { "READY" };
            let reason = s
                .freeze_reason
                .as_ref()
                .map_or(String::new(), |r| format!("  (reason: {r})"));
            format!(
                "{state}  {}  requests={} errors={}{reason}",
                s.id.0, s.total_requests, s.total_errors
            )
        })
        .collect()
}

/// Arm, disarm, or report the arming state of a running server.
///
/// Thin by design: the decision and its consequences live in the scheduler;
/// this only carries the operator's answer to it over the same HTTP surface
/// the GUI uses.
pub(crate) async fn cmd_arm(url: &str, off: bool, status: bool) -> anyhow::Result<()> {
    use hf_service::remote_arm::{remote_schedule_arm, RemoteArmAction};
    let action = if status {
        RemoteArmAction::Status
    } else if off {
        RemoteArmAction::Disarm
    } else {
        RemoteArmAction::Arm
    };
    // Non-loopback binds require a token; send it when one is configured so the
    // command works against the same server the operator started.
    // Swallowed: an unset or non-UTF-8 HF_WEB_TOKEN means no token is sent.
    let token = std::env::var("HF_WEB_TOKEN").ok();
    let armed = remote_schedule_arm(url, action, token.as_deref()).await?;

    match armed {
        Some(true) => println!("armed: restored work may run"),
        Some(false) if status || off => println!("disarmed: restored work is held"),
        Some(false) => {
            println!("disarmed: the server reports no scheduler, so there is nothing to arm");
        }
        None => println!("the server reported no arming state"),
    }
    Ok(())
}

pub(crate) async fn cmd_doctor(
    json: bool,
    engine: Option<&str>,
    duration: Option<&str>,
    require_provider: bool,
    build_image: bool,
) -> anyhow::Result<()> {
    if let Some(engine) = engine {
        let engine = crate::parse::parse_engine(engine)?;
        let duration = duration.map(crate::parse::parse_duration).transpose()?;
        let report = hf_service::fuzzing_preflight(engine, duration, require_provider).await;
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!("Selected campaign readiness: {}", report.ready);
            for problem in &report.problems {
                eprintln!("{problem}");
            }
            if report.provider_configured == Some(true) {
                println!(
                    "Provider configuration present; authentication and connectivity are untested."
                );
            }
        }
        if !report.ready {
            anyhow::bail!(
                "selected campaign preflight failed: {}",
                report.problems.join("; ")
            );
        }
        return Ok(());
    }
    if build_image {
        // The same service operation the desktop app's first launch runs. The
        // build streams to the terminal and can take minutes, so it runs on the
        // blocking pool; a preflight failure names the exact blocker.
        tokio::task::spawn_blocking(hf_service::build_sandbox_image_for_host)
            .await
            .map_err(|error| anyhow::anyhow!("join sandbox image build task: {error}"))??;
        eprintln!("sandbox image build finished; re-probing readiness");
    }
    let status = hf_service::system_status().await;
    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        println!("oxfuzz sandbox readiness");
        for line in doctor_lines(&status) {
            println!("{line}");
        }

        #[cfg(feature = "concolic-enrichment")]
        {
            use hf_service::ConcolicAvailability;
            let container = crate::approval::bootstrap().await;
            // The service returns a typed reason code; the CLI renders it and
            // does not assert a cause it cannot know (an absent SymCC layer is
            // only one of the ways the probe comes back unavailable).
            let line = match container.concolic_availability().await {
                ConcolicAvailability::Available => "concolic enrichment: available".to_owned(),
                ConcolicAvailability::Unavailable { reason } => {
                    format!("concolic enrichment: unavailable ({reason})")
                }
            };
            println!("{line}");
        }
    }

    if !status.fuzzing_ready() {
        anyhow::bail!(
            "fuzzing is not ready: start Docker, build the sandbox image, and verify at least one engine"
        );
    }
    Ok(())
}

pub(crate) async fn cmd_export(project: Option<PathBuf>, output: PathBuf) -> anyhow::Result<()> {
    let container = crate::approval::bootstrap().await;
    let bundle = container.export_project_data(project.as_deref()).await?;
    let json = serde_json::to_string_pretty(&bundle)?;
    std::fs::write(&output, json)?;
    println!("Exported evidence bundle to {}", output.display());
    Ok(())
}

/// An [`EventSink`](hf_service::EventSink) that renders agent progress to stderr,
/// keeping stdout reserved for the final answer (so it can be piped).
struct CliEventSink;

#[async_trait::async_trait]
impl hf_service::EventSink for CliEventSink {
    async fn emit(&self, event: hf_service::AgentEvent) {
        match event {
            hf_service::AgentEvent::Thinking { text } => eprintln!("[thinking] {text}"),
            hf_service::AgentEvent::ToolCall { name, args } => {
                eprintln!("[tool] {name} {args}");
            }
            hf_service::AgentEvent::ToolResult { name, summary } => {
                eprintln!("[result] {name}: {summary}");
            }
            hf_service::AgentEvent::Error { message } => eprintln!("[error] {message}"),
            hf_service::AgentEvent::Started | hf_service::AgentEvent::Complete { .. } => {}
        }
    }
}

pub(crate) async fn cmd_agent(
    message: &str,
    project: Option<PathBuf>,
    agent: Option<&str>,
) -> anyhow::Result<()> {
    let container = crate::approval::bootstrap().await;
    if container.provider_pool().is_none() {
        anyhow::bail!("agent requires an LLM provider; configure one in providers.toml or set HF_PROVIDER_API_KEY");
    }
    let sink = CliEventSink;
    let answer = container
        .run_chat_turn(
            hf_service::AgentTurnRequest {
                project,
                agent_id: agent.map(str::to_owned),
                session: None,
                history_fallback: Vec::new(),
                message: message.to_owned(),
                response_language: None,
                display_message: None,
                provider: None,
                turn_id: None,
            },
            &sink,
        )
        .await?;
    println!("{answer}");
    Ok(())
}

pub(crate) fn cmd_knowledge(op: KnowledgeOp) -> anyhow::Result<()> {
    match op {
        KnowledgeOp::Index { project } => {
            let stats = hf_service::knowledge::index_project(&project)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!(
                "Indexed {} file(s), {} chunk(s).",
                stats.files, stats.chunks
            );
        }
        KnowledgeOp::Search {
            project,
            query,
            limit,
        } => {
            let hits = hf_service::knowledge::search_project_ensured(&project, &query, limit)?;
            if hits.is_empty() {
                println!("No results.");
            }
            for h in hits {
                println!("{:.3}  {}", h.score, h.file);
                println!("    {}", h.snippet.replace('\n', " "));
            }
        }
    }
    Ok(())
}

/// The schedules file shared with the desktop app and `oxfuzz serve`.
fn schedules_path() -> PathBuf {
    hf_service::init::user_app_dir().join("schedules.json")
}

/// Read the persisted schedules without starting a scheduler: a running
/// server or desktop app may own them, and a read must not fire campaigns or
/// move their cursors.
async fn schedule_snapshot() -> Result<CampaignScheduleSnapshot, CampaignSchedulerError> {
    let container = crate::approval::bootstrap().await;
    CampaignScheduleSnapshot::load(&container, &schedules_path())
}

/// Open the schedules to change them. Refused while a running server or
/// desktop app owns them; otherwise the change is written for the next owner
/// to load, and nothing ticks in this short-lived process.
async fn schedule_editor() -> Result<CampaignScheduler, CampaignSchedulerError> {
    let container = crate::approval::bootstrap().await;
    CampaignScheduler::try_open_for_edit(container, schedules_path()).await
}

fn recovery_cli_error(error: CampaignSchedulerError) -> anyhow::Error {
    anyhow::Error::new(error.into_public_recovery_error())
}

/// One `schedule list` row. A schedule that never ran prints `last=never`:
/// its stored `last_fire` may be only the cursor its trigger counts from.
fn schedule_list_line(view: &CampaignView) -> String {
    let target = view.target.as_deref().unwrap_or("all promoted targets");
    let budget = view
        .max_runs
        .map(|m| format!(" runs={}/{m}", view.runs_done))
        .or_else(|| {
            view.max_total_secs
                .map(|m| format!(" secs={}/{m}", view.secs_done))
        })
        .unwrap_or_default();
    let last = if view.never_run {
        "never"
    } else {
        view.last_fire.as_deref().unwrap_or("never")
    };
    let next = view
        .preview
        .next_fires
        .first()
        .map(|at| format!(" next={at}"))
        .unwrap_or_default();
    let mut settings = String::new();
    if let Some(secs) = view.debounce_secs {
        settings = format!(" debounce={secs}s");
    }
    if let Some(filter) = &view.filter {
        settings = format!("{settings} filter={}:{}", filter.field, filter.pattern);
    }
    if let Some(limit) = view.max_executions_per_hour {
        settings = format!("{settings} max/h={limit}");
    }
    format!(
        "{}  {}  [{}]  {}{settings}  target={target} engine={} {}s{budget}  last={last}{next}",
        view.id,
        view.name,
        if view.enabled { "enabled" } else { "disabled" },
        view.trigger,
        view.engine,
        view.duration_secs,
    )
}

pub(crate) async fn cmd_schedule(op: ScheduleOp) -> anyhow::Result<()> {
    match op {
        ScheduleOp::List => {
            let views = schedule_snapshot().await?.list_views().await?;
            if views.is_empty() {
                println!("No scheduled campaigns.");
            }
            for view in &views {
                println!("{}", schedule_list_line(view));
            }
        }
        ScheduleOp::Recovery {
            op: ScheduleRecoveryOp::List,
        } => {
            for recovery in schedule_snapshot()
                .await
                .map_err(recovery_cli_error)?
                .list_one_time_recoveries()
                .await
                .map_err(recovery_cli_error)?
            {
                println!(
                    "{}  {}  {}  {}  {}",
                    recovery.occurrence_id,
                    recovery
                        .schedule_name
                        .as_deref()
                        .unwrap_or("<deleted schedule>"),
                    recovery.triggered_at,
                    recovery.state,
                    recovery
                        .recovery_detail
                        .as_deref()
                        .unwrap_or("unknown outcome"),
                );
            }
        }
        ScheduleOp::Recovery {
            op: ScheduleRecoveryOp::Acknowledge { occurrence_id },
        } => {
            let recovery = schedule_editor()
                .await
                .map_err(recovery_cli_error)?
                .acknowledge_one_time_recovery(&occurrence_id)
                .await
                .map_err(recovery_cli_error)?;
            println!(
                "{} recorded as {}. This did not terminate or adopt an orphaned sandbox process.",
                recovery.occurrence_id, recovery.state,
            );
        }
        ScheduleOp::History { limit } => {
            for e in schedule_snapshot().await?.recent_executions(limit).await? {
                println!(
                    "{}  {}  {}  {}",
                    e.triggered_at, e.campaign, e.status, e.summary
                );
            }
        }
        ScheduleOp::Create {
            name,
            project,
            target,
            engine,
            lang,
            trigger_kind,
            trigger_value,
            duration,
            max_runs,
            max_total_secs,
            settings,
        } => {
            let trigger = hf_service::scheduler::parse_trigger(&trigger_kind, &trigger_value)
                .map_err(|e| anyhow::anyhow!(e))?;
            let params = hf_service::scheduler::CampaignParams {
                // Empty target = portfolio campaign over all promoted targets.
                target: (!target.trim().is_empty()).then_some(target),
                project: project.display().to_string(),
                engine,
                lang,
                duration_secs: parse_duration(&duration)?,
                max_runs,
                max_total_secs,
                schedule_id: String::new(),
            };
            let options = hf_service::scheduler::ScheduleOptions {
                debounce_secs: settings.debounce_secs,
                filter_field: settings.filter_field,
                filter_pattern: settings.filter_pattern,
                max_executions_per_hour: settings.max_executions_per_hour,
            };
            schedule_editor()
                .await?
                .try_create_with_options(&name, &params, trigger, &options)
                .await?;
            println!("Created schedule '{name}'.");
        }
        ScheduleOp::Delete { id } => {
            let msg = if schedule_editor().await?.try_remove(&id).await? {
                "Deleted."
            } else {
                "No such schedule."
            };
            println!("{msg}");
        }
        ScheduleOp::Enable { id } => {
            let msg = if schedule_editor().await?.try_set_enabled(&id, true).await? {
                "Enabled."
            } else {
                "No such schedule."
            };
            println!("{msg}");
        }
        ScheduleOp::Disable { id } => {
            let msg = if schedule_editor().await?.try_set_enabled(&id, false).await? {
                "Disabled."
            } else {
                "No such schedule."
            };
            println!("{msg}");
        }
    }
    Ok(())
}

pub(crate) async fn cmd_session(op: SessionOp) -> anyhow::Result<()> {
    let container = crate::approval::bootstrap().await;
    match op {
        SessionOp::New { title } => match container.create_chat_session(title).await? {
            Some(id) => println!("{id}"),
            None => {
                println!("No database configured (set HF_DB_PATH); cannot persist sessions.");
            }
        },
        SessionOp::History { id } => {
            let sid = SessionId(id);
            for m in container.chat_history(&sid).await? {
                println!("[{:?}] {}", m.role, m.content);
            }
        }
        SessionOp::Checkpoints { id } => {
            let sid = SessionId(id);
            for c in container.chat_checkpoints(&sid).await? {
                println!("{c:?}");
            }
        }
        SessionOp::Branches { id } => {
            let sid = SessionId(id);
            for b in container.chat_branches(&sid).await? {
                println!("{b:?}");
            }
        }
        SessionOp::Rollback { id } => {
            let sid = SessionId(id);
            let n = container.chat_rollback_last(&sid).await?;
            println!("Rolled back {n} message(s).");
        }
    }
    Ok(())
}

pub(crate) async fn cmd_providers(op: Option<ProvidersOp>) -> anyhow::Result<()> {
    let container = crate::approval::bootstrap().await;
    match op {
        None => {
            let statuses = container.provider_statuses().await;
            if statuses.is_empty() {
                println!("No providers configured.");
            } else {
                for line in provider_status_lines(&statuses) {
                    println!("{line}");
                }
            }
        }
        Some(ProvidersOp::Thaw { id }) => {
            container.thaw_provider(&id).await?;
            println!("Provider '{id}' passed the health check and was thawed.");
        }
    }
    Ok(())
}

pub(crate) async fn cmd_policy(op: PolicyOp) -> anyhow::Result<()> {
    let container = crate::approval::bootstrap().await;
    match op {
        PolicyOp::Decisions { limit } => {
            let decisions = container.policy_decisions(limit).await?;
            if decisions.is_empty() {
                println!("No guardrail decisions recorded.");
            }
            for d in decisions {
                let detail = d.detail.map(|s| format!("  ({s})")).unwrap_or_default();
                println!(
                    "{}  {}  {}  {}  {}{detail}",
                    d.decided_at.to_rfc3339(),
                    d.decision,
                    d.risk_tier,
                    d.action,
                    d.origin,
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod doctor_tests {
    use clap::Parser as _;
    use hf_service::system::StatusFlag;
    use hf_service::{SystemStatus, RETIRED_ENGINE_ID};

    use super::doctor_lines;
    use crate::args::{Cli, Commands};
    use crate::parse::{parse_engine, parse_lang};

    #[test]
    #[cfg(feature = "semgrep-enrichment")]
    fn cli_parses_semgrep_opt_in() {
        let cli = Cli::try_parse_from([
            "oxfuzz",
            "discover",
            "/tmp/project",
            "--lang",
            "c",
            "--semgrep",
        ])
        .unwrap();

        assert!(matches!(
            cli.command,
            Commands::Discover(crate::args::DiscoverArgs {
                analyzers: crate::args::DiscoverAnalyzerArgs { semgrep: true, .. },
                ..
            })
        ));
    }

    #[test]
    fn doctor_output_distinguishes_required_and_optional_checks() {
        let status = SystemStatus {
            docker: StatusFlag::from(true),
            sandbox_image: StatusFlag::from(true),
            libfuzzer: StatusFlag::from(true),
            aflplusplus: StatusFlag::from(false),
            honggfuzz: StatusFlag::from(false),
            syzkaller: StatusFlag::from(false),
            go_native: StatusFlag::from(false),
            atheris: StatusFlag::from(false),
            jazzer: StatusFlag::from(false),
            jazzer_js: StatusFlag::from(false),
            engine_probe_failed: StatusFlag::from(false),
            defectdojo: StatusFlag::from(false),
            sandbox_image_remedy: None,
        };

        let output = doctor_lines(&status).join("\n");
        assert!(output.contains("READY  Docker daemon"));
        assert!(output.contains("READY  sandbox image"));
        assert!(output.contains("READY  libFuzzer"));
        assert!(output.contains("UNAVAILABLE  AFL++"));
        assert!(output.contains("UNAVAILABLE  honggfuzz"));
        assert!(output.contains("UNAVAILABLE  syzkaller"));
        let retired_engine_label = RETIRED_ENGINE_ID;
        assert!(!output.contains(retired_engine_label));
        assert!(output.contains("OPTIONAL  DefectDojo"));
        assert!(status.fuzzing_ready());
    }

    #[test]
    fn doctor_reports_the_managed_language_engines() {
        // With go-native, atheris, jazzer and jazzer-js enabled, `doctor`
        // listed only the four C and kernel engines, so nothing said whether
        // the image could fuzz a Go, Python, Java or JavaScript target.
        let status = SystemStatus {
            docker: StatusFlag::from(true),
            sandbox_image: StatusFlag::from(true),
            libfuzzer: StatusFlag::from(false),
            aflplusplus: StatusFlag::from(false),
            honggfuzz: StatusFlag::from(false),
            syzkaller: StatusFlag::from(false),
            go_native: StatusFlag::from(true),
            atheris: StatusFlag::from(true),
            jazzer: StatusFlag::from(false),
            jazzer_js: StatusFlag::from(true),
            engine_probe_failed: StatusFlag::from(false),
            defectdojo: StatusFlag::from(false),
            sandbox_image_remedy: None,
        };
        let output = doctor_lines(&status).join("\n");
        for line in [
            "READY  Go native fuzzing",
            "READY  Atheris (Python)",
            "UNAVAILABLE  Jazzer (Java)",
            "READY  Jazzer.js (JavaScript)",
        ] {
            assert!(output.contains(line), "{line}\n{output}");
        }
        // A managed-language engine alone is enough to fuzz.
        assert!(status.fuzzing_ready());
    }

    #[test]
    fn doctor_output_distinguishes_a_failed_probe_from_missing_engines() {
        let mut status = SystemStatus {
            docker: StatusFlag::from(true),
            sandbox_image: StatusFlag::from(true),
            libfuzzer: StatusFlag::from(false),
            aflplusplus: StatusFlag::from(false),
            honggfuzz: StatusFlag::from(false),
            syzkaller: StatusFlag::from(false),
            go_native: StatusFlag::from(false),
            atheris: StatusFlag::from(false),
            jazzer: StatusFlag::from(false),
            jazzer_js: StatusFlag::from(false),
            engine_probe_failed: StatusFlag::from(true),
            defectdojo: StatusFlag::from(false),
            sandbox_image_remedy: None,
        };

        let output = doctor_lines(&status).join("\n");
        assert!(
            output.contains("engine probe failed: availability above is unknown"),
            "{output}"
        );

        status.engine_probe_failed = StatusFlag::from(false);
        assert!(!doctor_lines(&status)
            .join("\n")
            .contains("engine probe failed"));
    }

    #[test]
    fn doctor_output_names_the_sandbox_image_remedy_when_the_image_is_missing() {
        let status = SystemStatus {
            docker: StatusFlag::from(true),
            sandbox_image: StatusFlag::from(false),
            libfuzzer: StatusFlag::from(false),
            aflplusplus: StatusFlag::from(false),
            honggfuzz: StatusFlag::from(false),
            syzkaller: StatusFlag::from(false),
            go_native: StatusFlag::from(false),
            atheris: StatusFlag::from(false),
            jazzer: StatusFlag::from(false),
            jazzer_js: StatusFlag::from(false),
            engine_probe_failed: StatusFlag::from(false),
            defectdojo: StatusFlag::from(false),
            sandbox_image_remedy: Some(
                "build it with `oxfuzz doctor --build-image` or `scripts/build-sandbox.sh` (from /repo)"
                    .to_owned(),
            ),
        };

        let output = doctor_lines(&status).join("\n");
        assert!(output.contains("MISSING  sandbox image"), "{output}");
        assert!(
            output.contains("scripts/build-sandbox.sh"),
            "the remedy reaches the human output: {output}"
        );
    }

    #[test]
    fn doctor_reports_the_image_and_engines_as_unknown_when_docker_is_down() {
        // With the daemon down nothing inside Docker was probed; "MISSING"
        // and a build instruction would send the operator to rebuild an image
        // they may already have.
        let status = SystemStatus {
            docker: StatusFlag::from(false),
            sandbox_image: StatusFlag::from(false),
            libfuzzer: StatusFlag::from(false),
            aflplusplus: StatusFlag::from(false),
            honggfuzz: StatusFlag::from(false),
            syzkaller: StatusFlag::from(false),
            go_native: StatusFlag::from(false),
            atheris: StatusFlag::from(false),
            jazzer: StatusFlag::from(false),
            jazzer_js: StatusFlag::from(false),
            engine_probe_failed: StatusFlag::from(false),
            defectdojo: StatusFlag::from(false),
            sandbox_image_remedy: None,
        };

        let output = doctor_lines(&status).join("\n");
        assert!(output.contains("MISSING  Docker daemon"), "{output}");
        assert!(output.contains("UNKNOWN  sandbox image"), "{output}");
        for engine in ["libFuzzer", "AFL++", "honggfuzz", "syzkaller"] {
            assert!(output.contains(&format!("UNKNOWN  {engine}")), "{output}");
        }
        assert!(!output.contains("MISSING  sandbox image"), "{output}");
        assert!(
            output.contains("start Docker") && output.contains("run `oxfuzz doctor` again"),
            "{output}"
        );
    }

    #[test]
    fn doctor_build_image_parses_and_conflicts_with_engine_scope() {
        let parsed = Cli::try_parse_from(["oxfuzz", "doctor", "--build-image"]).unwrap();
        let Commands::Doctor(crate::args::DoctorArgs { build_image, .. }) = parsed.command else {
            panic!("expected doctor");
        };
        assert!(build_image);

        assert!(Cli::try_parse_from([
            "oxfuzz",
            "doctor",
            "--build-image",
            "--engine",
            "libfuzzer"
        ])
        .is_err());
    }

    #[test]
    fn cli_rejects_the_retired_engine_with_an_actionable_error() {
        let retired_engine_id = RETIRED_ENGINE_ID;
        let error = parse_engine(retired_engine_id).unwrap_err();
        assert!(error.to_string().contains("has been retired"));
    }

    #[test]
    fn cli_accepts_languages_with_a_production_discovery_pipeline() {
        assert!(parse_lang("c").is_ok());
        assert!(parse_lang("cpp").is_ok());
        assert!(parse_lang("rust").is_ok());
        assert!(parse_lang("go").is_ok());
        assert!(parse_lang("python").is_ok());
        assert!(parse_lang("cobol").is_err());
    }
}

#[cfg(test)]
mod providers_tests {
    use clap::Parser as _;
    use hf_service::{ProviderId, ProviderStatus};

    use super::provider_status_lines;
    use crate::args::{Cli, Commands, ProvidersOp};

    #[test]
    fn providers_command_parses_bare_list_and_thaw() {
        let cli = Cli::try_parse_from(["oxfuzz", "providers"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Providers(crate::args::ProvidersArgs { op: None })
        ));

        let cli = Cli::try_parse_from(["oxfuzz", "providers", "thaw", "openai-main"]).unwrap();
        let Commands::Providers(crate::args::ProvidersArgs {
            op: Some(ProvidersOp::Thaw { id }),
        }) = cli.command
        else {
            panic!("expected providers thaw");
        };
        assert_eq!(id, "openai-main");
    }

    #[test]
    fn provider_status_lines_distinguish_frozen_and_healthy() {
        let statuses = vec![
            ProviderStatus {
                id: ProviderId::from_string("openai-main"),
                model: "first-model".into(),
                tags: vec![],
                max_concurrency: 3,
                total_input_tokens: 0,
                total_output_tokens: 0,
                estimated_cost_usd: 0.0,
                is_frozen: false,
                frozen_since: None,
                thaw_at: None,
                freeze_reason: None,
                active_requests: 0,
                total_requests: 12,
                total_errors: 0,
            },
            ProviderStatus {
                id: ProviderId::from_string("anthropic-main"),
                model: "second-model".into(),
                tags: vec![],
                max_concurrency: 3,
                total_input_tokens: 0,
                total_output_tokens: 0,
                estimated_cost_usd: 0.0,
                is_frozen: true,
                frozen_since: None,
                thaw_at: None,
                freeze_reason: Some("invalid api key".into()),
                active_requests: 0,
                total_requests: 3,
                total_errors: 3,
            },
        ];

        let lines = provider_status_lines(&statuses);

        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("READY") && lines[0].contains("openai-main"));
        assert!(lines[0].contains("requests=12"));
        assert!(lines[1].contains("FROZEN") && lines[1].contains("anthropic-main"));
        assert!(lines[1].contains("invalid api key"));
    }
}

#[cfg(test)]
mod policy_tests {
    use clap::Parser as _;

    use crate::args::{Cli, Commands, PolicyOp};

    #[test]
    fn policy_decisions_parses_with_a_bounded_limit() {
        let cli = Cli::try_parse_from(["oxfuzz", "policy", "decisions"]).unwrap();
        let Commands::Policy(crate::args::PolicyArgs {
            op: PolicyOp::Decisions { limit },
        }) = cli.command
        else {
            panic!("expected policy decisions");
        };
        assert_eq!(limit, 50);

        let cli = Cli::try_parse_from(["oxfuzz", "policy", "decisions", "--limit", "5"]).unwrap();
        let Commands::Policy(crate::args::PolicyArgs {
            op: PolicyOp::Decisions { limit },
        }) = cli.command
        else {
            panic!("expected policy decisions");
        };
        assert_eq!(limit, 5);
    }
}

#[cfg(test)]
mod schedule_cli_tests {
    use clap::Parser as _;
    use hf_service::scheduler::CampaignSchedulerError;

    use super::recovery_cli_error;
    use crate::args::{Cli, Commands, ScheduleOp, ScheduleRecoveryOp};

    #[test]
    fn schedule_recovery_commands_parse() {
        let list = Cli::try_parse_from(["oxfuzz", "schedule", "recovery", "list"]).unwrap();
        assert!(matches!(
            list.command,
            Commands::Schedule(crate::args::ScheduleArgs {
                op: ScheduleOp::Recovery {
                    op: ScheduleRecoveryOp::List
                }
            })
        ));

        let acknowledge =
            Cli::try_parse_from(["oxfuzz", "schedule", "recovery", "acknowledge", "occ-123"])
                .unwrap();
        let Commands::Schedule(crate::args::ScheduleArgs {
            op:
                ScheduleOp::Recovery {
                    op: ScheduleRecoveryOp::Acknowledge { occurrence_id },
                },
        }) = acknowledge.command
        else {
            panic!("expected recovery acknowledgement");
        };
        assert_eq!(occurrence_id, "occ-123");
    }

    #[test]
    fn cli_recovery_error_excludes_stored_json_diagnostics() {
        let public = recovery_cli_error(CampaignSchedulerError::History(
            r#"STORED_JSON_PRIVATE_MARKER: {"project":"/private/source"}"#.to_owned(),
        ))
        .to_string();

        assert_eq!(public, "one-time recovery is temporarily unavailable");
        assert!(!public.contains("STORED_JSON_PRIVATE_MARKER"));
        assert!(!public.contains("/private/source"));
    }

    #[test]
    fn cli_recovery_error_names_the_owner_without_its_path() {
        let public = recovery_cli_error(CampaignSchedulerError::OwnedByAnotherProcess {
            path: "/private/app/schedules.json".into(),
        })
        .to_string();

        assert!(
            public.contains("owned by a running oxfuzz server or desktop app"),
            "{public}"
        );
        assert!(
            public.contains("POST /schedule/recovery/{occurrence_id}/acknowledge"),
            "{public}"
        );
        assert!(public.contains("stop that process"), "{public}");
        assert!(!public.contains("/private/app"), "{public}");
    }
}
