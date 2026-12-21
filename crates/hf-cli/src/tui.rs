//! TUI for `oxfuzz` using ratatui.
//!
//! A focused target-inventory browser. Long-running fuzz execution stays in the
//! streaming CLI/GUI surfaces; this view provides accurate next commands.
//! Keybindings: q=quit, d=rediscover, r=show run command for selected target.

use std::io::{self, Stdout};
use std::path::{Path, PathBuf};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use hf_service::{ServiceContainer, TargetInventory, TargetLanguage};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};
use ratatui::Terminal;

/// The TUI application state.
pub struct Tui {
    /// Discovery goes through the service so results persist and business logic
    /// stays out of this presentation layer (Engineering Protocol 2.9).
    container: ServiceContainer,
    project: PathBuf,
    lang: TargetLanguage,
    inventory: TargetInventory,
    selected: usize,
    log: Vec<String>,
    list_state: ListState,
}

impl Tui {
    /// Run the TUI for a project.
    ///
    /// # Errors
    /// Returns an error if the terminal cannot be initialized or an event
    /// loop error occurs.
    pub async fn run(project: &Path, lang: TargetLanguage) -> anyhow::Result<()> {
        // Route discovery through the service container so results are persisted
        // (the DB) and ranked, instead of calling hf-discovery directly.
        let container = crate::approval::bootstrap().await;
        let inventory = container.discover(project, lang).await?;

        let mut app = Self {
            container,
            project: project.to_path_buf(),
            lang,
            inventory,
            selected: 0,
            log: vec![
                "Target browser ready. Press 'd' to re-discover, 'r' for the selected run command, or 'q' to quit."
                    .to_owned(),
            ],
            list_state: ListState::default(),
        };
        app.list_state
            .select((!app.inventory.candidates.is_empty()).then_some(0));

        let mut terminal = setup_terminal()?;
        // Discovery runs as a task so the loop keeps drawing and reading keys
        // while it works: the "Discovering..." line is on screen, and q or
        // Ctrl-C still leaves the TUI.
        let mut discovery: Option<tokio::task::JoinHandle<DiscoveryResult>> = None;
        // Run the event loop as an expression that yields its result, then ALWAYS
        // restore the terminal -- even on an I/O error from draw/poll/read -- so a
        // failure never leaves the user's shell stuck in raw/alternate-screen mode.
        let loop_result: std::io::Result<()> = loop {
            if let Err(e) = terminal.draw(|f| app.render(f)) {
                break Err(e);
            }
            if discovery
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
            {
                if let Some(task) = discovery.take() {
                    app.finish_discovery(task.await);
                }
                continue;
            }
            let ready = match event::poll(std::time::Duration::from_millis(100)) {
                Ok(ready) => ready,
                Err(e) => break Err(e),
            };
            if ready {
                let ev = match event::read() {
                    Ok(ev) => ev,
                    Err(e) => break Err(e),
                };
                if let Event::Key(key) = ev {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    match key_action(key) {
                        KeyAction::Quit => {
                            if let Some(task) = discovery.take() {
                                task.abort();
                            }
                            break Ok(());
                        }
                        KeyAction::Discover if discovery.is_none() => {
                            app.log.push("Discovering...".to_owned());
                            let container = app.container.clone();
                            let project = app.project.clone();
                            let lang = app.lang;
                            discovery = Some(tokio::spawn(async move {
                                container.discover(&project, lang).await
                            }));
                        }
                        KeyAction::ShowRunCommand => {
                            if let Some(c) = app.inventory.ranked().get(app.selected) {
                                app.log
                                    .push(run_guidance(&app.project, c.language, &c.symbol));
                            }
                        }
                        KeyAction::Down if !app.inventory.candidates.is_empty() => {
                            app.selected =
                                (app.selected + 1).min(app.inventory.candidates.len() - 1);
                            app.list_state.select(Some(app.selected));
                        }
                        KeyAction::Up if app.selected > 0 => {
                            app.selected -= 1;
                            app.list_state.select(Some(app.selected));
                        }
                        _ => {}
                    }
                }
            }
        };
        // Restore the terminal unconditionally, then surface any loop error.
        let restore_result = restore_terminal(terminal);
        loop_result?;
        restore_result?;
        Ok(())
    }

    fn finish_discovery(&mut self, joined: Result<DiscoveryResult, tokio::task::JoinError>) {
        match joined {
            Ok(Ok(inventory)) => {
                self.inventory = inventory;
                self.selected = self
                    .selected
                    .min(self.inventory.candidates.len().saturating_sub(1));
                self.list_state
                    .select((!self.inventory.candidates.is_empty()).then_some(self.selected));
                self.log.push("Discovery complete.".to_owned());
            }
            Ok(Err(e)) => self.log.push(format!("Discovery failed: {e}")),
            Err(e) => self.log.push(format!("Discovery stopped: {e}")),
        }
    }

    fn render(&mut self, f: &mut ratatui::Frame) {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(f.area());

        // Panel 0: Target inventory.
        let items: Vec<ListItem> = self
            .inventory
            .ranked()
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let style = if i == self.selected {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{:.2} ", c.fit_score),
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(&c.symbol, style),
                ]))
            })
            .collect();
        let list = List::new(items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Discovered targets"),
            )
            .highlight_style(Style::default().bg(Color::DarkGray));
        f.render_stateful_widget(list, chunks[0], &mut self.list_state);

        // Panel 1: selected target facts and accurate next-step guidance.
        let mut details = Vec::new();
        if let Some(candidate) = self.inventory.ranked().get(self.selected) {
            details.extend([
                Line::from(vec![
                    Span::styled("Target: ", Style::default().fg(Color::Cyan)),
                    Span::raw(candidate.symbol.clone()),
                ]),
                Line::from(format!("Kind: {:?}", candidate.kind)),
                Line::from(format!(
                    "Location: {}:{}",
                    candidate.location.file.display(),
                    candidate.location.line
                )),
                Line::from(format!(
                    "Harness path: {}",
                    if candidate.language.harnessable() {
                        "supported"
                    } else {
                        "discovery only (no harness build yet)"
                    }
                )),
                Line::from(format!("Input surface: {:?}", candidate.input_surface)),
                Line::from(format!("Complexity: {}", candidate.complexity)),
                Line::from(format!(
                    "Reachable functions: {}",
                    candidate.reachable_functions.len()
                )),
                Line::from(""),
                Line::from("Guidance:"),
            ]);
        }
        details.extend(
            self.log
                .iter()
                .rev()
                .take(20)
                .map(|message| Line::from(message.as_str())),
        );
        let log = Paragraph::new(details).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Target details and next steps"),
        );
        f.render_widget(log, chunks[1]);
    }
}

type DiscoveryResult = Result<TargetInventory, hf_service::ClassifiedError>;

/// What a key press asks of the browser.
#[derive(Debug, PartialEq, Eq)]
enum KeyAction {
    Quit,
    Discover,
    ShowRunCommand,
    Down,
    Up,
    Ignore,
}

/// Raw mode turns Ctrl-C into an ordinary key press instead of a signal, so it
/// is mapped here alongside `q`.
fn key_action(key: KeyEvent) -> KeyAction {
    match key.code {
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => KeyAction::Quit,
        KeyCode::Char('q') => KeyAction::Quit,
        KeyCode::Char('d') => KeyAction::Discover,
        KeyCode::Char('r') => KeyAction::ShowRunCommand,
        KeyCode::Down => KeyAction::Down,
        KeyCode::Up => KeyAction::Up,
        _ => KeyAction::Ignore,
    }
}

/// The next-step line for the selected target. A language without a harness
/// build path gets the truth instead of a run command: the target is a
/// discovery finding only, and `oxfuzz run` could never drive it.
fn run_guidance(project: &Path, language: TargetLanguage, symbol: &str) -> String {
    if !language.harnessable() {
        return format!(
            "No run command exists for {} yet: harness generation is not yet available for {} \
             targets (harnessable languages: {}). The target stays in the inventory for when \
             support lands.",
            language.as_str(),
            language.as_str(),
            TargetLanguage::harnessable_ids(),
        );
    }
    let engine = language
        .default_engine()
        .unwrap_or(hf_service::EngineKind::LibFuzzer);
    format!(
        "Run an already promoted harness with: oxfuzz run {} --target {symbol} --engine {}",
        project.display(),
        engine.as_str()
    )
}

type TerminalType = Terminal<CrosstermBackend<Stdout>>;

fn setup_terminal() -> io::Result<TerminalType> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    Terminal::new(backend)
}

fn restore_terminal(mut terminal: TerminalType) -> io::Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{key_action, run_guidance, KeyAction};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[test]
    fn q_and_ctrl_c_both_leave_the_browser() {
        assert_eq!(
            key_action(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
            KeyAction::Quit
        );
        assert_eq!(
            key_action(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            KeyAction::Quit
        );
    }

    #[test]
    fn a_plain_c_does_not_leave_the_browser() {
        assert_eq!(
            key_action(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE)),
            KeyAction::Ignore
        );
    }

    use hf_service::TargetLanguage;
    use std::path::Path;

    #[test]
    fn target_browser_guidance_does_not_invent_a_provider_requirement() {
        let guidance = run_guidance(Path::new("/tmp/project"), TargetLanguage::C, "parse_packet");
        assert!(guidance.contains("oxfuzz run"));
        assert!(guidance.contains("parse_packet"));
        assert!(!guidance.to_ascii_lowercase().contains("provider"));
    }

    #[test]
    fn target_browser_guidance_names_the_engine_that_runs_the_language() {
        let go = run_guidance(Path::new("/tmp/project"), TargetLanguage::Go, "ParsePacket");
        assert!(
            go.contains("oxfuzz run /tmp/project --target ParsePacket --engine go-native"),
            "{go}"
        );
        let c = run_guidance(Path::new("/tmp/project"), TargetLanguage::C, "parse");
        assert!(c.contains("--engine libfuzzer"), "{c}");
        let python = run_guidance(Path::new("/tmp/project"), TargetLanguage::Python, "parse");
        assert!(
            python.contains("--target parse --engine atheris"),
            "{python}"
        );
        let java = run_guidance(
            Path::new("/tmp/project"),
            TargetLanguage::Java,
            "Frames.parse",
        );
        assert!(
            java.contains("--target Frames.parse --engine jazzer"),
            "{java}"
        );
        let javascript = run_guidance(
            Path::new("/tmp/project"),
            TargetLanguage::JavaScript,
            "parse",
        );
        assert!(
            javascript.contains("--target parse --engine jazzer-js"),
            "{javascript}"
        );
    }
}
