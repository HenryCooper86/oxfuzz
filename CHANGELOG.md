# Changelog

Notable user-facing changes, newest first. Entries are written when a change
lands rather than at release time: section 1 of `docs/guides/RELEASE_CHECKLIST.md`
asks the releaser to review user-facing changes, migrations, and configuration
compatibility, and this is what that review reads from.

Versions match the release commits that bump `Cargo.toml`. Public downloads
retain only the current release; older entries remain here as the record.

## Unreleased

### Added

- A schedule can be created with three settings the scheduler already
  honoured but nothing could set: a debounce for an event trigger (at most
  one day), an event filter (a field below `payload.` and a glob pattern),
  and a limit on runs per hour. They are on `POST /schedules`, the desktop
  form, and `oxfuzz schedule create` (`--debounce-secs`, `--filter-field`,
  `--filter-pattern`, `--max-executions-per-hour`), and are shown with the
  schedule. A filter that could never match, a malformed pattern, and a
  debounce or filter on a cron or interval trigger are refused.
- An Ollama provider entry can set `num_ctx`, the context size the server
  loads the model with. It is sent with every request; without it Ollama
  keeps its own small default and cuts a long prompt without saying so.
  `context_window` only budgets prompts and is not sent in its place. Set
  both: an entry whose `num_ctx` is smaller than its `context_window` is
  refused. Settings shows the field on Ollama entries.
- A Go project's own fuzz tests (`func FuzzXxx(f *testing.F)`) are listed as
  targets and run as written, with their seeds and checks, when the fuzz
  callback takes one `[]byte` or `string`.

### Changed

- The campaign trust report rules on three gates it used to leave
  "unavailable": whether the fuzzer had starting inputs (counted from the
  run's sealed input manifest, which is verified first; empty files do not
  count), whether coverage was measured, and whether target code was reached
  (both from the function coverage the run itself retained, C and C++ only).
  A finished campaign that was always "Unqualified" can now be "Qualified" or
  "Trusted"; a gate that still cannot be ruled on says why. A run without
  crashes still cannot be "Trusted". Opening the report hashes the run's
  retained inputs again, which takes time for a large corpus.
- A request to a model provider waits when every matching provider is at its
  `max_concurrency`, and takes the first slot that frees. It used to fail at
  once with "no provider available matching tags". The wait is limited by the
  new `max_queue_wait_secs` in `providers.toml` (default 120, `0` for the old
  behaviour); after it the error names the busy providers and the setting. A
  request pinned to one provider and the wait for `max_global_concurrency`
  have no limit, as before.
- The dashboard asks before unsaved report edits are dropped: when another
  report, a blank one or a generated one would replace them, and when the
  dashboard or the open project is left. The browser asks before the page is
  closed or reloaded. Deleting a report no longer replaces a different report
  that is open in the editor.

- A crash scan, a fix verification and a bisection no longer work on a target
  while a build or a campaign of that target is running: they wait for it,
  and go on when it has finished. The wait does not use up the time a scan or
  a triage pass is allowed, and a waiting scan can be stopped. When another
  oxfuzz process holds the target, the operation is refused with a message
  that says so; a fix verification that is already started and a campaign's
  own triage wait for the other process instead.

- On a web server with a token, filing a binary finding and replaying on a
  private virtual CAN bus are the operator's decision for that one request,
  as the matching desktop buttons, `/issues/file` and the virtual CAN scan
  already were. They used to be refused unless the whole server ran with
  `HF_AUTO_APPROVE`. A physical-bench replay is unchanged: it still needs the
  server's own gate and keyed single-use evidence.
- `POST /automotive/approval/mint` is refused with `403` on a web server
  without a token, and every mint of physical-bench approval evidence is
  written to the policy audit trail.

- A fuzz harness the project ships, used unchanged, is no longer advised to
  add `__AFL_FUZZ_INIT()` when it owns an `__AFL_LOOP` loop that reads its
  input its own way, and the note about its file-scope state says what that
  means for reproducing a finding instead of asking for a rewrite.

- A network capture for the automotive section may be as large as
  `automotive.limits.max_input_bytes`. It used to be held to
  `max_payload_bytes` (1 MiB by default), which is the budget for what a
  replay or a scan may send and says nothing about a recording. The capture
  is hashed and staged in pieces and is refused if the staged copy differs.
  A capture with more packets than `max_packets` is still refused. The Scapy
  sidecar image has to be rebuilt (`./scripts/build-scapy-sidecar.sh`): an
  image built earlier refuses a capture over `max_payload_bytes`.

- The guardrails layer no longer carries its deny guards, advisors and
  callback gate. Nothing installed them, so every action was already decided
  by the policy and the approval gate alone, and that is unchanged. Work
  restored after a restart still waits for the scheduler to be armed.

- A JavaScript harness instruments the packages the project's `package.json`
  names as dependencies, not only the project's own code. A function that hands
  its input to a package was fuzzed without coverage of the code that reads it.
  The harness text names the packages, so an approved harness changes only when
  a fresh draft is made and approved.
- **Fuzz this project** and `oxfuzz fuzz` copy the seed corpus a project ships
  (`corpus`, `seeds`, `seed_corpus`, or the directory a Node.js `fuzz` script
  names) into the target's corpus instead of starting empty: at most 1,000
  files of 1 MiB each, no symlinks followed.
- `oxfuzz regress` and the app's regression check replay the workspace's
  current build only when it is the smoke-qualified build of the active
  harness, and refuse when the workspace no longer names its active harness
  although revisions are recorded for the target. After a rebuild, smoke the
  harness again first. A stored crash whose input file is gone is listed as
  not checked instead of left out.
- Clearing run history deletes every run it can and names the ones it kept
  (an active run, or a run a harness's smoke qualification points at). It
  refused the whole clear before. `POST /runs/clear` returns the counts.
- The REST API refuses a change to DefectDojo's compose files, which starting
  DefectDojo hands to `docker compose` on the host. Set them in the desktop
  app or in `defectdojo.toml`; the browser GUI shows them read-only.
- The duplicate REST route `/automotive/analyze` is gone; use
  `/automotive/analyze-capture`, which it was an alias of.
- Corpus seed, grow and crash absorb take the same per-target lock as prune
  and import, so a rebuild cannot swap the workspace under them: they wait for
  a run or a rebuild in the same process and are refused while another
  oxfuzz process holds the target.
- Discovery leaves `vendor/` trees out of Rust scans and out of the
  main-language count, as it did for Go and Python, and finds a project's own
  fuzz tests under Java and JavaScript test directories.
- A crash alert, manual or from a scheduled campaign, counts reportable
  findings only: not faults of the generated harness, and not faults held for
  usage review. A run with none sends no alert.
- The assistant's oversized tool results are kept per agent and project, so
  an agent working on one project cannot read what was kept for another.
- A scheduled campaign that fuzzed and then failed charges that fuzzing to
  the schedule's run and time budget.
- A finished run is listed under the stalled campaigns only when it ended on
  its plateau, not when it plateaued once and then grew again.
- The Go fuzz test name rule is the one `go test` uses, everywhere: a test
  named exactly `Fuzz` is accepted, and a name such as `Fuzzy` is not.
- The desktop `run_fuzzer` command refuses a kernel campaign instead of
  reporting a completed run it never started. `oxfuzz closeout --help` names
  the steps a closeout runs today.

### Fixed

- A fix for a finding of a target that was selected with its file
  (`parser.c::parse`) is verified. Verification looked for the run in the
  workspace named after the symbol alone and ended inconclusive before it
  had replayed anything.
- A Java harness is compiled with annotation processing off. The project's
  vendored jars are on the class path, and `javac` loads and runs an
  annotation processor a jar names: project code ran during the build,
  before the smoke approval. The reproduction bundle's compile line carries
  `-proc:none` too.
- The seed prompt does not sample a linked corpus entry. The first bytes of
  up to eight corpus files go to the model provider; a link in the corpus,
  or in its place, had files from elsewhere on the host read into the prompt.
- A binary-only session does not take crash files or queue entries through a
  linked output directory.
- A failed harness revert removes a marker it wrote where there was none
  before, so the restored revision is not named beside the binary that was
  put back.
- Two bisections of one finding no longer work in the same directory.
- Host writes into a target's workspace no longer follow links. A harness
  build runs with the workspace writable and can leave a symbolic link at a
  name the service writes next; the write then landed on whatever the link
  named. Besides the generated build inputs and the concolic driver (below),
  this closes: the recorded unit list (`harness.units`), the seed-survival
  baseline, the markers a failed harness revert puts back, a run's `triage`
  directory (a scan deleted and filled directories under it), the directories
  of a bisection, and the build tree of a fix verification.
- The sandbox runtime's own file write does not follow a link that stays
  inside the workspace root. The root holds every target's workspace, so a
  link from one to another passed the check, and the next harness source or
  manifest for one target was written over another's files.
- The generated headers and sources of a build are staged without following
  links. They are copied into a target's workspace, which a sandbox build
  can write, and into the project by a Build Doctor publication, where a
  repository can carry a link in its build directory: a link at a file's
  name, or in place of the build directory, sent the file to whatever the
  link named on the host. The files are now replaced and a linked directory
  is refused.
- A binary-only session does not write a reduced message sequence through a
  link. The minimizer runs the target with the session's `minimized`
  directory writable; a target that left a link at the output name had a
  file of the user's overwritten with the reduced input.
- A plateau is not reported for a campaign that has stopped executing when
  `plateau_window` is as large as `max_live_samples`: the measurement kept
  from the start of the stretch counted as recent execution.
- A concolic pass refuses a promoted harness that is not C. The build
  compiles `harness.c`, so for a promoted C++ harness a `harness.c` left in
  the workspace was instrumented and run in its place.
- A concolic pass no longer writes its driver through a link. The driver
  source is written on the host into the target's workspace, which every
  sandbox build can write: a link a build left at the driver's name was
  followed, and the file it named, anywhere the user can write, was
  overwritten with the driver source. The file is now replaced.
- The Dashboard's report list does not show the reports of a project that was
  just left. A slower answer for the earlier project, or the reload after a
  save that finished there, replaced the open project's list, and a reload
  or a delete that answered late put the earlier project's workbench or
  report on screen. After a switch the editor opens the first report of the
  new project, or a blank draft of it; it keeps what was open only when that
  has text that differs from what it was opened with.
- The Dashboard still asks for a scan of a campaign's crashes after a clean
  rebuild. Its count of crashes waiting for a scan read the smoke run of the
  rebuild as the target's newest run, found nothing in it, and dropped the
  request while the campaign's crashes were still unclassified.
- A concolic pass instruments the promoted harness source. It checked the
  promotion against the committed source of the active build and then
  compiled the harness file as it stood in the workspace, where a compile
  attempt that failed had left its draft: the draft was instrumented and run
  on the promotion of another source. The file is put back to the promoted
  source before the build.
- The Dashboard lists the report drafts of the open project, and the drafts
  no project owns. It listed those of every project, opened the newest of
  them in its editor, and counted them all as this project's reports awaiting
  review. The Reports view still lists every project's.
- The REST server lists only the report drafts of projects under its approved
  roots, and drafts no project owns. It returned every draft on the machine
  with the owner redacted, text and all.
- The REST server checks the owner of a report draft before deleting it, as
  it does before saving one. A request could delete the draft of any project
  by id.
- A crash scan replays a run's binary in the sandbox image the run was fuzzed
  in, while that image is still on the machine. CASR and the scan's own
  replays used whatever the configured tag named at the time of the scan, so
  after an image update a build made against one set of libraries was judged
  in another, while minimization and the confirming replays used the run's.
- The desktop app no longer reads `HF_AUTO_APPROVE` and `HF_GUARDRAILS`, as
  its documentation says. Started from a shell that exported either for the
  CLI, it approved gated actions without its dialogs, in the app, in its
  scheduler and in its embedded REST server. It removes both from its own
  environment at startup and says so on standard error.
- The edge set step of a closeout asks for approval before it replays the
  run's corpus through its harness, as `runs capture-edges` does. It ran that
  replay without asking anything. A refused step is recorded as failed and is
  retried by the next closeout; in the desktop app and on a token-authenticated
  server the request to close the run out is the approval.
- The REST server refuses a change to the DefectDojo compose project name, as
  it does for the compose files. Start and stop act on the compose project of
  that name and, with no compose files configured, take the files from its
  containers: a browser request could point them at any compose project on
  the machine. The browser GUI shows the name read-only.
- Stopping DefectDojo refuses an instance that is not local, as starting does.
  With a remote URL configured, stop still stopped the local compose project
  of the configured name.
- Source coverage is measured on the active harness revision. The coverage
  build compiled the harness file as it stood in the workspace, where a
  compile attempt that failed had left its draft: a source that never
  compiled was built and run, and its coverage reported as the active
  revision's. The file is put back to the active revision's source (the last
  one that compiled and became active) before the build.
- A regression check of a target named by its file-qualified selector
  (`src/parser.c::parse`) refuses a workspace whose active-harness marker is
  gone, as it does for a bare symbol. The check for a recorded revision
  compared the selector with the bare symbol, found none, and replayed the
  workspace binary unchecked.
- A slow campaign no longer gets a coverage plateau warning for every edge
  level. The plateau window counted measurements, and an engine reports
  several within seconds, so three status lines with the same edge count were
  a plateau. The measurements must now also span `plateau_min_secs` (new in
  `[campaign_health]`, 60 by default; `0` keeps the old rule). The live
  series keeps the first measurement of a flat stretch when it trims, so a
  fast target that fills it within seconds neither hides a plateau that
  lasts nor reports one that has just begun.
- A finding of honggfuzz, Go, Atheris, Jazzer, Jazzer.js or syzkaller is no
  longer queued as "Minimization pending". Only AFL++ and libFuzzer inputs
  are minimized, so such a finding waited for a step no triage could take.
  It now moves on to "Reachability unproven" (or "Report ready"), keeps the
  claim ceiling of an unminimized input, and its limit says that the engine
  has no minimizer.
- A scheduled campaign run that was cancelled is charged to its schedule's
  run and time budget for the fuzzing it did. It was recorded nowhere, so the
  next fire had the whole allowance again and picked the same target, and a
  schedule cancelled every time never reached its budget.
- Reports, the SARIF export, the DefectDojo push, alerts, reproduction
  bundles, `oxfuzz triage` and the corpus commands no longer read the smoke
  run of a rebuilt harness as the latest run of its target. After compiling a
  harness again, that clean smoke run was the newest run: `oxfuzz sarif`
  exported an empty document, which code scanning reads as every finding
  fixed, a campaign nobody had triaged was no longer refused, and the app
  showed the campaign's findings as historical with their actions disabled.
  The latest run is now the newest run that is not a smoke qualification
  without a crash.
- Fix verification no longer passes its follow-up fuzzing when AFL++ or
  honggfuzz found an input that hangs on the patched build. Both engines keep
  fuzzing after such an input and exit cleanly, AFL++ saving it under `hangs`
  and honggfuzz only counting it, so the step read as clean and the change
  could end verified. The step is now inconclusive (`follow_up_hung`).
- A regression check through honggfuzz no longer reads an input that
  honggfuzz stopped at the per-input timeout as a clean replay. It is
  reported as a replay that did not complete.
- `oxfuzz regress` and the app's regression check replay the stored crashes
  after a rebuild. The check read the crashes of the newest run, which after
  the rebuild is the smoke run that qualified the new build and saved none,
  so it reported that there were no stored crashes. It now replays the
  crashes of the newest campaign that has any, and those of a smoke run only
  when no campaign has. It also starts the build the way
  the engine of the active harness starts it, not the way the engine of that
  run did: a build under AFL++ was given a libFuzzer flag as an input file,
  and a build under libFuzzer was replayed through honggfuzz.
- Fix verification rejects a change that leaves the target using more memory
  than the run allowed. The libFuzzer follow-up fuzzing was started without
  a memory limit, under libFuzzer's default of 2048 MiB: such a change
  ended verified, and a target above the sandbox limit was killed with no
  report. The follow-up now runs under the memory limit of the run.
- The reproduction steps of a Python, Java or JavaScript bundle start the
  harness with the flags of the service's replay, as the C, C++ and Rust
  steps do.
- An out-of-memory finding of libFuzzer can be minimized, confirmed and used
  to verify a fix. Its input shows the fault only under a per-allocation
  limit, which a replay passed only to a file still named `oom-`: the
  minimizer answered that the input did not crash, and the minimized input, a
  bisection's copy and the reproducer of fix verification replayed cleanly.
  The limit now follows the finding in the minimizer, confirmation and its
  controls, a regression check, a bisection and fix verification, and the
  reproduction bundle prints it on the run line, for a Rust target as well.
  It is the limit the run fuzzed under where that is below 1024 MiB: a run
  on several CPUs gives each process a share of its memory, and an
  allocation it saved replayed cleanly under the larger limit. No replay of
  such a finding was counted either, because an allocation above the limit
  had no failure class: it has one now, and two reports match when the
  program asked for the memory at the same place. Triage a saved run again
  to test its findings.
- Two places of a program that allocate more than libFuzzer's limit are two
  findings. They were signed by libFuzzer's own frames, which are the same
  in every such report, so the second was never shown.
- A run that saved an out-of-memory input beside other crashes no longer
  loses the out-of-memory finding. CASR replays inputs without the limit and
  writes no report for one that exits cleanly, so the service's own replay
  now scans those inputs after CASR. Where the service scans every input
  itself, it replays them first: many inputs of one crash ended the scan
  before the out-of-memory input was reached.
- Triaging a run again minimizes a finding again when no replay confirmed
  its minimized input. The unconfirmed file stayed on disk and was taken for
  finished work, so a finding stayed unminimized however often it was
  triaged.
- A crash of a target that leaks, found by a libFuzzer run that fuzzed
  without leak detection (fork mode, or `-detect_leaks=0`), is no longer
  "minimized" to an input that only leaks. libFuzzer's minimizer ran with
  leak detection on and kept any smaller input that leaked, which no replay
  then confirmed. It now follows the leak setting of the run, as the replays
  do. Triage a saved run again to minimize such a finding.
- A fix is no longer reported as "still crashes" because the target leaks.
  AFL++ and honggfuzz fuzz with leak detection off, and so does libFuzzer in
  fork mode, but replays of their binaries ran with it on: a patched target
  that leaks on every input ended its replay with a LeakSanitizer report,
  and a regression check read the same report as an input that still
  crashes. Such a binary is now replayed with leak detection off: in the
  scan, confirmation, a regression check, a bisection and fix verification,
  whose follow-up fuzzing of a libFuzzer finding follows the run as well.
  The reproduction bundle prints the same setting on the run line. A
  libFuzzer run that looks for leaks is replayed as before.
- A replay through honggfuzz no longer reads an input that hangs as one that
  does not crash. honggfuzz kills an input at the per-input timeout without
  a report and exits 0, so a patch that turned the crash into a hang passed
  the patched replay of fix verification, and a bisection called such a
  commit good. The replay now ends as a timeout: inconclusive in fix
  verification and in a regression check, and a skipped commit in a
  bisection.
- Fix verification and bisection replay a harness that owns its honggfuzz
  loop under the per-input timeout of the run the finding comes from, as a
  scan does. They used the replay default of 5 seconds.
- Fix verification reproduces a crash of a project's own harness that owns
  its AFL++ loop. It started the program with the crash input as its argument
  only; such a program reads standard input, so the original replay found
  nothing and the verification ended inconclusive.
- A regression check of a honggfuzz run lists an input that still ends in
  `SIGFPE`, `SIGILL`, `SIGBUS` or `SIGTRAP` in a build without a sanitizer as
  still crashing. It was listed as no longer crashing.
- A coverage read of a project's own honggfuzz harness that owns its loop
  (`HF_ITER`) no longer runs a build that cannot link; such a harness has no
  source-coverage build, like one that owns its AFL++ loop. The coverage
  report says so and points to the edge count honggfuzz reports in each run
  summary, where it advised compiling a harness and approving a run.

- Crashes of a project's own honggfuzz harness that owns its loop (`HF_ITER`)
  are replayed under honggfuzz. Such a program reads nothing when it is
  started by itself, so the replays the service ran on it (the triage scan, a
  bisection) saw no fault, and a reproduction bundle printed
  `./fuzz_bin crash_input`, which reproduces nothing. The bundle now prints
  the honggfuzz replay.

- A reproduction bundle prints Build and Reproduce steps that work for the
  program it holds. A C or C++ harness that owns its input loop is replayed on
  standard input with `handle_abort=1`, and is built without the libFuzzer
  driver. A Go, Python, Java, JavaScript or Rust bundle printed a compiler
  line that does not build it, and `./fuzz_bin crash_input`; it now says it
  holds the harness and input only, and prints the language's own steps. The
  advisory prints the same run line.
- **Fuzz this project** without an AI provider says what to do in the app's own
  words (configure a provider, or skip the model review) when the smoke test
  stops for the missing model review. The message named a command-line flag
  and a config key; `oxfuzz fuzz` and `oxfuzz harness` still print both, once.
- The Harness step shows a failed action as its plain reason, as **Fuzz this
  project** does, with the full text under **Full error text**. It showed the
  service's text as written, with its classification words and the
  command-line remediation.
- A failed compile in the desktop app's Harness step is shown the same way.
  It was the one step that still showed "Compile failed:" followed by the
  service's text as written.
- A failure the service classes as internal, such as a folder that cannot be
  created, is shown without the leading "Internal:".
- A failure whose text has many lines, such as a compiler's output, is shown
  as its first line, with all of it under **Full error text**. The lines ran
  together into one paragraph.
- A harness that does not build, when no repair was tried, is reported as
  "failed to build" and no longer as "failed to build after 0 repair
  attempt(s)". Repairs that were tried are counted as "after 1 repair attempt"
  or "after N repair attempts".
- The review evidence of a harness whose model review was skipped from the
  desktop app no longer names the command-line flag. The stored reason and the
  audit entry say the review was bypassed by the operator's opt-in for this
  run, or name the setting; the app's marker reads "LLM review bypassed: for
  this run". Records stored earlier keep their wording.
- The banner shown after **Set up later** no longer says that setup must be
  finished before a campaign. Deferring setup blocks nothing; the banner says
  what finishing it does.
- A finding from Atheris, Jazzer or Jazzer.js has a location, a stack and an
  origin, read from the Python traceback, Java stack trace or Node.js stack
  trace the engine printed. Such a finding was queued as "Symbolization
  pending" with origin unknown, and the report table, SARIF and DefectDojo
  showed no place for it. The path is the one below the project; a Java frame
  is named by the matching source file the run retained. Findings already
  stored get the location at their next scan or triage; signatures do not
  change.
- A Go function in package `main` is no longer refused; the layout of the
  go.dev fuzzing tutorial can be fuzzed.
- Source coverage of a corpus that holds a crashing or hanging input was
  reported as 0%: the replay died before the profile was written. Each input
  group now writes its own profile, a crashing input is retried alone, and the
  replay sees the workspace read-only. A harness that owns its input loop
  (AFL++ persistent mode) says why it is not measured, before any approval is
  asked, and a report says why it has no source coverage. The replay stops
  starting input groups once 1,024 profiles exist.
- A Go fuzz test that fails by `t.Errorf` or `t.Fatalf` is a finding, signed by
  the test and the lines that reported. It was dropped as not a crash.
- Crash classification: CASR double-free, underflow, mismatch and
  control-flow classes get their own kinds instead of **Other**; a sanitizer
  finding without a CASR report is filed by the class the sanitizer named; a
  crash summary uses the sanitizer headline, without control bytes or sandbox
  run paths, capped in length; separate aborts are no longer merged when their
  frames are all libc's; a buffer underflow is filed as out of bounds in the
  direction it names, a read no longer as a write; a Go `fatal error:`
  (concurrent map writes, a deadlock) is a runtime fault signed by its stack,
  no longer merged with every other failure of the same fuzz test. A model
  report without a title is titled by the crash, on one line.
- Triage records a finding's confirmation replays also when its engine has no
  minimizer or minimization failed. A scan says how many of the collected
  inputs it replayed and names both limits, and finishes as limited when it
  stopped at the replay cap or CASR failed partway; the notice gives the cap
  of the pass that ran. CASR replays a persistent harness with the environment
  of a plain replay.
- A tracker issue or a DefectDojo push is refused for a harness defect or a
  crash held for usage review, and change comparison leaves both out. Issue
  titles and DefectDojo text no longer carry the project's host path, and an
  issue gets the same repro command as the report.
- A report for a Python, Java, JavaScript or Go target no longer speaks of
  sanitizer builds.
- Scheduler: removing a schedule cancels its in-flight run and skips the crash
  follow-up; a schedule whose project allocation is revoked or spent pauses;
  a pause or resume that cannot be saved is undone without replaying an
  occurrence that fired meanwhile; a slow executor no longer gets the same
  occurrence queued on every tick.
- An approval prompt can be answered while another dialog is open (the
  command palette, a path picker, the Runs harness diff). It was visible and
  could not be clicked, and the request was denied at its deadline. An answer
  that arrives for a request no longer waiting says so.
- A scheduled campaign's crash notice reaches the browser GUI as it reaches
  the desktop app. `GET /projects/auto-revert/all` lists only the overrides of
  approved projects.
- A campaign reports the most severe ending of any of its iterations, and a
  smoke run records its measured wall time, not its budget.
- Reverting to an earlier harness verifies the restored build before the
  backup is dropped and rolls back when the check fails.
- Concolic exploration sees the workspace read-only with one writable output
  directory, stops at the pass deadline, and collects solved inputs only as
  regular files of bounded size.
- Files the fuzzer writes are read without following links: the honggfuzz
  replay report and AFL++ statistics, which are now also opened that way.
- A physical-bench replay that expects a reply on an arbitration id outside
  the allowlist is refused before an approval is minted; the sidecar refuses
  `.` and `..` as an interface name.
- A host environment variable that is not UTF-8 no longer stops a sandbox
  helper with a panic.
- AI Assistant: the newest message is sent cut to the budget instead of
  dropped when it alone exceeds it; a step is read from a reply that has other
  braces before it; an agent can read the oversized tool result it was told
  to read from its spill file; a completion requirement on a read tool or a
  delegate call can be met.
- Harness lint: the exit, sleep and network rules match the free C or C++
  function, not a member call or another namespace's function; the Go
  inline-seed rule reads the fuzz test's own parameter; a `yield` in a
  docstring or a nested function no longer makes a Python target a generator.
- Discovery reads Java methods with a qualified return type and no longer
  takes `functional(` for a JavaScript `function`. Targets of equal score keep
  one order between refreshes. A libFuzzer `slow-unit-` file is an artifact,
  not a corpus input. Clang analysis keeps a source directory named `target`.
- Error text: a link failure names Build Doctor and the command; a shipped
  harness refused by a lint rule says so instead of "The compiler said";
  "Repairing" is announced only when a model can repair; the sanitizer and
  CmpLog errors keep their command-line advice after the remediation mark. A
  build without concolic enrichment warns that it ignores `[concolic]` bounds.
- `oxfuzz tui` keeps drawing and accepts `q` or Ctrl-C while it discovers
  targets.
- Desktop and browser GUI: the Runs harness diff opens as a dialog over the
  whole window; the sidebar keeps its navigation on screen with many recent
  projects and fades its bottom edge while rows wait below; side panels shrink
  with a narrow window; tooltips stay inside the window, also a narrow one,
  and the chat menus close on a press outside them; the first click in the
  report preview is no longer lost while its export menu is open; the mark
  that opens a harness diff in the trend chart is large enough to click; a
  flat coverage series is drawn mid-height with its edge counts; the Triage
  filters line up; the kernel VM count must be a whole number of at least 1;
  the Raw crash signals tile shows the finished run's count instead of
  Unknown; the Triage banner counts only the run a scan reads; an approval
  prompt closes when a reconnect shows it is gone; the campaign summary no
  longer shows an empty place for a target not chosen; status bar, header and
  sidebar strings are translated.

## 0.9.16 - 2026-12-15

### Added

- A finding states what the sanitizer measured: the access and its size, the
  memory object, and where it was allocated and freed, with the project's own
  source at each place and the input as a hexdump. The report, issue drafts and
  the Triage view show it.
- A reproduction bundle for a fault in the target carries `ADVISORY.md` and
  `ADVISORY.html`, for a maintainer who does not have oxfuzz.
- The tournament shows whether a candidate's smoke run entered the target, when
  function coverage is collected, and ranks one that never did last.

### Changed

- C and C++ harness drafts see how the project calls the target, its parameter
  types, and the functions that create and release them. Repairs and refinements
  now receive the same evidence as the draft.
- The AI verdict on a crash is judged from the fault, the harness, the target and
  its callers, names the precondition a harness breaks, is kept after a reload,
  and appears in the report as an opinion. A replay result overrides it.
- A reproduction bundle and an issue draft name the project, not its path on this
  computer.

### Fixed

- Triaging again when the run's sandbox image is gone no longer replaces a
  confirmed reproduction and its minimized input with zero of three replays.
- A crash input that replays without a fault is titled as such. It was titled
  with the program's own output.
- A finding CASR names `SourceAv` or `DestAv` can be confirmed by its replays and is
  stored as a segmentation fault. The sanitizer calls the same fault `SEGV`, so no
  replay could match it. Triage a saved run again to test its findings.
- A memory leak, and an abort or failed assertion under libFuzzer, can be confirmed
  by its replays. CASR and libFuzzer name both differently.
- A leak or an abort is no longer confirmed by a replay that leaks or aborts
  somewhere else in the project.
- An abort under libFuzzer that is triaged without CASR is listed as an abort. It was
  listed as a memory error.
- Separate aborts of one run, and separate Rust panics, are separate findings when
  triage runs without CASR's reports. They were merged into one. Triage a saved run
  again to list them; the saved finding keeps its report and reviews. The signature
  of an abort changes, so issue trackers, DefectDojo and SARIF consumers see it as a
  new result, and comparing two runs needs both triaged by this release.
- A Rust panic is located at the project's own line, not in Rust's standard library.
- Separate leaks in a project that allocates through its own wrapper are separate
  findings, with and without CASR. They were merged into one. The signature of a leak
  changes as that of an abort does.
- A leak that only the harness makes is attributed to the harness. The sanitizer's
  `malloc` was taken for the project's code.
- A sandbox run that Docker refuses, for example because its image was deleted,
  no longer blocks every later sandbox run in that data folder. Its ownership
  record was kept as unresolved. A record that is still unresolved names its file
  and says when it is safe to delete it.

## 0.9.15 - 2026-12-09

### Changed

- The desktop window has a floating sidebar, top bar, side panels and status
  bar with no lines joining them; the macOS window buttons sit inside the sidebar. No
  scrollbars are drawn; every area still scrolls.
- The header shows the active project before the page title, and recent
  projects that share a folder name show their parent folder.
- The status bar shows each engine's state by its dot alone; an unavailable
  engine has a hollow dot.
- When both Discover coverage panels have the same error or the same missing
  measurement, it is shown once.
- A Rust target without a configured model is refused with a message that says
  so. It was given a C template that could not build. With a model it is still
  offered by **Fuzz this project**.
- `oxfuzz regress` exits non-zero when a crash still reproduces.
- `oxfuzz corpus --op` accepts only the listed operations, and `--from` only
  with `import`. `oxfuzz tui` takes `--lang`.
- A corpus seed or grow reports how many entries it added and the new total.
  It reported the total as the number added.
- A run's source revision covers project directories named `src`, `out`,
  `fuzz`, `runs`, `corpus` or `target` below the project root, which the
  harness links. A run recorded earlier in such a project reads as built from
  changed source; start a new run before verifying a patch against it.
- LLM usage traces older than 90 days are removed when the application starts.
- A provider that answers 429 without `Retry-After` is frozen and the request
  goes to the next provider, instead of being retried in place.
- An engine that writes no statistics for 180 seconds after launch raises the
  stale-worker warning.
- A UDS scan whose worst case does not fit the time limit is refused before it
  starts.
- Automotive arbitration ids are plain decimal or `0x` hexadecimal. A virtual
  replay plan with a dangerous UDS service is refused before the sidecar
  starts, and a capture above 1 MiB is refused by the service.
- A scheduled campaign with a pinned target and no engine, or with an unknown
  language, is refused. It was accepted and could never run.
- The report lists held faults apart from findings and leaves harness defects
  out of the finding count. SARIF omits the region of a location whose line is
  unknown.
- A DefectDojo push with nothing but harness defects is refused instead of
  reported as sent, and host paths under the project are redacted.

### Fixed

- Generate mutations accepts the canonical transcript a capture analysis or
  scan retains, which the Automotive view asks for. It refused every such
  transcript with "value must be an object with string keys". Mutations start
  from the transcript's first request: for UDS, the request without its
  ISO-TP framing, so the service and subfunction fields are the right bytes.
- A UDS scan records each request as the single frame it sent, as it records
  replies. A replay of a scan transcript sent the requests without their
  framing, so an ECU ignored them and the replay failed waiting for a reply.
  A scan's payload budget now counts the framing byte of each probe.
- The responder script in the Stateful Lab, and other monospace boxes, no
  longer get the curly quotes and corrections the macOS desktop app
  substituted while typing, which made a typed script fail as invalid JSON.
- The Run view no longer shows a run card the app's database does not have.
  The window keeps each project's last run in its own storage, so a different
  app data directory, or a restored or deleted database, left an old run on
  screen. A card is dropped when the project's run history does not list it
  and the run cannot be looked up.
- A run stopped by the sandbox time limit was stored as failed and shown as
  done.
- Stop waited for a coverage capture before it returned.
- The run journal could lose an entry when the desktop app and `oxfuzz serve`
  wrote to it together, and recovery stopped at an entry without a run.
- A crash was replayed, minimized and confirmed with the harness the workspace
  holds now, not the one its run was built from.
- Bisection treated a kill at the memory limit as a good revision.
- Deleting a run removed its record before its evidence.
- A replay whose input had a short name, such as `a`, could lose its fault
  report and end inconclusive.
- A file deleted from the project stayed in the staged copy and was still
  compiled. Refine and smoke repair compiled against that stale copy.
- Patch to Proof: a sandbox failure counted as a reproduction and could end in
  Verified; a build that ran out of time rejected the patch; the patched binary
  was not checked again before each execution. These stages now end
  inconclusive.
- An issue-filing claim was kept after the tracker refused the issue, which
  blocked a second attempt.
- A fire of a disarmed schedule moved the target rotation on, and deleted
  campaign state came back.
- The desktop app exited without a message when another process owned the
  scheduler or start-up failed. It shows a dialog.
- REST routes addressed by id (campaign evidence, remediation, oracle
  violation, Semgrep status and cancel, crash-scan cancel) did not check that
  the id belongs to the project in the request.
- Browser mode dropped the Run view options and the harness build options.
- An approval prompt was lost when the event stream lagged or reconnected
  (`GET /chat/permission/pending` returns the open ones).
- A binary-only session did not say how it ended.
- Patch to Proof showed raw detail codes for most outcomes.
- Harness smoke testing, crash triage, minimization, Go failing-input replay,
  and evidence reads failed when `HF_WORKSPACE_DIR` resolved through a
  symlinked ancestor (such as `/tmp` on macOS).
- Concurrent first requests against an empty managed workspace could race on
  temporary `.oxfuzz-workspace.json` creation and return a non-empty workspace
  validation error.
- Honggfuzz triage left `stack_signature` and fault location empty when the
  crash report carried honggfuzz stack frames instead of sanitizer frames.
- `oxfuzz run` defaulted corpus seeding to C when `--lang` was omitted,
  skipping target lookup on Go, Python, Java, and JavaScript harnesses.
- Settings -> Providers displayed `Active` instead of `Enabled` when a
  provider's API key environment variable was unset, and Settings lacked a
  `<main>` landmark.
- A crash that faults in a function without debug info, such as an `fgets`
  linked into the harness, was recorded at a module offset (`harness+0x52f88`)
  in its title, signature, report, SARIF and DefectDojo location. It is now
  recorded at the first source line below it (`badcode1.c:15:8`). Scan the run
  again to update an existing finding.
- Triage "Replay stored crashes" under honggfuzz staged every input at one
  path. With Docker Desktop or OrbStack file sharing, a replay could read the
  previous crash's input for a few seconds after it was replaced, so a crash
  was reported from the wrong input or as inconclusive. Each replay now stages
  under its own directory.
- A regression replay of a plain signal (SIGSEGV) under honggfuzz was
  summarized as an empty `DESCRIPTION:`. It now names the signal.
- Triage "Replay stored crashes" reported every honggfuzz crash as no longer
  crashing: the replay ran one iteration, which honggfuzz spends on a 4-byte
  prefix of the input. It now runs enough iterations to reach the whole input.

### Removed

- REST `POST /chat/send` and `POST /remediation/draft`, which had no caller,
  and the `engine` parameter of `/harness/active-review`.

## 0.9.14 - 2026-12-02

### Added

- Run History checks the health of a campaign on demand, including whether a
  coverage plateau could be judged (`oxfuzz health --run`).
- Run History stops any active run: one from a campaign, a schedule or the
  command line as well as the window's own (`oxfuzz runs stop`).
- The automotive live capture takes a capture window in seconds
  (`oxfuzz automotive monitor --seconds`).
- **Fuzz this project** runs the fuzz harness a project already ships: a C/C++
  `LLVMFuzzerTestOneInput` or AFL++/honggfuzz loop, an Atheris script, a Jazzer
  `fuzzerTestOneInput` class or a Jazzer.js `fuzz` export. It is built and run
  unchanged: no model writes or repairs it. Such projects, every engine's own
  examples among them, were refused before. A fault in a C/C++ one is recorded
  as the project's, not as a harness defect.
- **Fuzz this project** picks the engine from the project's main language, and
  **Options** can choose the engine, C, C++ or Rust. A Go, Python, Java or
  JavaScript project was refused under the default engine.
- The Harness step shows the complete source of a revision that waits for
  approval, with the approval beside it. It showed ten lines, with the button
  far below. For a managed engine it also shows the project file that is run.
- Discover starts in the project's main language instead of always in C.
- A virtual UDS replay plan built from a capture sends its requests and expects
  their responses, instead of sending nothing. Frames that belong to no exchange
  are left out and counted.
- Virtual CAN operations can run against your own simulator
  (`oxfuzz automotive monitor|scan|replay --simulator`, and a panel in the
  Automotive view). Their bus is private and was always empty, so a monitor
  captured nothing and a scan found no ECU; both now refuse to run without a
  simulator instead. It runs unprivileged in the sandbox with no network.
  `examples/can_simulator` has one to start from.
- `oxfuzz automotive monitor --seconds` sets how long to listen.
- `oxfuzz binary --arg` (and an Arguments field in the desktop Binary view)
  passes command-line arguments to the binary under test; `@@` marks the
  input file. Session reports record them.
- The browser interface (`npm run dev:web` against `oxfuzz serve`) now
  reaches 30 more features through REST routes, among them campaigns, the CI
  gate, bisection, dictionaries, run detail, regression replay, Clang
  analysis and the read-only UDS scan. Features that only the desktop app can
  offer (native dialogs, the embedded DefectDojo view, hosting the REST
  server) say so instead of failing.
- `oxfuzz harness --promote-with-findings` approves a harness whose smoke run
  found a real bug, from the command line.
- The sandbox kit download carries the automotive sidecar recipe and
  `scripts/build-scapy-sidecar.sh`, so the automotive commands can be set up
  from an installed package. The built image is still not published; it
  installs Scapy (GPL-2.0) and python-can (LGPL-3.0).

### Changed

- Autotools builds delete leftover object files instead of running the
  project's own `make clean`, which some projects ship broken (libexif
  0.6.14); Make, CMake and Meson builds run two jobs in parallel.
- Reproduction bundles carry exactly the units and headers the harness build
  compiled and document that build, so they build and reproduce on a clean
  machine.
- Triage lists a bug found in several runs under its latest occurrence, and
  reopens there, so Compose Report, SARIF and DefectDojo stay available.

### Fixed

- The desktop app no longer aborts with a stack overflow when it opens a project
  with deeply nested code. Discovery walked each syntax tree recursively; on
  0.9.13 reopening such a project (c-ares, for one) killed the app about two
  seconds after it started.
- A model call that fails on one provider moves to the next one in the same
  call, as the README says. It did so only on the following call, so a command
  that makes one call failed when its first provider was down.
- A crash on the empty input is replayed on the harmless inputs too. libFuzzer
  runs the empty input first, so a harness that misuses its target was caught
  there, never held, and exported to SARIF as a finding.
- `oxfuzz coverage`, `attribution` and `unreached` measure C++ harnesses, which
  they reported as having no measurement, and say that Rust has none.
- Coverage attribution counts covered file-static and C++ functions. LLVM names
  them with a file prefix or mangled, so they read as untouched.
- A C++ harness drafted without `extern "C"` is repaired instead of being
  reported as a project that does not link.
- The README, website and guides say that a harness compiles in the sandbox
  without a prompt and that running it needs approval. They said compiling
  needed approval, which the policy has not required.
- The Linux packages ask for OpenSSL 3. On Fedora 45, which ships OpenSSL 4,
  the RPM installed and then failed to start.
- In the browser, Artifacts and Policy Audit ask for a project instead of
  showing a 400 error when none is open.
- An AFL++ run on a target with unstable behavior no longer fails with
  "exceeded its retained-evidence budget" and loses its results: AFL++ marks
  such inputs with a link, which is now accepted in that exact form and removed
  when the run ends.
- Kernel triage reads RCU stalls, soft and workqueue lockups, arm64 faults,
  UBSAN, lockdep and memory-leak reports. They were left out as "no kernel
  report".
- A finding in a shipped Atheris script, and a Java or JavaScript one whose
  exception message spans several lines, is signed by its stack frames. They had
  no signature, so they could not be deduplicated or replay-confirmed.
- A finding whose crash line has no source position no longer carries its run
  directory in the signature, which made each run report it as new.
- A signal fault reported by AddressSanitizer (SEGV, abort, FPE, illegal
  instruction, bus) can be replay-confirmed when the scan classified it without
  CASR, and its title leaves out the replay's registers.
- A fault inside a C or C++ harness the project ships can be replay-confirmed
  and minimized.
- Crash confirmation, control replay and bisection feed an AFL++ harness that
  reads standard input. They passed a file name only, so nothing reproduced and
  bisection called every commit good.
- An abort a generated harness calls itself is blamed on the harness; the libc
  frames above it were taken for the project's.
- A triage pass whose replays cannot run (Docker went away) keeps the earlier
  classification instead of replacing it with "no report describes it".
- The Run view asks for no harness before a target is chosen.
- A Go, Python, Java or JavaScript finding no longer says to rebuild with
  symbols; it says to read the stack trace.
- AFL++ no longer aborts on the empty corpus of a first one-click run, and a
  crash of an AFL++ harness that reads standard input is reproduced in triage.
- The browser interface reads the language, sanitizer, CmpLog and "start fresh"
  choices of **Fuzz this project**, which it dropped, and shows why a run failed.
- One project's preparation result no longer stays on screen for the next one.
- Jazzer custom hook classes in a project are loaded. A Jazzer.js target that its
  project starts with hooks or disabled bug detectors is refused by name, because
  its findings would not be the project's own.
- The edge set of an AFL++ run is measured in one sandboxed call. It took one
  container per corpus input, which held every AFL++ run open for up to ten
  minutes after its end and then gave up on any corpus of about a thousand.
- `corpus --op cprune` and seed survival replay their inputs in groups per
  container. One container per input ran out of the ten-minute budget on a
  corpus of about a thousand.
- AFL++ inputs killed by signal 9 are one out-of-memory finding. Those that
  replayed cleanly were each a finding named after a warning of the target.
- The peak speed of a multi-worker AFL++ run no longer includes workers still
  calibrating, which could report millions of executions per second.
- `oxfuzz run` refuses a missing harness, or one built for another engine,
  before it asks the model for seeds.
- The dangerous-service check reads the service of a segmented or CAN FD UDS
  request; before, its length header was taken for the service, so a denied one
  could be replayed on the bench inside a first frame.
- The Stateful Lab works in the browser interface, where every request failed.
  It no longer reports a reset verdict when no reset was made;
  you choose the operations before and after one. Its plans name operations
  that exist, and a plan naming any other is refused.
- Automotive capture import: GVRET CSV with a `Dir` column kept no payload;
  Vector ASC relative timestamps and remote frames without a length were
  misread; a capture read in the wrong format returned nothing, so a
  comparison of two such captures reported no differences. Each is fixed, and
  CAN FD frames left out of a Vector ASC import are counted.
- DBC databases written by Vector tools load. The standard `NS_` section,
  multi-line comments, environment-variable value tables, `degree` units in
  Windows text and `m<N>M` multiplexing were each refused, and float signals
  decoded as integers.
- candump and CRTD imports refuse ids that do not fit their frame format.
- Automotive PCAP analysis decodes frames. Every packet was kept as undecoded
  bytes with no arbitration id and labelled with the requested protocol, even
  a capture of another bus, which is now refused. UDS captures yield protocol
  states, so state promotion, the Stateful Lab and the report's state section
  have evidence to work on; no operation had ever produced one. Rebuild the
  sidecar image (`scripts/build-scapy-sidecar.sh`) to get this.
- A running `oxfuzz serve` or desktop app now owns the schedules file. A
  second server or app on the same data refuses to start instead of sharing
  it. `oxfuzz schedule create`, `delete`, `enable`, `disable` and
  `recovery acknowledge` refuse while one runs and say to make the change
  there (the server's `/schedule` routes or the desktop schedule view) or
  stop it first; previously the CLI wrote the file behind the server, which
  never saw the change and failed every later schedule change until
  restarted. With nothing running they edit the file as before, without
  starting campaigns.
- `oxfuzz schedule list`, `history` and `recovery list` only read: they no
  longer start a scheduler that could fire due campaigns or move their
  last-fire times. A schedule that has never run lists as `last=never`, with
  its next fire time.
- libFuzzer campaigns record their total execution count; the fork-mode
  peak rate is no longer overstated.
- SARIF export and crash alerts refuse a latest run whose crashing inputs
  are not triaged yet, instead of reporting it clean.
- A compiler definition naming a standard system path (such as
  `-DLOCALEDIR="/usr/local/share/locale"`) reaches the harness build.
- The model-free C harness template releases the object a constructor-style
  target returns, so smoke runs no longer stop on a false leak.
- honggfuzz runs with AddressSanitizer keep honggfuzz's sanitizer defaults
  and cap memory per worker; out-of-memory kills are classified as such.
- An automotive capture that is not PCAP gets a clear error from the
  sidecar instead of "failed unexpectedly".
- Opening the Discover or Corpus view no longer creates empty workspace
  folders for targets that have no harness.
- The REST API redacts host paths in ranked discovery and regression replay
  responses.
- Build Doctor's Make step passes `-j2`. A project that picks its own job
  count from `nproc` (lz4) counted every host CPU, and its compile wrappers
  exhausted the sandbox's process limit and hung.
- On macOS, a build marker is recorded under its own spelling (`Makefile`,
  not `makefile`).
- Harness build context comes from the library's own compiles: test,
  example and benchmark programs no longer add their settings or their
  units, and a macro defined with different values is left out (Meson
  projects such as inih).
- A C harness links a project whose C++ units carry their own `-std=`: those
  units compile on their own with that standard, and a C++ harness compiles
  the project's C units as C.
- The model-free C template passes a NUL-terminated copy of the input to a C
  string with no length, stubs callback parameters, and gives each output
  buffer real storage and its own capacity (lz4's `LZ4_decompress_safe` no
  longer reports false overflows). Attribute macros defined in the source
  file no longer reach its forward declaration.
- A libFuzzer `oom-` input is replayed under a 1 GiB per-allocation limit,
  so triage reports the allocation and its stack (libpng 1.6.44 allocates a
  `tEXt` chunk's declared length whole) instead of "Other crash detected";
  an input that still shows nothing is reported as out of memory.
- C and C++ harness drafts bound allocations the input sizes (libpng's
  `png_set_user_limits`) and declare locals read after `longjmp` `volatile`.
  The libpng harness drafted under these rules runs at about 13,700 exec/s,
  up from about 500.
- The syzkaller guide says an emulated kernel campaign needs an idle host
  that stays awake (`caffeinate` on macOS).
- Triage of an AFL++ run that saved no crash input no longer starts CASR
  and warns "No crashes found", and the expected empty-input gap of the
  AFL++ behavioral probe is no longer logged as a warning.
- Go, Python, Java and JavaScript fuzzing work on real libraries
  (BurntSushi/toml, tomli, JSON-java, js-yaml 4.1.0) end to end:
  - Jazzer runs start: the run seed is passed as the 32-bit value libFuzzer
    already used (Jazzer refused a wider one, and every Jazzer smoke run
    failed); the full seed stays recorded.
  - The Python, Java and JavaScript templates let a target reject an input
    the way its API does (tomli's `TOMLDecodeError`, a Java `throws`
    clause, js-yaml's `YAMLException`) instead of reporting the first
    invalid input as a crash; a Java method with a checked exception now
    compiles.
  - The Go template accepts an `any` decode destination
    (`Decode(data string, v any)`, the shape of `json.Unmarshal`).
  - A JavaScript function with no JSDoc takes the input as a string in its
    first parameter instead of being refused.
  - Go runs record their total execution count.
  - `oxfuzz harness --help` names every harness engine.
  - `oxfuzz coverage` (and the Coverage panel) says that source coverage
    is measured for C, C++ and Rust harnesses instead of advising clang
    for a Go, Python, Java or JavaScript one, and `corpus --op minimize`
    says the engine has no merge pass and points to `--op prune`.
  - Every `--lang` help lists `java` and `javascript`.
  - `oxfuzz doctor`, the Dashboard and the About tab report whether the
    sandbox image can run Go native fuzzing, Atheris, Jazzer and
    Jazzer.js, and one of those engines alone makes the setup ready.
- `oxfuzz fuzz --ai off` no longer reports drafting "with the model" or an
  auto-repair budget it cannot use.
- In the desktop and browser app, a Go, Python, Java or JavaScript target
  runs under its own engine in the Run step (it ran under the stored
  libFuzzer selection and reported the harness binary missing); the setup
  wizard and the status bar list those engines; the Discover panels say
  coverage is measured for C, C++ and Rust only; and "Refine for coverage"
  is unavailable for a fixed-template harness, which the service now also
  refuses before calling a model.
- "Fuzz this project" and `oxfuzz fuzz` pick the best target a fixed
  template can build for Go, Python, Java or JavaScript (JSON-java's top
  candidate `XML.stringToValue(String, XMLXsiTypeConverter<?>)` failed the
  whole flow), the Java template also lets pass the exceptions a method's
  Javadoc `@throws` documents (JSON-java's `Cookie.toJSONObject` and its
  `JSONException`), and the drafting step no longer claims a model.
- Discovery ranks a project's own data entry points first: candidates in
  test, example, demo, benchmark or support directories, and functions
  whose first input is a path or a file system, score lower. One-click
  fuzzing now picks js-yaml's `loadAll` (930 edges) instead of a browser
  demo's `decode`, and toml's `Unmarshal` (737 edges) instead of
  `DecodeFile` (7 edges).
- `oxfuzz arm` (and the desktop remote-arm panel) report a refused token
  as such and name `HF_WEB_TOKEN`, instead of "internal: ... returned 401
  Unauthorized".
- The model-free C template gives a second output length (lz4's
  `targetOutputSize, dstCapacity`) the output buffer's capacity instead of
  the input size; `LZ4_decompress_safe_partial` reaches 1,140 edges in 30
  seconds instead of 183.
- An issue drafted or filed for a crash no longer carries host paths: the
  no-model report names the input file and points to `oxfuzz repro`, any
  path a drafted report quotes is reduced to the file name, and the body
  gains the drafted stack and a "Reproduce" command. `oxfuzz issue --draft`
  says when no repository is configured for a prefilled URL.
- The Python template iterates a generator target (PyYAML's `yaml.parse`
  ran none of its body and smoke found no coverage; it now reaches 820
  edges in 30 seconds), and treats the error classes a module imports, by
  name or through `from .x import *`, as its rejections (PyYAML's
  `YAMLError`).
- A Java, Go, JavaScript or Python project whose own sources do not build
  offline is told to carry its dependencies (jars under lib/ or libs/,
  `go mod vendor`/`tidy`, node_modules, vendor/python) instead of being
  sent to Build Doctor for config.h; a Go module without go.sum entries is
  reported as such instead of as a harness failure.
- `corpus --op minimize` on an AFL++ harness points to `--op afl-cmin` (and
  `cprune`) instead of telling the user to build a libFuzzer harness.

## 0.9.13 - 2026-11-27

### Fixed

- Minimizing a binary-only finding whose input is a message sequence no
  longer keeps empty messages or spare `FF FE FD FC` separators. afl-tmin
  removes bytes on a fixed grid and cannot always drop a 4-byte separator
  whole, so after it runs, oxfuzz drops empty messages and then tries removing
  whole messages, keeping each step only when a replay in the sandbox shows the
  same crash (at most 12 extra replays). The stateful TCP live test that kept
  9 or 13 extra bytes in two of three 0.9.12 qualification runs now passes
  every time.

## 0.9.12 - 2026-11-26

### Added

- Binary-only fuzzing in the desktop app: the Binary view reads the ELF
  without running it (architecture, linking, imports) and suggests an input
  mode with its reasons; the model can draft seeds from the binary's strings
  and imports and refine the dictionary taken from them, and nothing it
  proposes is used until you choose it. A running session shows live progress
  (stage, executions, speed, edges, crashes, hangs, stability) and can be
  stopped, keeping and replaying what it found. Earlier sessions are listed
  with Open and Continue, and the Triage view lists binary sessions and their
  findings, read from the session reports.
- Binary findings can be explained by the model: likely bug class, severity
  guidance and next steps, from the replay, the input, and the disassembly
  around the fault and its first caller. The disassembly comes from GNU
  objdump in the sandbox, is kept with the session, and is shown with the
  note. Every binary-fuzzing prompt is retained before it is sent
  (migration 0056, `binary_llm_drafts`).
- `oxfuzz binary --compcov` splits multi-byte comparisons in the emulator
  (`AFL_COMPCOV_LEVEL=2`, on by default in the desktop form). In sandbox image
  0.2.4 it found a crash behind a 32-bit constant that the plain run missed,
  at about 2% lower speed. It does not split `memcmp` or `strcmp`.
- `oxfuzz binary --persistent <entry>` runs AFL++ QEMU persistent mode for
  file-input sessions: a function name such as `main` or a module offset,
  `--persistent-iterations` (default 1000) and `--restore-memory`. On a small
  file reader it ran 5,953 instead of 1,024 executions per second at 100%
  stability. Replay and minimization still use a fresh process, and the report
  records the entry and AFL++'s stability.
- `oxfuzz binary --dict <file>` passes a dictionary, and `--continue-from
  <session-id>` seeds a session from an earlier session of the same binary.
- The in-app Help has a Binary-only Fuzzing section, in English and Chinese.

### Changed

- The desktop app has a refreshed visual design: colour tokens, buttons,
  inputs and native selects, icons, the sidebar, and binary findings shown as
  cards.

## 0.9.11 - 2026-11-25

### Added

- Kernel campaigns: two 30-minute syzkaller campaigns with KVM are recorded on
  hosted Linux x86_64 runners
  ([record](docs/acceptance/kernel-kvm-2026-11-24.md)), and the manual
  `Kernel campaign with KVM` workflow repeats it. The sandbox now accepts
  `/dev/kvm` as its only passthrough device, and only when the host has it as a
  character device; any other device request is refused before Docker runs.

### Changed

- Sandbox image 0.2.4, which 0.9.11 expects (0.9.10 used 0.2.3). It is the
  first image published for download, for linux/amd64 and linux/arm64, at
  `ghcr.io/henrycooper86/oxfuzz-fuzz-sandbox:0.2.4`. The toolchains are the
  same as 0.2.3. The image now carries its third-party
  licence notices, the GPL and LGPL texts and a list of the installed Ubuntu
  packages (`packages.tsv`) under `/usr/share/doc/oxfuzz-sandbox/`, plus OCI
  labels for source, description and licences. `ubuntu-snapshot.txt` there
  records the UTC time of the build's first `apt-get update`; the Ubuntu
  source packages for the listed versions are at
  `https://snapshot.ubuntu.com/ubuntu/<timestamp>/`. Ubuntu binaries are still
  not version-pinned, so image builds are not binary-reproducible. Run `./scripts/build-sandbox.sh` or
  `./scripts/pull-sandbox.sh` after upgrading.

### Removed

- Windows installers are no longer built or published, and the website and
  release notes no longer offer them. Windows is unsupported for now. CI no
  longer runs a Windows job, and the manual Windows qualification workflow is
  removed. The Windows source paths and the qualification guide stay, so
  support can come back; expect fixes when it does, because nothing compiles
  or tests that code any more.

### Fixed

- Kernel campaigns: crashes are now counted. The bundled syz-manager reports
  each crash on its own `VM <n>: crash:` line and its status line has no crash
  counter, so the live counter and the campaign summary always showed 0.
  Suppressed crashes and repeated `crash(tail)` lines are not counted.
- `./scripts/build-sandbox.sh` and `./scripts/test-semgrep-sandbox.sh` now work
  for a normal user on native Linux Docker. The verification container could
  not write its output there, because its root user has no capabilities and the
  output directory belonged to the invoking user. Docker Desktop and OrbStack
  hid this by mapping ownership.
- Kernel campaigns on a Linux host with native Docker, with oxfuzz running as
  a regular user: syz-manager could not read its staged configuration
  (`permission denied`), so no campaign started.
  The staged files are now readable by the container while the staging
  directory stays private to your user, and campaign output is left removable
  by your user.

- Harness generation: a C or C++ draft that passes the raw fuzz input to a
  C-string API is now sent back for repair before it is built. The input has no
  NUL terminator, so such a harness read past its buffer and reported its own bug
  as a crash in the target. The draft prompt now says how to pass a terminated
  copy, and names the standard headers first drafts kept omitting.

## 0.9.10 - 2026-11-23

### Added

- Triage: an AFL++ or libFuzzer crash in target code is replayed on benign
  control inputs. A fault that every control reproduces is queued as an
  input-independent fault for a harness usage review, because a harness that
  misuses an API also faults in target frames. These faults stay in the triage
  queue and report but are held out of SARIF and DefectDojo until you repair the
  harness or record a review (`oxfuzz triage --accept-usage <id>`, or the Triage
  view).

- Triage: a finding that points at the harness can produce a repair proposal
  (`oxfuzz triage --repair-harness <id>`, or the Triage view). The model's fix
  compiles beside the active harness and replaces nothing until you adopt it,
  review it, smoke-test it, and promote it. A repair that drops the target call
  or carries its own copy of the target is refused.

### Fixed

- Dependencies: update `cookie` to 0.18.3 for RUSTSEC-2026-0594.
- Triage: releasing a held finding from the desktop app or the web interface
  was refused by the approval gate.
- The Windows `oxfuzz` binary now has the same 8 MiB main-thread stack as Linux
  and macOS. A debug build of `oxfuzz fuzz` could overflow the default 1 MiB.
- Triage: without CASR, a crash's origin now comes from its symbolized replay
  log. It previously stayed unknown unless the engine had written a report.
- Triage: a finding classified by CASR can now be recorded as minimized. The
  native minimizer ran and both inputs were replayed, but the confirmation had
  no reference log to compare against, so `minimized` never became true. The
  sanitizer output in the finding's own CASR report is now that reference, and
  it must name the report's crash line and failure class.
- Triage: a honggfuzz finding keeps the engine's classification when its
  replay exits cleanly, and a crash file named after a signal is no longer
  read as a fault. honggfuzz reports are summarized by their description.
- `oxfuzz regress` replays a honggfuzz input through honggfuzz, so a short
  over-read that the standalone driver cannot expose is still reported as
  crashing.
- `oxfuzz regress` and the desktop regression replay label a clean replay
  `NO CRASH ON REPLAY` instead of `fixed`: a replay cannot show that a bug was
  fixed.
- A finding waiting for minimization now says which operation minimizes it.
- Assistant replies containing quotation marks are no longer cut short.
- The dashboard finds a project given by a relative or non-canonical path.
- A smoke run no longer warns about a missing coverage mount point.
- Issue drafts name the project and input without host paths.
- `oxfuzz harness` no longer suggests a promotion that will refuse after a
  smoke run that found a crash, and `oxfuzz work-order qualify` says when a
  completed smoke stage has a failing verdict.
- `oxfuzz model-budget` says why there is nothing to report.
- Desktop app: provider usage without a known price reads "Not priced", the
  report preview closes on Escape, and the open finding refreshes after a
  scan or a full triage.

## 0.9.9 - 2026-11-23

### Added

- Desktop app: the operations that were command-line only are now in the
  app. A Binary page fuzzes a program without its source and drafts or files
  its findings. The Harness page takes the sanitizer, CmpLog, persistent
  mode, repair attempts, refine, adopting a stored revision and grammar
  mutators. The Run page takes per-run seed, CPUs, timeout, resume, sanitizer,
  CmpLog and model policy, a dictionary per target, campaigns, the CI gate and
  the engine preflight. Triage has bisection, the regression replay and the
  model policy; Corpus has afl-cmin, dead-seed regeneration, crash absorption,
  concolic enrichment and line coverage with lcov and HTML export; Discover
  lists unreached entry points and coverage attribution; Runs has the trust
  report, edge-set capture and the edge-set diff. Settings has webhook
  alerts and thawing a frozen provider. Discover also takes the ranking
  model policy and, in a build with Clang analysis, runs it; Runs filters to
  active runs or the newest N and shows a run's full record; a work order
  packet saves to a chosen file; Automation can authorize or withdraw
  scheduled runs on another server, and start or stop the REST server on
  this computer with a token generated for each start.
- Desktop app: Go, Python, Java and JavaScript targets can be harnessed and
  run once their engine is enabled in Settings; they no longer stop at
  discovery.

## 0.9.8 - 2026-11-22

### Added

- Sanitizers: MemorySanitizer and ThreadSanitizer builds, beside
  AddressSanitizer and UndefinedBehaviorSanitizer.
- Inputs: a user dictionary per target, and a grammar mutator.
- Languages, from the command line: Go (native fuzzing), Python (Atheris),
  Java (Jazzer) and JavaScript (Jazzer.js). The desktop app stops at
  discovery for these.
- `oxfuzz binary`: fuzz a program without its source in AFL++ QEMU mode,
  reading a file, a TCP or UDP socket (`--socket`) or a sequence of messages
  (`--messages`); `binary-issue` files a finding from such a session.
- `oxfuzz kernel`: a syzkaller campaign from the command line. Validated
  under emulation only (`docs/acceptance/kernel-emulated-2026-11-22.md`).
- `oxfuzz bisect`: find the commit that introduced a crash.
- `oxfuzz issue` with Jira, and webhook alerts for new findings.
- Coverage: lcov and HTML line reports.
- Builds: typed parameters, vendored dependencies in every supported
  language, and Bazel build profiles that run offline from a `bazel vendor`
  directory. Builds still never download anything.
- Sandbox image 0.2.3 with the toolchains above. It is built locally by
  `scripts/build-sandbox.sh` and is not published.
- Windows: `docs/guides/WINDOWS_QUALIFICATION.md` is the procedure for
  qualifying a Windows host, and `scripts/check-windows-target.sh`
  type-checks the workspace for Windows. One partial run on a hosted Windows
  Server 2025 runner is recorded in
  `docs/acceptance/windows-host-2026-11-22.md`; no Windows campaign claim is
  made.

### Fixed

- AFL++ refused to start on a host whose kernel pipes core dumps to a
  program (WSL 2, and Linux hosts with a crash collector), which a container
  cannot change. AFL++ runs now set
  `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1` unless the run sets it itself.
- Binary-only sessions found no crash files on a Windows host: a file the
  fuzzer names with colons is listed there with U+F03A in place of each
  colon.
- The sandbox image builds from a Windows checkout (line endings of copied
  files, Git Bash path conversion, and a report check that used POSIX-only
  file flags).
- `url` is updated to 2.5.9 for RUSTSEC-2026-0592 (stack overflow in
  `Url::origin()` on nested `blob:` URLs).

- Triage: a second crash scan of the same run waits for the first instead of
  running beside it. It reported "Waiting for workspace" but went on to
  rewrite the run's CASR input and output directories while the first scan's
  CASR was reading them; stopping it while it waits no longer reaches the
  running scan.

## 0.9.7 - 2026-11-19

### Fixed

- Run figures, checked against each engine's own statistics files: a
  honggfuzz run reported 1024 crashes (the ingest file cap) where honggfuzz
  saved 2972 files; it now reports honggfuzz's saved-crash counter. honggfuzz
  also saved one bug thousands of times, because the sandbox silently keeps
  ASLR on and honggfuzz named crashes by PC; it now runs with
  `--linux_keep_aslr` and names them by stack hash (460 files of one bug became
  1 in a sandbox check). AFL++ startup lines (`exec speed = 999 us`, queue
  names with `execs:N`) no longer appear as executions per second.
- A run whose rate was never measured (libFuzzer crashing inside its first
  second) shows "not measured" instead of 0 exec/s, and syzkaller's cumulative
  execution count no longer sits in the executions-per-second column.
  Migration 0053 adds `runs.execs_total`, moves syzkaller counts into it, and
  clears zero rates of runs that covered edges or crashed.
- One bug is one finding: a crash whose replay was not symbolized
  (`harness+0x111dfc`) is matched to the symbolized report of the same
  faulting addresses, and unsymbolized signatures no longer differ by run
  directory.
- Smoke runs store the coverage and execution total the engine wrote
  (a honggfuzz smoke reported 13 edges and 197,178 executions and was stored
  as 0 edges); runs stored earlier are repaired from the retained AFL++ and
  honggfuzz statistics files the first time history or a report reads them.
  Coverage an engine never reported is stored as unknown, not 0.
- A run's stored peak executions per second is the highest rate it showed
  live; AFL++ and honggfuzz runs stored their whole-run average under that
  label (a campaign that peaked at 6,005/s was recorded as 2,953). The Run
  view shows a finished run's measured peak instead of "Unknown", and a
  selected smoke run no longer shows a "not a campaign" health error.
- Triage groups findings by a service-derived bug key, so an overflow whose
  replays were not symbolized in some runs is one group ("Seen 5 times in
  3 runs") instead of three entries.
- Dashboard: Crash Handoff and the crash total list each bug of a target once
  (one utf8.c:31 overflow was listed five times, once per run that hit it),
  and Recent Runs reads "N crashing inputs" rather than "N crashes".
- A report whose latest run retained crashing inputs that were never triaged
  says so and recommends triaging them first, instead of calling earlier
  findings not re-observed or the campaign clean.
- A target's report no longer says "No crashes were found" when its latest
  run failed or did not re-observe a bug an earlier run confirmed: those
  findings are listed under "Findings from earlier runs".
- CWE mapping: `stack-overflow` (stack exhaustion) is CWE-674, not CWE-121;
  `use-after-poison`, `bad-free`, `alloc-dealloc-mismatch`,
  `stack-use-after-return`, `FPE`, `allocation-size-too-big`, and
  `out-of-memory` map to their own weaknesses instead of CWE-787. A
  memory-safety finding CASR rates not exploitable scores 5.0 (Medium), not
  3.5.

- The CLI and REST server open the same per-user database as the desktop app
  (`data/oxfuzz.db` in the application directory) instead of `data/oxfuzz.db`
  relative to the working directory. A database per directory shared one set
  of workspaces, and a run from the source tree replaced the desktop app's
  active-harness pointer ("active harness record is missing"). Set
  `HF_DB_PATH` to the old file's absolute path to read a database created
  that way.

### Added

- Total executions for every engine in the Run view, run history, run
  comparison, CLI (`oxfuzz runs show`, `oxfuzz run` summary), and reports.
- Reports: the Run section states total executions, peak executions per
  second, edges, crashing inputs retained, and unique findings; each finding
  carries its CWE, a severity rating (Critical/High/Medium/Low with the score),
  impact, remediation steps, and a verification step, without needing a model;
  a prioritized Recommendations section covers fix order, verification,
  coverage gaps, campaign length, sanitizer breadth, throughput, and seeds.
  Engine and status read as product names (AFL++, Completed). A composed
  report ends with one footer.

### Changed

- Discover: `static` and other internal helper functions now count toward
  what a target reaches, so an entry point that calls them is no longer
  ranked as a leaf. A C or C++ function that takes only scalars is scored as
  structured input rather than a raw byte buffer, and decoders,
  deserializers, unpackers, and tokenizers are classified as parsers.
  Scan scores of existing projects change on the next scan.
- Discover, from scanning real bzip2 and zstd: a function defined as
  `MACRO(name) (params)` is named `name` rather than the macro; helpers whose
  `static` or `inline` is spelled through a macro, and C functions defined
  in headers, are no longer candidates; a pointer to the project's own state
  is not treated as a byte buffer; a buffer with its length, deep reach, and
  a declaration in a public header raise a target; and the weights no longer
  saturate, so a library's entry points lead the list instead of tying with
  internal decoders.
- Discover, from scanning real libxml2 and SQLite: internal functions marked
  through a macro ending in `PRIVATE`, `INTERNAL`, or `LOCAL` (and zlib's
  `local`) are no longer candidates, and comments inside a parameter list no
  longer hide a buffer's length or pass for a type. SQLite went from 1640
  candidates to its 422 public functions.
- Harness, from building real libxml2: with a compile database, the harness
  links only the units the project's own build compiles, instead of every
  source file in the tree. A build that fails in the project's own code
  stops at once and says to configure the project build (Build Doctor),
  instead of spending model repairs on an error no harness edit can fix.
- Harness: a project that ships several programs with `main` (bzip2 has
  three) now links. Their objects go into one archive, so globals they share
  by name no longer collide.
- Harness: a project that keeps headers under a directory such as `include/`
  and has no compile database now builds without a Build Doctor profile. The
  include directories are inferred from the project's own `#include` lines,
  and the draft is told which header declares the target and how to include
  it. The draft prompt also rules out guessed headers, guessed macros,
  rewritten input, and uninitialized output structures.
- Harness (Rust): the draft is told the crate name the harness links, taken
  from `Cargo.toml`. First drafts named the crate after the project folder
  and failed to compile.
- `oxfuzz fuzz`: when the smoke test already finds a crash, the command
  triages it and prints the finding and the next steps, exiting 0, instead of
  ending on "Error: validation error". It still promotes nothing and runs no
  campaign in that case.
- AI Assistant: when a harness's smoke test finds a crash, the assistant
  triages it and reports it instead of drafting another harness. It used to
  refine and re-smoke in a loop, asking for the same approval each time.
- AI Assistant: its project status states when a harness was approved with
  known findings and that it should be triaged, not refined or re-qualified.
- AI Assistant (browser mode): a running turn shows its tool calls and
  results as they happen, as the desktop app does.

### Added

- `HF_APP_DIR` relocates application state (run journal, schedules, locks,
  transcripts, knowledge index, default workspaces), which `HF_DATA_DIR`
  never moved.

### Fixed

- Dashboard: Top Targets labels its figure as the scan score.
- Run (browser mode): a libFuzzer run that exited at its first crash says
  so, as the desktop app already did.
- Fuzz this project: a run it starts now completes the Run stage.
- Fuzz this project: a smoke test that finds a crash is reported as a finding
  to review, with the known-findings approval, instead of "Could not prepare
  the project".
- Fuzzing Workflow and Progress: an approved harness completes the Harness
  stage. It stayed "Next: Generate Harness" after a one-click preparation or
  a known-findings approval.
- Dashboard: a compiled revision that a later build replaced is no longer
  counted as awaiting human approval; Recent Runs shows a run's crashes
  before they are triaged, as Run History does; an approval with known
  findings is named as such instead of "Ready for scheduled runs".
- Run History: the trend tiles say Unknown when the latest run measured no
  value, instead of 0 or an older run's number.
- Triage: an empty queue beside unscanned crash artifacts offers the scan;
  Push to DefectDojo is hidden when DefectDojo is not configured.
- Triage: scanning a crash a second time under a different classification
  (plain replay where an earlier scan used CASR) no longer adds a second
  finding for the same crash file; the CASR classification is kept. A second
  scan cannot be started while one is running.
- Diagnostics: usage of a model with no configured price reads "Not priced"
  instead of $0.

## 0.9.6 - 2026-11-13

### Fixed

- Dashboard: an approval that a later one replaced as the target's active
  harness is labelled "Superseded by a later approval" instead of "Ready for
  scheduled runs".
- Run History: a run that never measured a rate shows no rate instead of 0
  executions per second.

## 0.9.5 - 2026-11-12

### Removed

- 47 unused Settings translation entries left over from removed Engines,
  Guardrails and Runtime panels.
- `ToolRegistryImpl::get_definition`, which nothing called.

### Fixed

- Triage: a run that retained more than 128 crashing inputs is replayed as
  an even sample of 128 taken across the whole run, so CASR finishes inside
  its time budget and clusters the result. Before, a honggfuzz crash flood
  was cut off after the first few hundred inputs in directory order, ended
  as "Scan failed", and never clustered. The scan states that it did not
  cover every retained input, and the rest stay in the run's output.
- Automotive: virtual-CAN operations can create their interface. The
  sidecar image runs as an unprivileged user, for which Docker's added
  capabilities are not effective, so `vcan0` creation always failed. The
  virtual-CAN profile now runs as the container's root with every capability
  dropped except the two it is granted, no network, and
  `no-new-privileges`. Offline analysis keeps the unprivileged user.
- AI Assistant: asked what has been done or found in a project, it answers
  from oxfuzz's retained targets, harnesses, runs and findings through a new
  read-only `ProjectStatus` tool. Before, it could only read the project
  folder and reported that nothing had been run.
- Desktop: composing a report, loading a target's covered functions, and
  exploring coverage blockers ask for approval in the approval dialog before
  measuring coverage, which compiles and executes the harness. Before, the
  measurement was declined without a prompt and the Policy Audit recorded two
  `denied_by_operator` rows per report. A report now requests one decision.
- The approval dialog is titled "oxfuzz needs your approval"; it said "The
  agent is asking for approval" for requests no agent made.
- libFuzzer runs: a run that ends at its first crash says so, in the Run view
  and in Run History, and no longer shows 0 execs/sec. libFuzzer prints `exec/s: 0` for the first second of
  every run; that sample is treated as unmeasured. Harness evidence omits an
  unmeasured smoke rate instead of printing `(0 exec/s)`.
- Triage: a crash scan cut off by CASR's time budget no longer records every
  processed input as its own finding. CASR clusters at the end of its run,
  so an interrupted scan left its reports unclustered; they now collapse by
  stack signature (one honggfuzz overflow produced 317 findings).
- Scheduled campaigns: when CASR runs out of its time budget, the campaign
  keeps the findings CASR completed, as the interactive scan does. Before,
  the campaign failed with "CASR triage was force-stopped: TimedOut" and
  discarded them.
- Triage: a finding keeps its identity when a later scan of the same run
  picks a different input to represent it. Before, the re-scan stored a
  second finding for the same bug or retired the one that was open.
- Triage: reopening the view after a remembered finding was retired shows a
  retained finding (or none) instead of "finding ... is unavailable or was
  deleted".
- Automotive: a live capture that sees no traffic reports "No frames on
  vcan0" with an explanation, instead of "Live capture failed: validation
  error".
- Triage: the finding list and the detail pane share the width, and long
  stack-trace tokens wrap inside their box. The list could not shrink, so it
  left the detail pane a narrow strip with build ids running past its edge.
- Triage: a long crash file name no longer pushes the finding detail pane
  past the right edge of the window.
- Automation: a campaign offers and rotates through only the approval that
  is a target's active harness. A target approved under several engines in
  turn counted as several targets, and the campaign could pick a superseded
  one and fail with "active harness uses honggfuzz rather than afl++".
- Automotive: a virtual-CAN live capture is no longer rejected with "value
  must be a non-empty array". The sidecar required non-empty send allowlists
  for an operation that sends nothing; they may now be empty on virtual CAN
  (a physical bench still must name its scope). Rebuild the sidecar image
  with `scripts/build-scapy-sidecar.sh`.
- Run History: runs whose closeout has not finished are listed under
  "Closeout pending" instead of "Unprocessed".
- Settings > About: Go and Python are marked discovery-only.
- `scripts/setup-defectdojo.sh` refuses a DefectDojo database migrated by a
  newer release than the pinned one, naming the remedy and its data loss.
  Before, the stack started and the login page failed on a missing column.
- Dependencies: `rustix` 1.1.4 -> 1.1.6 (RUSTSEC-2026-0486).
- Browser mode: workflow buttons that need approval (Smoke Test, Approve for
  Campaigns, Run, crash scan and triage, corpus engine operations, issue and
  DefectDojo publication) work on a server started with `HF_WEB_TOKEN`. The
  authenticated request approves that one operation, as the desktop click
  does. Before, they were always denied unless `HF_AUTO_APPROVE` was set. An
  open-access server (`HF_WEB_TOKEN_OPTIONAL`) is unchanged.
- Browser mode: Corpus and Artifacts show each file's name instead of
  `<redacted-path>`, and Run History no longer reports "Could not check which
  runs need attention" for every project.
- Browser mode: the Run page shows live coverage and exec-rate tiles, the
  coverage curve and the run summary. The web API redacted each run's project
  root, so the page never matched a run to the open project and stayed blank.
  A project root inside the approved web roots is now returned to the request
  that asked for it; every other host path is still redacted.
- Fuzz this project: the harness review shows the revision that was just built
  and smoke-tested, including when the smoke test stops on a crash, instead of
  an older unbuilt draft. "Approve with Known Findings" is reachable without
  reloading.
- Run stat tiles show a fast whole-run mean exec rate as a whole number; slow
  rates keep one decimal place.
- AFL++ smoke evidence reports the rate AFL++ measured (`fuzzer_stats`), as
  campaigns do. It used to scrape console text and could record a meaningless
  number such as "999 exec/s" for a run at 268,000.
- A C harness draft that calls the target without declaring it gets one
  corrective model pass before it is shown, so the step-by-step Compile no
  longer fails on "call to undeclared function" for a project with no header.
- AFL++ runs no longer stream one log line per queue entry (hundreds per
  second) to the live log; the stats events already carry that progress.
- Harness behaviour for an engine other than AFL++ gives one reason for all
  five checks instead of an AFL++-specific one for coverage growth.
- Harness and run labels read "AFL++ · Approved" or "Smoke test found
  crashes" instead of raw names such as "AflPlusPlus · SmokePassed".
- The Fuzzing Workflow opens a newly selected project on that project's own
  current step, not the step the previous project was left on.
- Triage does not show `<redacted-path>` as a crash's file name in browser
  mode; Run History's attention links, the Corpus import field and the
  "Verify with AI" button match the rest of the interface.
- Automation: scheduled campaigns run once you choose "Authorize scheduled
  runs". They were always denied with "requires approval" unless the service
  had `HF_AUTO_APPROVE` set, whatever the app said. Authorization covers only
  the fuzz run of an already-approved harness and is withdrawn on every start.
- Seeding no longer fails with "duplicate corpus hash" when the model proposes
  a seed whose bytes are already in the corpus. Such proposals are skipped,
  and duplicate generated seeds left by earlier runs are removed so affected
  targets recover.
- Automation shows a campaign's interval and duration as "every 1 h" and
  "1 min" instead of raw seconds.
- Corpus lists each input with its recorded source (Seed, Fuzzer, Minimized)
  instead of labelling every file Manual; it now agrees with Artifacts.
- The Run page says a target's first campaign may take up to a minute while
  its fuzzing dictionary is prepared, instead of an unexplained "Waiting for
  the service to start the run".
- The duration unit selector no longer shrinks until "minutes" is cut off.
- The server no longer logs a warning on every inventory read for a legacy
  output directory that never existed.
- Triage: Scan for Crashes is available whenever a target is selected, not
  only after a fuzz run finished in the same window; a disabled scan says
  why. Before, the button was silently disabled after a reload, a failed run,
  or a run the assistant started.
- A failed AFL++ run reports the reason AFL++ printed (for example "We need at
  least one valid input seed that does not crash!") instead of an empty
  "fuzz run exited 1" message.
- Generated default seeds are JSON only for targets whose name says JSON. A
  target merely named `parse_*` gets format-neutral seeds.

## 0.9.4 - 2026-11-10

### Changed

- Community downloads and installation instructions are available at
  `https://oxfuzz.bionicloud.net`. Help and About link to the public website
  independently of source repository access.
- Theme controls use icons and cycle through Dark, Light, and System. Tooltips
  and accessible labels retain the current and next mode.
- Crash scanning is separate from AI report generation, with progress and
  cancellation. Retained crash evidence is used for CASR symbolization.
- Community examples cover AFL++, honggfuzz, syzkaller, and engine qualification.

### Added

- AI Assistant: the model picker now chooses the provider that answers a
  turn. Every model call of that turn uses it (agent steps, compaction,
  delegated agents, harness drafting), and an unavailable selection fails
  with its name instead of quietly using another provider. "Auto-route"
  keeps automatic routing. The stored reply records which provider answered.
- AI Assistant: a Stop button cancels a running turn. The turn is rolled back
  with nothing saved, a pending approval prompt is withdrawn, and a fuzz run
  the turn started is cancelled (`chat_cancel`, `POST /chat/cancel`).
- Browser mode: agent approval prompts now arrive over SSE and are answered
  at `POST /chat/permission`; before, the web build silently denied every
  gated action. Interactive approval needs a server with `HF_WEB_TOKEN`; an
  open-access server (`HF_WEB_TOKEN_OPTIONAL`) keeps the environment gate
  (denied unless `HF_AUTO_APPROVE`) and refuses `POST /chat/permission` with
  403, so no other local process can approve. A prompt that reaches no
  `/events` client is denied at once with a logged reason instead of waiting
  out the five-minute approval timeout.

### Fixed

- Fuzzing duration limits, live honggfuzz and AFL++ metrics, responsive workflow
  layouts, and retained kernel campaign output.
- The sandbox now includes SSH/SCP for syzkaller guests. Progress parsing accepts
  the bundled manager's coverage and cumulative execution counters.
- Assistant language and provider selection, Settings paths, Knowledge search,
  Skills and Agents registry editing, automation controls, and automotive results.
- Progress, Diagnostics, provider-pool and campaign-info panels report their
  actual data and refresh state.



- AI Assistant: when DeepSeek answered in its native tool-call markup
  (`<｜DSML｜function_calls>`) instead of the JSON step the agent asks for,
  the markup was shown as the final answer and no tool ran, so asking it to
  start a fuzz run did nothing. Such replies are now decoded into the tool
  step they encode and go through the normal allow-list, approval, and
  validation path. Malformed or oversized markup stays text, only the first
  call of a block runs, and the model is told about any it skipped.
- AI Assistant: replies render as Markdown (bold, code blocks, lists,
  tables); raw HTML is never rendered and links show as text. Messages keep
  their real sent time after a turn, undo, or reload. Removing the project
  chip now detaches the project from the next turn. Tool calls and results
  show a one-line summary with expandable, bounded JSON. The message box
  starts at about three lines and grows to 40% of the window.
- Run view: during an AFL++ campaign, edges covered, execs/sec (current,
  mean, peak), and the crash-signal count stayed "Unknown" or frozen until
  the run ended, because the live `fuzzer_stats` snapshot reached neither
  the tiles nor campaign telemetry. Each snapshot (about every 2 s) now
  drives them; crash signals are sent as deltas so nothing double counts.
  libFuzzer still updates on its own progress lines (new coverage and
  power-of-two pulses); honggfuzz prints no live status without a terminal
  and reports at the end of the run.
  A resumed AFL++ run counts only the crashes it finds itself, not the ones
  carried over from the run it resumes.
- AI Assistant: pressing Stop while a turn is still starting now stops it,
  the Stop button no longer sticks on "Stopping...", and an early stop is
  shown as a stop rather than an error. The project chip and folder picker
  are locked while a turn runs, so a turn can no longer finish into another
  project's conversation.

- `.github/workflows/fuzz.yml.example` only worked inside the oxfuzz
  repository: it built oxfuzz and the sandbox image from the checkout it ran
  in. It now checks out oxfuzz at a pinned release (`OXFUZZ_REF`) into
  `.oxfuzz/`, builds there, and fuzzes your own checkout, so it can be copied
  into the project you want to fuzz.
- A schedule with the backfill missed-run policy could run its backfilled
  occurrences out of trigger order under load. Each occurrence reserves its
  place in the schedule's queue before it is dispatched, but that reservation
  could be deferred by the async runtime's fairness budget and then join the
  queue in whatever order the worker threads ran. Reservations now always join
  the queue when they are made.
- After "Fuzz this project" stopped on a smoke-test crash, the Harness view
  offered only a disabled "Approve for Campaigns" with no reason; re-running
  the smoke test in that view was the only way to reach "Approve with Known
  Findings". Harness summaries now carry the retained smoke run's crash count
  (`smoke_crashes` in the REST and desktop payloads), so the view offers
  known-findings approval directly, the approval evidence says "found N
  crash(es)" instead of "not passed", and the suggested next action names
  the crash.
- With AFL++, a target that crashed on the smoke test's seed input (for
  example a fixed-size buffer smaller than the seed) was reported as "no
  fuzzer activity detected": AFL++ discards a crashing seed and stops when
  every seed crashes, saving nothing. That error is treated as a harness
  defect, so the AI repair loop rewrote a correct harness and the real
  overflow was never reported. AFL++ runs (smoke and campaigns) now set
  `AFL_CRASHING_SEEDS_AS_NEW_CRASH=1`, so such a seed is saved and triaged as
  a crash. The smoke test now uses the same run environment as campaigns,
  and its "no activity" error shows the end of the engine output (where the
  reason is) without terminal color codes.

## 0.9.3 - 2026-11-07

### Changed

- The CLI now prints warnings on stderr when `RUST_LOG` is unset (it printed
  only errors), so a provider skipped for a missing API key, an ignored config
  file, and similar causes are named instead of surfacing only as "no provider
  available". `oxfuzz tui` still prints errors only, so its screen stays
  intact. Log lines carry colour codes only when stderr is a terminal. Set
  `RUST_LOG` to choose a different level.

### Removed

- `oxfuzz triage --lang` and `oxfuzz ci --lang`. Both commands parsed the
  value and ignored it: triage works from the run's retained workspace and the
  CI gate from the promoted harness. Drop the flag from scripts and pipelines;
  passing it is now a usage error.

### Fixed

- `oxfuzz doctor` with Docker down reported `MISSING  sandbox image` and told
  you to build the image, though nothing inside Docker had been checked and
  the image may already exist. The image and engine lines now read `UNKNOWN`,
  one line says to start Docker, and the JSON `sandbox_image_remedy` field is
  omitted until Docker answers.

- Discovery no longer offers functions defined inside a fuzz harness the
  project already ships (a file with `LLVMFuzzerTestOneInput`, `HF_ITER`, or
  `__AFL_LOOP`), such as `psk_callback` in honggfuzz's `examples/openssl/client.c`.
  The harness build leaves those files out of the link, so every harness for
  such a target failed with "undefined reference". A folder made only of fuzz
  harnesses now reports that it is already a fuzz harness; open the library it
  tests as the project instead. Run discovery again to refresh the target list.
- The AI Assistant failed every message with "no provider available matching
  tags" when the configured provider was not tagged `general`, `reasoning`, and
  `code` (each agent required its own tags), even though harness drafting used
  the same provider. AI report narratives fell back to the fact sheet for the
  same reason, and the automotive report required a `security` tag the setup
  wizard never writes. Agent and report tags are now preferences: a provider
  carrying them is chosen when one exists, otherwise any available provider
  answers.

## 0.9.2 - 2026-11-05

### Added

- "Fuzz this project" shows each preparation step with its elapsed time
  (finding the target, drafting the harness, every compile attempt, every
  repair, the smoke test) and a collapsible live build log with the compiler
  output, which opens on failure. The browser build receives the same events
  over SSE, and `oxfuzz fuzz` prints the same steps.

### Fixed

- A C/C++ project with a file that defines `main()` (a command-line tool next
  to its library code, for example) failed every harness build with
  "multiple definition of `main`", and the model repairs could not fix it.
  Such files are now compiled with `main` renamed. Files that are fuzz
  harnesses the project already ships are left out of the link.
- Discovery no longer offers `main` or `LLVMFuzzer*` callbacks as C/C++
  targets. A project that only contains fuzz harnesses (such as honggfuzz's
  `examples/glibc`) now stops at discovery with a message naming them,
  instead of failing later with linker errors.

## 0.9.1 - 2026-11-04

The v0.9.0 tag was never published: its installed-app acceptance walkthrough
found the first-harness failure fixed below.

### Fixed

- On a fresh install, the first harness build or smoke test failed with
  "workspace root is non-empty and has no ownership manifest". Taking a
  target's revision lease created the target directory before the workspace
  root had its ownership manifest. The root is now claimed first. Earlier
  releases hid this because the Semgrep startup path claimed the root, and
  Semgrep is off by default since 0.9.0.

## 0.9.0 - 2026-11-04

### Added

- `oxfuzz discover` prints a ranked table on a terminal: best targets first,
  relative locations, fit and AI scores, a harnessable column, and the
  `oxfuzz fuzz` command for the top target. Piped output and the new `--json`
  flag keep the full JSON inventory.
- Three project-shaped examples: `examples/cmake_tlv_lib` (multi-file C with
  CMake), `examples/cpp_config_parser` (C++17), and `examples/rust_varint`
  (a Rust library crate), each with one documented planted bug.
- New guides: [Fuzz your own project](docs/guides/FUZZ_YOUR_PROJECT.md) and
  [Troubleshooting](docs/guides/TROUBLESHOOTING.md); provider, spending-limit,
  and `oxfuzz.toml` key reference in Configuration.
- `scripts/pull-sandbox.sh` and a manually dispatched `sandbox-image.yml`
  workflow for publishing a prebuilt sandbox image (nothing is published until
  a maintainer runs it).
- Code of Conduct, support guide, and YAML issue forms.

- The Patch-to-Proof panel offers the reviewed bug report's suggested fix as
  a one-click starting patch for the draft editor; the operator still reviews
  and can edit it before creating, approving, or running a verification.
- LLM dictionary drafts are targeted and durable: the prompt carries the
  target's own definition and the static dictionary's existing tokens, and
  each prompt and response is retained (migration 0047,
  `dictionary_llm_drafts`). Repeated runs on unchanged sources reuse the
  retained tokens without a model call.

- Crash verification is durable and evidence-based: each verification prompt
  is retained before dispatch and completed with the provider's reply
  (migration 0048, `crash_verify_drafts`), and the web/Tauri/desktop verify
  action identifies the persisted crash by project, run, and crash id. The
  REST `POST /crash/verify` request no longer accepts a client-supplied
  crash body.

- LLM seed drafting is coverage-aware and retained: seed prompts now carry
  the target's definition, the harness entry gate its seeds must pass, a
  sample of existing seeds, the seeds that died at entry (on regeneration),
  and, when a coverage measurement exists, the uncovered frontier worth
  attacking. Each prompt and response is retained (migration 0049,
  `seed_llm_drafts`).

- Six model-dispatching operations now honor an explicit AI policy
  (`auto`/`off`/`require`) instead of deciding by "is a provider configured":
  smoke repair, plateau refinement, the report narrative, triage bug reports,
  crash verification, and run dictionaries. `auto` keeps today's behavior;
  `off` never dispatches; `require` turns a silent downgrade into an error.
  The CLI `--ai` flag now covers these commands, and the REST/Tauri requests
  accept an optional `ai` field. The old CLI-side repair/refine flag
  rejection moved into the service.

### Changed (desktop app)

- The sidebar shows every screen in always-visible sections; the collapsed
  "More tools" group is gone.
- Agent approval requests appear over whichever screen is open, not only in
  Chat. The prompt shows the action, reason, risk tier, and a countdown to the
  automatic denial; concurrent requests queue, and Deny is the default.
- Crash reproducers and corpus inputs can no longer be opened with the
  operating system's default application (the `open_path` desktop command is
  removed). Copy path and Reveal remain.
- The all-project data wipe moved from the Knowledge page to Settings >
  Storage as "Delete all fuzzing records", behind a confirmation, and failures
  are reported. Clear Workspace uses the same confirmation dialog.
- The Reports DefectDojo push appears only when DefectDojo is configured,
  states that it sends the latest finished run's triaged crashes for the
  report's project and target, and asks before sending.
- Stage handoffs: a ready harness offers "Continue to Run", a finished run with
  crashes offers "Review findings", and the Fuzzing Workflow forwards links to
  other screens instead of ignoring them.
- Discover offers "Stop AI assessment", which cancels the assessment on the
  service; scan results stay available.
- Automation offers "Authorize scheduled runs" (confirmed) and "Withdraw
  authorization". The desktop app previously had no way to authorize scheduled
  work after a restart.
- One project picker: Discover, Harness, and Run show the app's active project
  with a Change action instead of their own path fields, which could drift
  from the project the rest of the app was using.
- With a project already open, the app starts on the Fuzzing Workflow.
- Dashboard: the model budget moved to the Health tab, the duplicate Draft
  report button is gone, and the GitLab tab is now "Issues" (it handles GitHub
  too).
- Dashboard "Needs attention" recommends generating a harness when targets
  exist but none has a harness, instead of a smoke campaign that could not
  start yet. The same change applies to `next_actions` from the workbench
  API.
- The Progress panel opens by default only on pipeline screens, "Reset
  progress" asks first, and the Info panel no longer repeats the stage plan.
- Consistent wording in English and Chinese: the human gate is "approve"
  (the CLI and API still say `promote` and `Promoted`), the bounded sandbox
  check is a "smoke test", and "harness" replaces "test driver". A test keeps
  the retired words out of UI text.
- Plain-language rewrites of internal jargon, including the campaign
  allocation note, scheduler limits ("Runs at once", "Scheduler limit"),
  closeout step names, change-review run fields, and "Runs needing attention"
  (was "Morning campaign health", with short run IDs). Help now says the run
  closeout has eight steps, matching the app.
- Agents, Skills, Knowledge, and DefectDojo show a load failure with Retry
  instead of an empty list or an endless "Checking".
- "1 candidate found" instead of "1 candidates found"; the setup wizard's step
  heading no longer looks like a text field when focused.
- One score per target: each Discover card shows a single score out of 100
  labelled with its source (AI assessment, code scan with Semgrep, or code
  scan), with the scan numbers and AI factor ratings under "Why this score".
  The Harness target list shows the same score.
- The AI target-ranking prompt sends `project_callees` (was
  `reachable_count`) and explains it, so a self-contained parser is no longer
  rated as having no reachable code.
- Triage crash detail leads with the bug summary, crash location, and stack;
  fix verification opens from "Verify a fix…" and the proof record sits under
  "Evidence details".
- Harness steps are ordered Generate, Compile, Smoke test, Seeds, Approve, so
  Build & Smoke-Test covers every step before the human decision. Approval
  evidence appears once, finished steps are no longer dimmed, and the two
  smoke-crash messages agree.
- Durations in Run, Automation, Settings > Fuzzing, and fix verification are
  entered as a number plus seconds, minutes, or hours, and summaries read
  "1 min" or "2 h" instead of raw seconds. Stored values are still seconds.
- Triage groups the same crash (same target and stack signature) across runs
  into one row marked "Seen N times in M runs", expandable to each occurrence.
- Run shows coverage over time while a run streams, from the service
  telemetry's coverage series, using the same chart as Run History.
- Triage offers "Export SARIF" (latest run of the target; desktop saves
  through a dialog via the new `export_sarif` command, the browser downloads
  from `POST /sarif`) and "Draft issue" on an open finding, using the issue
  draft card shared with the Dashboard.
- One-click "Fuzz this project" in the Fuzzing Workflow: finds the most
  promising target, builds and smoke-tests a harness, then stops for you to
  review and approve it; approving starts one run with the default duration.
  The click carries only the smoke-test consent. Backed by the new
  `ServiceContainer::fuzz_prepare` (the first stages of `oxfuzz fuzz`, which
  now composes it), the desktop `fuzz_prepare` command, and
  `POST /fuzz/prepare`.
- Run closeout has six steps. The Coverage and Blockers steps, which were
  always recorded as skipped, are retired (closeout schema 3). Storage
  migration 0050 deletes their retained rows and any trust result that
  depended on them, so the next closeout recomputes that verdict. The trust
  step now shows its verdict in plain words.
- Triage shows one finding status (state, next step, and what is not yet
  established) above the collapsed proof details, and the list no longer
  repeats the raw CASR determination. The Dashboard's bug-report badge reads
  "Bug report drafted" so it no longer collides with the "Report ready"
  disposition.
- Semgrep enrichment is off by default: `semgrep-enrichment` left the default
  features of hf-service, hf-cli, hf-web, and the desktop app until its ranking
  benefit is measured. Build with `--features semgrep-enrichment` to use it;
  CI still builds and tests it. Clang analysis stays opt-in.

### Removed

- Coverage experiments: the service module, REST routes under
  `/coverage/experiments`, desktop commands, `oxfuzz run --experiment`, the
  Corpus panel, and the `coverage-experiments` feature. Storage migration 0051
  drops the `coverage_experiments` and `coverage_experiment_executions` tables,
  which deletes any retained experiment records; run deletion is no longer
  refused for runs an experiment referenced. Historical replay is unchanged.
- Campaign advice: `campaign_advice` (service, desktop command, and
  `POST /campaign/advice`) and the `hf-coverage` campaign advisor. No screen
  used it. The `proof-carrying` feature and the campaign evidence manifest stay.

## 0.8.1 - 2026-10-25

The v0.8.0 tag was never published: its Windows tests failed on the
prompt-path separator fixed below.

### Added

- Harness drafts show the model the target's own definition, read from inside
  the project, bounded, and retained before dispatch (migration 0045,
  `harness_target_sources`). Every draft path, including a plain
  `oxfuzz harness`, also carries the project's promoted harnesses.
- Smoke-failure repair: a smoke run in which the fuzzer never reached the
  harness, or the harness hung, is fed back to the model and the rewrite is
  compiled and qualified again, with a new review and human approval. Used by
  `oxfuzz fuzz` and `oxfuzz harness --repair N`; crashes are never repaired.
- `oxfuzz harness --adopt <harness-id>` recompiles a stored revision, such as
  a campaign's coverage-plateau refine proposal, as the active revision for
  normal qualification and promotion.
- `examples/honggfuzz_upstream/`: unmodified upstream honggfuzz examples
  (Apache-2.0) and reference harnesses, with `fetch-libs.sh` for the pinned
  library sources.

### Changed

- The default provider in `providers.example.toml` now reads its key from
  `OPENAI_API_KEY`; previously its `api_key_env` was commented out, so a fresh
  `oxfuzz init` produced a provider that was always skipped. "No provider"
  errors now point at `providers.toml` as well as `HF_PROVIDER_API_KEY`.
- Coverage-plateau refine proposals compile in a separate proposal workspace;
  the promoted revision stays active, so the next campaign is no longer
  blocked by an unqualified revision.
- `oxfuzz run` seeds with LLM seeds when a provider is configured, with the
  heuristic seeds as fallback.
- Bug reports are drafted from the code under test: the target definition and
  the lines around the faulting line, CASR frames and crashline, and the
  harness labelled as the driver. Each prompt and response is retained
  (migration 0046, `crash_report_drafts`).

### Fixed

- `cargo build --release` fails on macOS 27 (Command Line Tools 27.0) with
  "mis-aligned LINKEDIT string pool" in `sqlx_macros`: the release profile no
  longer strips build-script and proc-macro dylibs.
- C++ discovery names in-class method definitions by the method rather than
  their first parameter, and skips functions with internal linkage (anonymous
  namespaces) and private or protected members, matching how C `static`
  functions are already skipped.
- honggfuzz harness prompts no longer ask for `HF_ITER`; C/C++ prompts state
  the engine rules (no harness `main`, return 0, per-input state reset for
  honggfuzz's persistent process).
- The bug-report prompt labelled the harness as target source and sent the
  dedup hash as the stack.
- The harness lint gate no longer requests a model repair after the repair
  budget is spent.
- Target-definition and crash-site prompt sections name their file with `/`
  on every host, including Windows.

## 0.8.0 - 2026-10-25

Tagged but never published as a release: its Windows tests failed on the
prompt-path separator fixed in 0.8.1. Every change in this tag is listed under
0.8.1.

## 0.7.2 - 2026-10-25

### Fixed

- CLI `harness --repair/--refine` rejects an explicit `--ai off/require`
  (those paths always use a configured model), `corpus --op llmseed/regen`
  take `--lang` instead of hardcoding C, and `run --replay` rejects
  `--duration`, `--cpus`, and an explicit `--lang` it would silently drop.
  `discover --clang` now honors Ctrl-C and a bounded wait derived from the
  analysis budget instead of polling forever.
- REST scheduler mutations (create/delete/set-enabled/concurrency) return
  503 when no scheduler is attached instead of an empty success; the
  coverage-experiment replay review maps infrastructure failures to 5xx
  instead of 400; response serialization failures return 500 instead of a
  null 200 body, and the coverage series response passes the same redaction
  as every other public endpoint. Saving providers that leave enabled
  providers unloaded reports an error, mirroring the CLI/GUI config path.
- Skills: an unreadable `root.md` is skipped with a warning instead of
  registering an empty playbook, the manifest no longer rewrites
  `max_input_tokens` to a hidden default or writes unread bookkeeping
  sections, and an agent referencing an unknown skill fails loud at prompt
  assembly instead of running without its playbook.
- Runtime: unknown sandbox architectures are rejected at the config/IPC
  boundary instead of being coerced to the host arch, a failed engine probe
  is logged and reported distinctly from "no engines", and the config no
  longer carries memory/cpu/duration/ptrace defaults the runtime never read
  (config-wide env defaults remain).
- Web auth: `/health` no longer resets the brute-force lockout window, a
  correct bearer token is now admitted even while the lockout throttles
  failing attempts, and `oxfuzz serve` fails startup on an explicitly
  configured but weak `HF_WEB_TOKEN` instead of serving every request a 401.
  A token-gated `POST /automotive/approval/mint` route (with a matching
  desktop command) mints keyed physical-bench approval evidence to feed
  `/automotive/replay`.
- Campaigns and discovery: a bare namespaced C++ symbol (`ns::Class::method`)
  now matches its file-qualified emitted selector, so `campaign --target`
  admits a harness promoted under the qualified spelling; campaign admission
  resolves the target spelling exactly like a direct run; legacy campaign
  schedules whose trigger interval differs no longer share one state
  identity; and legacy run-history crash counts dedupe per run rather than
  across runs.
- Corpus/seed provenance: seed-generation APIs report only the seeds they
  wrote (never the pre-existing inventory), first-time seeds persist with
  their `Seed` source, and an empty dead-seed set reports zero requested
  replacements.
- Issue filing: a pending dedup claim whose remote create never completed is
  reclaimed after a bounded TTL instead of wedging the key forever.
- Reports: the deterministic reproduction bullet carries the crash id, so
  identically-assessed crashes no longer suppress each other's re-injection;
  managed-mutator review rejects the same plugin-environment keys launch
  does; and enrichment treats a candidate's recorded span end as exclusive.

### Removed

- The unused prompt section/template/store subsystem of `hf-prompt` and the
  documented-but-inert prompt override format
  (`config/prompts/prompts.example.toml`); prompts are compile-time sections
  of the binary. The dead `truncate_tool_result`, `hf_discovery::rank`, and
  `render_discovery_prompt` APIs were removed with it.

## 0.7.1 - 2026-10-24

### Fixed

- Updated the desktop frontend's `undici` and `zod` dependencies for published
  security advisories.

## 0.7.0 - 2026-10-23

### Added

- Harness and History show retained AFL++ behavioral qualification evidence,
  including input sensitivity, repeatability, and persistent sequence checks.
  Unsupported or unavailable measurements remain explicit.
- Harness imports native C/C++ custom mutators through upstream AFL++ and
  libFuzzer APIs. New revisions retain reviewed source, sandbox image, native
  artifact identity and bounded callback observations; campaigns and retained
  replay verify the staged artifacts before loading them.
- Settings configures durable workflow call, token and USD limits. Dashboard
  shows exact usage and denials. Provider retries and streams reserve allowance
  before dispatch; restart retains unresolved charges, and Settings changes
  apply to new provider operations without restarting the application.
- Coverage experiments guide a reviewed change into an approved campaign,
  associate its run atomically, and attach the terminal comparison. Restart
  recovers abandoned admissions while preserving live process ownership and
  unsuccessful attempts.
- Prepared-source onboarding and schema-2 benchmark cohorts bind each trial to
  exact reviewed harness bytes and staged-source identity. The runner installs
  runtime spending limits and validates output identifiers and source files.

### Fixed

- Updated Tokio to 1.53.3 for the RUSTSEC-2026-0386 I/O-safety advisory.
- Crash minimization independently confirms the original and smaller input
  against the retained executable and image. Reports and proof views recompute
  observed same-failure counts; clean, changed, incomplete or intermittent
  outcomes preserve the original input and evidence.
- Optional behavioral probe runtime failures retain bounded unavailable
  evidence without hiding artifact, image, or storage failures.
- Shared translation keys reduce application JavaScript by 48 KB while
  preserving all English and Chinese text and existing locale fallbacks.
- Translation confirmations select exact repository-relative file paths,
  preserving unrelated records for documents with the same filename.

### Qualification

- Real-project effectiveness results and native-mutator benefit measurements
  remain pending manual qualification. Passing controlled tests does not supply
  those measurements. See `docs/guides/MANUAL_QUALIFICATION.md` and
  `docs/guides/MANAGED_MUTATORS.md`.

## 0.6.10 - 2026-10-23

Version bump without a git tag (commit `130ad14f`); these changes shipped in
the tagged 0.7.0 release.

### Fixed

- Change-review REST operations enforce approved project roots for supplied
  patches, revision inspection, and both retained runs in comparisons and
  publication requests.
- Git revision inspection disables executable diff/textconv helpers, captures
  output asynchronously with a 4 MiB ceiling, and terminates stalled children.
  The new `[git_diff].timeout_secs` setting defaults to 30 and accepts 1–300.
- Source inspection rejects special files and replacement symlinks, validates
  and reads the same open file, resolves parent components after symlinks, and
  bounds both small-file and streaming reads against admitted file size.
- Dictionary extraction uses confined, bounded source reads, preserves complete
  UTF-8 prefixes, and accounts for bytes consumed before read failures.
- Invalid provider proxy settings fail client construction instead of silently
  connecting directly. Proxy errors no longer include embedded credentials.
- PDF and DOCX export rejects images and raw HTML before tool discovery, renders
  the validated Markdown tree to HTML, and enables Pandoc's sandbox. This prevents
  local-file embedding and avoids interpreting report text as converter-specific
  YAML or TeX instructions. Markdown export retains the original source.
- UDS scans enforce event, payload, rate, and elapsed-time limits through the
  sidecar executor, validate reply sizes, and retain measured event timestamps.
  Offline packet-test fixtures use explicit synthetic addresses without routing
  lookups. Physical CAN qualification remains separate acceptance work.

## 0.6.9 - 2026-10-22

### Fixed

- Spill retention ignores directory and file symlinks instead of traversing
  linked directories and deleting unrelated files. Spill saves also reject
  symlinked root and owner directories rather than writing through them.
- OpenAI-compatible streams reassemble tool-call fragments that omit `index`,
  including repeated call IDs, without duplicating calls or losing arguments.
  Azure streaming no longer allocates an unused provider ID for every chunk.
- Recovered transcript counts now skip malformed JSONL records consistently
  with reads, so checkpoint positions do not preserve messages from a rolled-back
  turn. Reading recent messages no longer lets a torn record displace valid
  history.
- Updated Vitest to 4.1.12 to clear the development-dependency audit findings for
  [manual mock registration](https://github.com/advisories/GHSA-qxg6-89mg-rqv8)
  and [Windows redirect traversal](https://github.com/advisories/GHSA-xp26-3454-mjgp).
- Scheduler event publication no longer deadlocks store reads and execution when
  the trigger queue is full. Historical backfill reservations now consume the
  hourly admission limit, and shutdown cancels interrupted recurring admissions
  without bypassing one-time receipt handling after schedule removal.

## 0.6.8 - 2026-10-21

### Added

- Shared getting-started and Settings provider presets for DeepSeek, Kimi API
  and Coding subscriptions, and GLM API and Coding Plans on BigModel.cn and Z.AI.
  Dedicated coding endpoints, editable models, and English/Chinese credential
  guidance distinguish subscriptions from pay-as-you-go API accounts.

- Source builds enabling `clang-analysis` can explicitly collect sandboxed
  LLVM 18 declarations, call graphs, CFGs and bounded modeled path evidence.
  Current evidence is retained before harness drafting; the feature remains
  opt-in and does not weaken source review or human execution approval.

- Clang harness context now renders compactly for modeled exploration: each
  unit-qualified declaration identity is stated once behind prompt-local symbol
  indices, exact-duplicate call and branch observations are coalesced, and
  distinct guard observations are retained ahead of repeated call/CFG records.
  On the retained effectiveness cohort this reduced provider-section bytes by
  51.1% and restored the decoder trial's 32 distinct guard observations that
  repetition had previously crowded out. Graph-only context is unchanged.

### Fixed

- Coverage qualification clears cached workspace instrumentation before measuring,
  preventing earlier feature selections and counters from entering current
  reports without changing the checked-in baseline.

- Allocation-dispatch qualification now shares the workspace configuration lock
  with concurrent fixtures, keeping proposal writes and denial checks in the
  same test workspace.

- Clang analysis runs as its staged workspace owner on Unix, allowing private
  Linux input and output directories to work with capabilities dropped and
  without broadening filesystem permissions.

- Updated Vite to 7.3.7 to address the editor-launch command-injection
  advisories and restore the frontend dependency-audit gate.

- Settings now includes the Kimi and GLM provider choices previously offered
  only in setup. Saved compatible providers recover their branded selection
  from the endpoint without changing custom models or URLs.
- Changing a provider preset clears its prior credentials and headers. Browser
  saves preserve hidden credentials only when provider type and base URL are
  unchanged, preventing implicit reuse against a different service.

- Harness controls keep long qualified targets inside their selector and align
  engine, generator, and language fields at narrow panel widths. Truncated
  selections retain their full text in tooltips and the dropdown.

## 0.6.7 - 2026-10-19

### Fixed

- The command palette keeps keyboard focus inside its dialog, restores the
  opening control on dismissal, and scrolls keyboard-selected results into view.
  Change Review is included, and Enter on a tab-focused result opens that result
  rather than the separate search highlight.
- Removed obsolete browser-native file-dialog and silent report-save transport
  fallbacks. Browser path selection uses the server-path picker; unsupported
  native commands now report their absence instead of pretending to succeed.
- Settings saves persist the clicked snapshot without reloading over newer
  in-flight edits. Those edits remain visible and unsaved until the next Save.
- Provider connection-test results disappear when their configuration changes;
  late success and failure replies no longer describe an edited provider.
- Report saves preserve newer editor changes and selections while pending,
  retain the first saved ID, and exclude duplicate requests from one editor.
- FORM/RAW settings conversions no longer replace edits made while conversion
  is pending or switch the operator into a stale editor.
- Run progress is recorded against the launched project's identity, even when
  another project was previously selected or becomes active before completion.
- Browser report updates preserve the saved owner, including its original path
  spelling, unless an explicit replacement is approved. Content edits cannot
  save a redaction marker as ownership or take over a report outside approved
  project roots.
- Concurrent report saves use independent, exclusively owned staging files
  before atomic replacement; failed writes remove their own staging files.
  Public storage errors expose only the I/O category, with private paths kept
  in diagnostic logs.
- Native file dialogs and external links remain native when a desktop host uses
  the HTTP backend; report editing follows the selected backend's owner policy.
- Standalone Harness registers the project it actually qualifies or hydrates,
  preserving its project-scoped progress. Passive late replies do not restore
  removed recents, and hydration admission no longer loops on rerender.

## 0.6.6 - 2026-10-15

### Fixed

- Sandbox timeout and cancellation now stop and reap the Docker client before
  verified removal of its owned container, including a container that has been
  created but not started. An unresolved create request retains its ownership
  record and blocks further work rather than being forgotten after a delay.
- Creation acknowledgment no longer rewrites the locked recovery identity.
  Interrupted cleanup keeps recoverable ownership evidence, and a partial
  Docker ID file cannot block independently verified owned-container removal.
- Includes the seed and crash-reporting enhancements documented under 0.6.5.
  That candidate remains unpublished after live isolation qualification exposed
  the timeout cleanup defect.

## 0.6.5 - 2026-10-15

### Added

- `run`, `campaign`, and `fuzz` accept an explicit `--seed <u64>` for new
  userspace campaigns. The selected value is retained in execution inputs and
  evidence; campaign iterations reuse it, while replay preserves its original
  seed. libFuzzer rejects seeds whose low 32 bits are zero because its
  truncated value requests randomization.
  The effectiveness runner now passes each frozen trial seed and checks it
  against retained settings and exported evidence.
- Campaign evidence schema 3 includes each crash's retained origin.
  Effectiveness reports count distinct stack signatures and separate target,
  harness, runtime, unknown, and ambiguous attribution without claiming
  confirmed independent bugs. Conflicting attribution never increases the
  target count; absent timing or independent replay evidence remains
  unavailable. Older manifest schemas are refused rather than silently
  acquiring origin data.

## 0.6.4 - 2026-10-15

### Fixed

- Browser event streams close oversized incomplete responses before reconnecting,
  and delayed responses from unsubscribed connections no longer announce
  connections to replacement subscribers.
- Project deletion and knowledge clearing reject active workspace operations;
  discovery and ranking retain that protection through their final writes.
  Cleanup also removes retained AI discovery results and their prompts, without
  deleting source projects or another project's records.
- Desktop Run History clearing respects the selected project instead of clearing
  every project's runs. The unselected desktop view retains its all-projects
  operation.
- Invalid saved workflow progress no longer crashes the GUI or marks unknown
  stages complete. Superseded and unmounted confirmation dialogs cancel their
  pending callers instead of leaving them waiting indefinitely.
- Streaming run logs and health updates no longer repeatedly serialize the full
  retained-run summary when its persisted fields have not changed.
- Report and run deletion controls exclude duplicate destructive requests, and
  successful report deletion refreshes other report listings. Harness comparison
  read failures now show their cause instead of silently closing the comparison.
- Reports, triage, and automotive previews offer Markdown downloads in browser
  mode instead of advertising native-only export formats. Desktop previews retain
  the formats supported by the service.
- Saved-report DefectDojo publication resolves the stored report by ID on both
  hosts instead of sending a redacted browser project path back to the server.
  Authorization and execution use the same owner/target snapshot; editing the
  draft cannot switch projects after approval. Publication controls also exclude
  duplicate requests while an import is pending.
- Release verification waits for lazy report-preview imports before checking
  export actions, avoiding timing-dependent frontend CI failures.

## 0.6.3 - 2026-10-13

### Fixed

- Release verification isolates Semgrep workspace fixtures from concurrent tests
  that change the workspace directory. Disposable Git fixtures disable automatic
  maintenance so strict cleanup cannot race a background Git process.
- Includes the desktop approval, target identity, and submission fixes documented
  under 0.6.2; both earlier 0.6.x candidates remained unpublished.

## 0.6.2 - 2026-10-13

### Fixed

- Explicit desktop actions now pass the selected operation's approval to the
  service, including harness qualification and promotion, corpus tools, builds,
  tournaments, publication, remediation verification, and virtual CAN tools.
  Existing workflow and assistant approvals retain configured policies and deny
  guards. Smoke consent does not approve campaign promotion or unrelated actions.
- File-qualified targets keep the same harness filename and target lease through
  generation, refinement, tournament compilation, and smoke qualification.
- Work-order promotion reports policy refusals as `promotion_denied`, preserving
  the refusal reason instead of incorrectly reporting stale harness evidence.
- Human-authored work-order submissions no longer display an external-tool name
  requirement. External-tool submissions still require that provenance.

## 0.6.1 - 2026-10-13

### Added

- AFL++ persistent-mode harness flavor for stateful or slow-to-initialize
  targets. `oxfuzz harness --target <sym> --engine afl++ --persistent` drafts
  a harness that owns `main` and the forkserver loop: `__AFL_FUZZ_INIT()`
  shared-memory input, one-time setup before `__AFL_INIT()` (the deferred
  forkserver clones the post-setup state), a `while (__AFL_LOOP(N))` loop
  (N defaults to 1000, AFL++'s recommended starting point, and honors the
  `AFL_FUZZER_LOOPCOUNT` override the function-coverage proof path sets to
  100 on profiled campaigns), an explicit per-iteration reset section (the
  discipline that keeps persistent findings reproducible), and a standalone
  branch that replays each file argument once so crash replay, afl-showmap,
  and afl-cmin keep working unchanged. The build derives from the source's
  structure: a persistent source compiles with afl-clang-fast but without
  `-fsanitize=fuzzer` (its `__AFL_FUZZ_INIT()` and the libFuzzer driver both
  define `__afl_sharedmem_fuzzing` strongly and cannot link), on every
  compile surface -- CLI, GUI/REST source upload, and work-order import --
  with the wrong pairings refused with the fix named. The lint gains three
  warning-tier structural rules for persistent sources
  (`persistent-loop-without-shm-init`, `persistent-shm-init-without-loop`,
  `persistent-mutable-global`, the state-reset obligation); smoke,
  independent review, and promotion gates are unchanged. The flavor is AFL++
  + C/C++ only, opt-in per invocation with no `[fuzzing]` default, and does
  not combine with `--refine` (refinement keeps the active revision's shape).
  `oxfuzz fuzz` deliberately has no `--persistent`: the one-command pipeline
  keeps the stock driver shape. Shared-memory input needed no work: the stock
  driver build already receives it (afl-fuzz switches delivery on the
  forkserver handshake), which is why the run argv is identical for both
  shapes. See `docs/standards/HARNESS_STANDARD.md` section 7 and
  `docs/standards/ENGINE_ADAPTER_STANDARD.md` 3.8.
- Batch corpus distillation for AFL++ targets: `oxfuzz corpus --op afl-cmin`
  runs one sandboxed `afl-cmin` invocation that reduces the whole corpus to a
  minimum covering set (parallel `-T` follows the sandbox CPU ceiling, `-t`
  the configured per-input timeout, `-m none` for sanitizer builds), bounded
  by the same 10-minute budget coverage pruning gets. This is the scale tier
  next to `--op cprune`'s one-container-spawn-per-input fingerprinting (capped
  at 10,000 inputs); it is explicit and never auto-selected because the two
  reductions answer different questions. The op is spelled `afl-cmin` since
  `cmin` is already the libFuzzer `minimize` alias. The distilled tree is
  validated on the host before adoption (non-empty, every survivor
  byte-identical to a pre-run corpus entry), and a failed or garbage run
  keeps the retained corpus untouched. Requires an exact promoted,
  smoke-qualified AFL++ harness; audit goes through the existing
  corpus-operation and run-fuzzer approvals. See
  `docs/standards/ENGINE_ADAPTER_STANDARD.md` 3.7.
- AFL++ CmpLog/redqueen support for magic-byte and multi-byte comparison
  targets. `oxfuzz harness --target <sym> --engine afl++ --cmplog` builds a
  CmpLog companion binary (same source, driver, and sanitizer flags, compiled
  with `AFL_LLVM_CMPLOG=1`, written as `<main>.cmplog`) and records the build
  plus the companion's SHA-256 on the harness revision; `oxfuzz run
  --cmplog`, `campaign --cmplog`, and `fuzz --cmplog` drive it via
  `afl-fuzz -c`. An opted-in run against a companion-less (or
  digest-mismatched) revision fails before any engine starts, naming the
  build that produces the companion; `--cmplog` on a non-AFL++ engine fails
  at policy resolution. In a multi-CPU run the `-M` primary fuzzes the plain
  build and every `-S` secondary carries `-c` (per AFL++ 4.09c's multi-core
  guidance). The companion is staged into the run's retained inputs, so
  replay re-executes with the identical binary, and CmpLog runs form their
  own comparison group for auto-revert and run comparison. The run summary
  and journal note when CmpLog was active (its throughput is not comparable
  with a plain run's). There is deliberately no `[fuzzing] default_cmplog`;
  opt-in is per invocation. `AFL_CMPLOG_ONLY_NEW` and the `-l` CmpLog level
  knob are deliberately not set/emitted. See
  `docs/standards/ENGINE_ADAPTER_STANDARD.md` 3.6.
- Edge-set diff between runs. A terminal AFL++ campaign now retains its
  covered edge set — the union of AFL coverage-map offsets its run-local
  corpus exercises, replayed through `afl-showmap` against the run's exact
  staged binary under its recorded sandbox image — as an immutable 64 KiB
  bitmap (migration 0038), captured best-effort at run end and as the new
  `edge_set` closeout step. `oxfuzz runs diff <run-a> <run-b>` answers
  "run B lost which edges that run A had" with exact only/lost, gained,
  common, and union counts plus capped id samples (`--json` for the full
  capped report), and flags cross-binary diffs, where per-build edge id
  assignment makes id samples advisory. `oxfuzz runs capture-edges <run-id>`
  captures a set on demand while the run's retained corpus and binary are
  still staged; a run that already retains one is reported without
  re-measurement. libFuzzer, honggfuzz, and Rust runs carry no AFL map, so
  capture skips them with the reason named.
- Interactive CLI approval gate. On a terminal (stdin and stderr both TTYs),
  a high-risk action now prompts `[y]es/[n]o/[a]lways` -- approve once, deny,
  or allow that action kind for the rest of the process -- instead of
  requiring `HF_AUTO_APPROVE=1` exported up front. Empty, unrecognized, or
  missing input denies (fail closed); every outcome is echoed to the
  transcript and persisted in the policy audit trail. Piped/CI/headless runs
  never prompt and never block on input: they keep the environment policy
  (`HF_AUTO_APPROVE`, `HF_GUARDRAILS=permissive`), which also still approves
  without prompting on a terminal. `oxfuzz serve` is unchanged.
- Go native fuzzing engine foundation: an admission-gated `go-native`
  engine kind (valid in `enabled_engines` policy lists, never enabled by
  default), the compiled-test-binary run adapter matching the qualified
  direct-binary control, and Go native fuzzer status/failure parsing.
  The Go service workflow (harness generation, staging, build, campaigns)
  is not implemented yet; the support matrix keeps Go at discovery-only
  until that lands and is qualified.
- libFuzzer fork-mode run summaries report the campaign's aggregate
  throughput (cumulative counter over elapsed time) instead of only the
  parent's current-window rate, which dipped between child restarts;
  verified live at 2.32M execs/s where the window rate read ~0.7M.
- First live Rust cargo-fuzz campaign qualification: one complete cycle
  (sandboxed offline build via the vendored dependency, provider review,
  smoke, promotion, campaign with a 644 ms addressed Stop, and retained-input
  replay) passed on macOS arm64; see the acceptance record.
- Generated build inputs reach harness compiles. A successful configured
  build publishes the build tree's generated headers (by suffix) and the
  database-referenced generated sources alongside the compile database, and
  harness workspace staging carries them into the sandbox at their
  project-relative layout, where the database's own include flags resolve
  them. Unreferenced build-dir sources (build-system probe files with their
  own `main`) are deliberately never staged. Verified live: a Meson project
  whose target includes a `configure_file`-generated header now compiles a
  harness; previously the compile failed with a missing include.
- Meson and Autotools build profiles. A component with `meson.build` or
  autotools markers (`configure.ac`, `configure.in`, `Makefile.am`) can now
  save, diagnose, and execute a configured build profile like CMake and
  plain Make: `meson setup` writes the compile database; `autoreconf -i`,
  `./configure`, and a Bear-recorded forced Make build produce it. Both
  plans were verified live in the rebuilt sandbox image.
- AFL++ intra-target parallel fuzzing. A CPU allocation above one now runs a
  sandboxed primary/secondary coordinator (one `-M main` and N-1 `-S`
  instances sharing the run output tree); terminal statistics aggregate every
  instance's `fuzzer_stats` (throughput and saved crashes summed, edges
  maximized). Single-CPU allocations keep the previous single-instance argv.

### Changed

- The fuzzing sandbox image is now `oxfuzz/fuzz-sandbox:0.2.1` (0.2.0 added
  meson, autoconf, automake, libtool; 0.2.1 vendors `libfuzzer-sys` with a
  crates.io source replacement so cargo-fuzz harness builds resolve their
  fuzzing dependency fully offline). Rebuild it with
  `./scripts/build-sandbox.sh`; image overrides must also move to 0.2.1.
- Migration `0037_build_profile_systems.sql` widens the saved build-system
  constraint to Meson and Autotools; existing profiles keep their identities
  and digests.

### Upgrade notes and limitations

- Staged generated build inputs are part of the workspace's C/C++ build
  inputs, so run source-revision digests cover them from this version on.
  Patch-to-Proof replays of runs retained before this change may fail the
  staged-source pre-flight for projects whose build directory holds such
  files; re-run the campaign to refresh the retained digest. A working LLM
  review provider remains mandatory for harness qualification.

### Fixed

- Docker workspace mounts preserve Windows drive-letter paths and literal
  colons without rewriting matching command arguments. Mount-option delimiters
  remain rejected, quoted names remain valid, and read-only workspace
  restrictions remain enforced. AFL++ resume copies meter actual file bytes,
  refuse to overwrite destinations, and exclude NTFS alternate data streams.
- Cross-platform regression checks compare resolved config directories, use
  portable AFL session fixtures, and measure scheduler budgets with a controlled
  clock. Campaign tests directly check workspace lease ownership instead of
  imposing a machine-dependent deadline on database and filesystem work.
- GUI requests retain their project, target, and harness revision ownership:
  delayed responses cannot restore deleted project state, replace current
  artifact inventories, or approve a regenerated harness. Change-review
  publication uses the comparison the operator reviewed.
- Native startup delivers retained campaign-health events. Browser workflows
  now expose the missing coverage and known-findings routes, send the expected
  change-impact and remediation request fields, and explain desktop-only
  storage and global knowledge controls.
- Discovery and retained runs preserve the selected workspace for both unique
  and duplicate symbols. Failed coverage reads remain retryable, desktop
  artifact inventories avoid redundant scans, and corrected diagrams recover
  from rendering errors. Updated diagram dependencies resolve their reported
  security advisories.
- libFuzzer fork-mode runs no longer report phantom leaks: fork children
  misreport the forked snapshot of the parent's heap as leaked, so fork runs
  now pass `-detect_leaks=0` and set `ASAN_OPTIONS=detect_leaks=0` (an
  operator-provided `ASAN_OPTIONS` wins outright). Single-process runs keep
  leak detection on and `leak-*` artifacts remain ingested findings.
- Harness compiles no longer link the source-context copies retained under
  `runs/` in the target workspace, which duplicated every target symbol and
  failed every harness rebuild after the workspace's first campaign.
- Harness smoke qualification stays single-instance regardless of the
  operator CPU ceiling, so raising `fuzzing.sandbox.max_cpus` (which puts
  campaign libFuzzer runs into fork mode and orchestrates AFL++ instances)
  no longer changes the qualification argv or its exit-code evidence.
- Coverage-regression auto-revert fires again with
  `fuzzing.collect_function_coverage = true`. The comparability check and the
  run-history comparison key compared the persisted run environment verbatim,
  and the service injects a per-run `LLVM_PROFILE_FILE` profile destination
  into it, so no two runs ever compared equal and the policy silently never
  fired. The comparison now excludes service-assigned run-scoped environment
  destinations (and documents why the per-run seed was never part of it);
  the persisted run config keeps them verbatim.
- Discovery no longer reads as harnessable for languages without a harness
  build path. `oxfuzz discover --lang go|python` still scans and persists its
  inventory, but every candidate carries a derived `harnessable` flag and
  stderr names the supported set (`c, cpp, rust`). Harness
  draft/compile/generate/refine, `oxfuzz fuzz` target auto-selection (which
  previously could pick a Go target when the admission-gated `go-native`
  engine was enabled, failing later at the unimplemented build), and
  `oxfuzz campaign` all enforce the single `TargetLanguage::harnessable`
  predicate with one message naming the language and the supported set.

## 0.6.0 - 2026-10-07

Version bump without a git tag (commit `d35c5270`); these changes shipped in
the tagged 0.6.1 release.

### Added

- Intra-target parallel fuzzing through the run CPU allocation. An allocation
  above one runs libFuzzer fork mode (`-fork=N`); honggfuzz continues to map
  it to `--threads`. `oxfuzz run --cpus N` requests a per-run allocation
  validated against `fuzzing.sandbox.max_cpus`, and an omitted request keeps
  the configured allocation. AFL++ still runs a single instance per run.

### Improved

- The terminal quick start works as documented: the CLI guides now state that
  harness smoke runs and fuzzer launches read their approval consent from
  `HF_AUTO_APPROVE` / `HF_GUARDRAILS` (Safety Model, Getting Started, CLI
  Reference, both READMEs). The desktop app continues to approve through its
  dialog.
- The CLI reference documents `repro`, `arm`, `providers`, `policy`, `trust`,
  `unreached`, and `attribution`, matches the actual `agent`, `ingest`, and
  `session` signatures, and no longer lists `session list` or implies CLI
  syzkaller campaigns. `oxfuzz init` is no longer described as creating
  `.env`.
- The example PR fuzz workflow states that the CI gate requires an already
  promoted harness and its retained database/workspace state on the runner;
  it does not draft a harness.

### Upgrade notes and limitations

- A deployment that raises `fuzzing.sandbox.max_cpus` above one now runs
  libFuzzer campaigns in fork mode, which continues after crashes and exits
  at the time budget. Single-CPU allocations keep the previous
  single-process behavior and argv. Replays restore the CPU allocation
  recorded with the original run, subject to current policy ceilings.
- No persisted-format or configuration migration is required; historical run
  rows replay unchanged.

## 0.5.1 - 2026-09-15

### Improved

- Browser project selection validates an approved server directory before opening
  it. Native desktop file dialogs remain available.
- Discovery keeps ranked results available and lets users explicitly select a
  target before continuing. Harness setup puts the required steps first and
  groups specialist tools under Advanced tools.
- Setup includes API-key and model guidance. Empty findings and reports explain
  the next action, and report export options match platform capabilities.
- Keyboard labels, workflow focus, and compact help navigation improve access
  for first-time users and smaller windows.

### Fixed

- Readiness indicators now show disconnected/unknown status when the service
  stops responding and recover on reconnection. Checking status no longer
  starts Docker or prepares a sandbox implicitly.
- New project entry consistently opens the guided workflow. Browser settings
  omit unusable native-only controls and redacted-path copy actions.
- Campaign replay, run-owned coverage evidence, and schedule budget handling
  retain and validate the evidence used by each operation.
- Documentation checks skip excluded directories, and a repeatable userspace
  engine qualification runner exercises the supported deterministic fixtures.

### Upgrade notes and limitations

- Back up the runtime database and configuration before upgrading. Migration
  `0034_run_function_coverage.sql` adds retained per-run function-coverage
  evidence. Existing rows remain readable; missing evidence is unavailable,
  not zero coverage or a claim of exact historical replay.
- Browser users need an approved project path from the server administrator;
  selecting a server path does not upload a local project.
- Desktop installers remain unsigned/not notarized. Patch-to-Proof remains
  unavailable on Windows, and syzkaller needs a configured kernel/VM environment.
- Docker sandboxing, source review, and exact-revision human approval remain
  required for full campaigns.

## 0.5.0 - 2026-09-10

### Added

- Guided desktop setup with verified provider connections and readiness checks.
- Reviewed campaign replay from run history, with launch details, durable run
  tracking, and controls for interrupted runs.
- Run results linked directly to findings for the selected project and run,
  alongside retained coverage evidence and clearer comparison explanations.
- Schedule previews showing upcoming opportunities and remaining budgets.
- Reviewed project allocation quotas for campaigns and incremental refresh of
  changed knowledge entries.

### Improved

- Desktop navigation focuses on the guided campaign workflow. Workflow and
  settings modules load when needed, reducing the initial frontend bundle.
- Campaign approval, recovery, coverage errors, and small-window layouts give
  operators clearer next steps.
- Scheduling reports failed worker loops and enforces campaign allowances;
  startup failures retain recoverable state.
- Launch-time source context and starting corpus are retained with bounded
  staging and hashes computed from the captured inputs.
- Project knowledge and event subscribers are isolated so one project or slow
  subscriber does not interfere with another.
- Project documentation is reorganized, with a focused backlog and capability
  acceptance checklist.

### Fixed

- CLI startup stack overflow on small process stacks and overflowing duration
  conversions.
- Empty provider configuration and campaign requests exceeding configured limits
  now fail before execution.
- The demo promotes the exact retained harness attempt and checks readiness for
  the selected campaign before authoring.
- A clean regression replay is described as an observation rather than proof
  that a bug is fixed.
- Updated the frontend test dependencies past the Vitest mocker advisory.

### Upgrade notes and limitations

- Back up the runtime database and configuration before upgrading. This release
  adds no database migrations and retains existing configuration.
- Reviewed replay launches a new campaign using current workspace inputs. It
  does not provide exact historical reproduction. Aggregate coverage does not
  establish target-function entry by the original run.
- Build Doctor configures CMake and plain Make projects. Go/Python discovery
  does not imply complete harness support.
- Desktop downloads are unsigned. Patch-to-Proof remains unavailable on
  Windows, and syzkaller requires a separately configured kernel/VM environment.
- Docker sandboxing, source review, and human approval remain required for
  generated harness execution.

## 0.4.0 - 2026-09-08

### Added

- **Retained daily-work workflows.** The desktop app now connects external
  Harness Work Orders, exact-attempt qualification and human approval, resumable
  run closeout, historical findings, and retained coverage experiments.
- **Actionable historical findings.** The finding queue preserves exact run and
  crash selection for review, reproduction, reports, and publication.
- **Campaign Health and build readiness.** Retained cumulative telemetry,
  request-scoped run admission, isolated run output, configurable CMake/plain-Make
  profiles, and immutable build inputs support repeatable operator workflows.
- **Qualified corpus and experiment tools.** Desktop corpus import reports exact
  accounting; survival and reduction use the selected target; experiments retain
  proposals, matched settings, run references, and descriptive comparison results.
- **The approval gate now shows its evidence.** Every harness review item
  carries the qualification evidence an approval attests to: the independent
  LLM review verdict and reasons bound to the exact source and binary, the
  SHA-256 digest binding, the lexical lint findings recomputed for that exact
  source, and the smoke statistics. The GUI's human-approval step renders it
  all in one glance beside the promote action, and missing evidence is stated
  ("no independent review persisted"), never implied.
- **The 90-second CVE-pattern rediscovery demo.**
  `scripts/demo-cve-rediscovery.sh` runs the full pipeline against a
  deliberately vulnerable example target -- discovery, harness qualification,
  the human promotion gate (the script stops and waits), a bounded fuzz run,
  and triage -- ending in the rediscovery of a planted length-field-trust
  bug, the pattern behind a long line of real parser CVEs. Honest by design:
  the fixture is modeled on the CVE class, never claimed as a specific
  historical CVE. `--preflight-only` checks readiness side-effect-free.
- **External corpora can be imported.** `oxfuzz corpus import --project ...
  --target ... --from <dir>` brings an OSS-Fuzz corpus checkout (or any flat
  corpus directory) into the target's corpus: bounded, hash-deduplicated,
  content-addressed, and idempotent -- re-importing adds nothing. A source
  path that is not a regular directory fails loudly.
- **Coverage attribution ranks the whole inventory for the next harness.**
  `oxfuzz attribution <project>` attributes every discovered target against
  the union of retained coverage -- untouched, partial (the stall frontier),
  or saturated -- and orders the list untouched-first, saturated-last, with
  discovery's own order preserved inside each tier and no score rewritten.
  Saturated targets stop headlining the next-harness list even when their
  static score is the project's highest.
- **Dying seeds can now be regenerated.** `oxfuzz corpus regen <project>
  <target>` runs one bounded pass: remove the generated seeds the survival
  metric flags as dying at entry, request that many replacements from the
  provider, write them, and re-measure so the outcome reports how the
  replacements fared. Only entries in the reserved generated-seed name
  namespace (`seed_`, `llmseed_`, `regen_`) are eligible; earned inputs are
  never removed.
- **Seed survival is now measured.** `oxfuzz corpus survival <project>
  <target>` runs each corpus seed once through `afl-showmap` on the promoted
  AFL++ harness and classifies it against the empty input's edge coverage:
  seeds that reach past the harness's entry validation, seeds that die at it
  (the most common reason a seed corpus finds nothing), and seeds that could
  not be measured are counted separately, with a survival ratio. Read-only
  and advisory: it tells the operator which seeds to regenerate.
- **Harness drafts learn from accepted harnesses.** The draft prompt is
  conditioned on the project's previously promoted harnesses (accepted
  examples): house style, entry-point shape, and working include paths, read
  from the persisted harness records -- at most two, same language as the
  target, each source bounded. Projects without promotions draft exactly as
  before.
- **Harness lint now covers Rust and Python harnesses.** Lexical rules are
  scoped per language: Rust (cargo-fuzz) harnesses are checked for
  `std::process::exit`, `Command::new`, `thread::sleep`, socket use, and
  `catch_unwind`; Python (Atheris) harnesses for `sys.exit`, `subprocess`,
  `time.sleep`, socket use, `random`, and bare `except:`. Go still returns no
  findings (unchecked rather than clean). Harness Work Order packets now carry
  exactly the rules that apply to the target's language instead of the C table
  for every language.
- **Repair prompts now receive summarized compiler diagnostics.** Distinct
  diagnostic lines (clang/GCC and rustc formats) are extracted, deduplicated,
  and bounded before reaching the model, instead of a raw head-truncated dump
  that could spend the whole budget on build noise before the first error.
- **A coverage gate measures the TEST_STRATEGY targets.** `scripts/tests/gates.sh
  coverage` reports per-crate line coverage for the four domain crates via
  cargo-llvm-cov, and CI records it on every push; thresholds are not enforced
  until a trusted baseline exists.

### Changed

- Cross-revision findings and coverage comparisons now explicitly distinguish
  observations from causal claims and require matched retained settings.
- Finding queues resolve latest-run evidence in batches. File-qualified target
  identity is preserved through Work Orders, campaigns, findings, reproduction
  bundles, corpus actions, and evidence deletion.
- Selected SQLite writes acquire immediate write intent to avoid deferred
  transaction upgrade failures under contention.
- Windows Work Order export binds reads to the selected project root; native
  manifest and build-path handling corrections are included.
- Corrected stale documentation references: the repository layout no longer
  lists nonexistent `config/agents/` and `skills/` directories, the harness
  prompt template location now names the real renderer, and the design
  overview's dead "y-agent" rows name their actual owners.

## 0.3.0 - 2026-08-31

### Added

- **Native C/C++ analysis now complements optional Semgrep enrichment.** The
  bounded tree-sitter analyzer reports deterministic memory, lifetime,
  arithmetic, and dangerous-API signals, with measured benchmark recall and
  no observed false positives on the retained evaluation corpus.
- **Harness generation now consumes real project build context.** Nested C/C++
  sources retain their layout, compile databases supply allowlisted include
  paths, definitions, and language standards, generated source is linted
  before sandbox compilation, and crash reports distinguish harness defects
  from target findings.
- **Bounded concolic corpus enrichment is available through CLI and REST.**
  SymCC with the QSym backend runs only through the sandbox, enforces input and
  time limits, and promotes solver-produced inputs only when their content is
  novel.
- **Harness Work Order v2 provides durable provider-free authoring.** Operators
  can export content-addressed target evidence, import immutable external
  candidates, qualify them through sandbox compile, independent review, and
  smoke stages, rank retained attempts, and explicitly promote one exact
  qualified revision.
- **Evidence-backed professional workflows cover the campaign lifecycle.**
  Finding proof cards, sandboxed patch verification, change-aware comparison,
  build diagnosis, non-crash oracles, coverage-blocker ranking, crash
  disposition, campaign trust and health, unreached-surface reporting, and
  resumable run closeout are available through service-owned operations.
- **Automotive workflows now include responder modeling, state-sequence
  planning, state coverage, and approved state-corpus promotion** across CLI,
  REST, and desktop surfaces.
- **Syzkaller campaigns persist runs and ingest kernel crash evidence** through
  the existing sandboxed campaign and triage path.

### Changed

- Existing SQLite stores migrate automatically on first open. Work-order,
  campaign-evidence, automotive, and run-closeout records are retained as
  durable service evidence.

- **The campaign scheduler starts disarmed, and missed occurrences are held
  until it is armed.** A schedule with a `catch_up` or `backfill` missed policy
  used to replay everything it missed as soon as the process came back up.
  Recovery still restores that work, but it now waits for an explicit decision:
  `POST /schedule/arm`, or `oxfuzz arm` for a headless server (`--status` to
  check, `--off` to withdraw). A restart on its own is no longer treated as
  consent to resume a campaign that may be hours stale and pointed at a project
  which has changed in the meantime.

  **If you rely on catch-up firing automatically after a restart, you must now
  arm the server.** Nothing fires until you do, and held work is discarded on
  shutdown.

- **Oversized tool results are written to disk and replaced with a preview plus
  a locator**, instead of being truncated to a head and tail with the middle
  discarded. Artifacts live under the app's private state directory beside the
  run journal, not in your project. The store bounds itself at roughly 256 MiB,
  evicting the oldest artifacts as new ones arrive.

### Security

- **Windows Harness Work Order exports now use handle-relative project reads.**
  Ordinary project files work on Windows while link-like parent and leaf
  components remain rejected; source metadata, size validation, and bounded
  reads use one opened handle.

  **Known Windows limitation:** the project-root pathname is reopened after
  canonicalization. Another local process that can rename that selected root
  and create a directory junction in its parent could redirect the confined
  read. Until root-handle hardening lands, keep the selected project parent
  trusted and immutable during export, or avoid Harness Work Order export on
  Windows.

- **Patch-to-Proof is unavailable on Windows in this release.** The service
  fails closed before creating a remediation draft because secure
  handle-relative reads of retained crash evidence are not implemented there.
  Use Patch-to-Proof on Linux or macOS; Windows does not fall back to a
  canonicalize-then-open read.

- **Processes oxfuzz spawns on the host no longer inherit its environment.**
  The `docker` CLI, `git`, `pandoc`, the DefectDojo lifecycle commands, and the
  daemon-start helpers now start from a scrubbed copy: variables whose names
  contain `KEY`, `SECRET`, `TOKEN`, or `PASSWORD`, plus everything prefixed
  `HF_`, are dropped. `PATH`, `HOME`, locale, and proxy settings survive. If a
  helper on your system needed one of the dropped variables, it will no longer
  see it.

## 0.2.1 - 2026-08-13

### Fixed

- Schedule lock contention on Windows. The retry loop recognized only
  `WouldBlock` as contention, which is never reported on Windows, so a
  contended lease failed on the first refusal instead of waiting out its
  timeout, and concurrent schedule retirements could not serialize. macOS and
  Linux were unaffected.

## 0.2.0 - 2026-08-13

### Removed

- The fifth engine integration, retired as described in the engine removal
  design under `docs/design/`. The supported engines are now AFL++,
  honggfuzz, libFuzzer, and syzkaller.

### Changed

- Schedules, stored configuration, and run evidence that referenced the
  retired engine are retired permanently: evidence is archived, retirement is
  crash safe and monotonic with validated proofs, and retired schedule
  identities cannot be restored.
- Engine wire identifiers are canonicalized.

### Fixed

- The desktop app repairs or resets target selections that point at retired
  targets, and reports retired engine configuration instead of applying it.
- The desktop app shows the version from its package manifest; 0.1.1 and 0.1.2
  displayed "v0.1.0". The version bump script now updates every version file.
- Storage waits through transient SQLite contention instead of failing.
- Corrected syzkaller workflow guidance and engine ownership documentation.

## 0.1.2 - 2026-08-05

### Fixed

- Windows: container paths, SARIF URIs, knowledge source labels, and persisted
  evidence directories use POSIX separators or a host-neutral form; container
  mount targets are validated with POSIX rules; the minimized-crash artifact is
  synced through a writable handle; and the remaining Windows test failures
  were fixed.
- Discovery candidate order no longer depends on the filesystem.
- Cron parsing stays strictly five-field after the croner 3 upgrade.

### Changed

- Dependency updates, including croner 3, reqwest 0.13, and chardetng 1.0.
- CI runs `check` and `test` on macOS and Windows in addition to Linux.

## 0.1.1 - 2026-08-04

### Fixed

- The Semgrep journal compiles on non-unix targets, fixing the Windows release
  build.
- A file link-count conversion is portable across x86_64, aarch64, and macOS,
  fixing clippy on x86_64 Linux.

## 0.1.0 - 2026-08-04

First public release: a Rust-first AI fuzzing agent with sandboxed AFL++,
honggfuzz, libFuzzer, and syzkaller engines (plus a fifth engine retired in
0.2.0), LLM harness generation, crash triage, corpus and coverage management, a
desktop app, a REST API, and a CLI and terminal UI.
