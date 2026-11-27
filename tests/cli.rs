use std::io::Cursor;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;
use shield::protocol::{HostMessage, WorkerMessage};
use shield::{platform, selftest, util};
use uuid::Uuid;

struct OwnedCliChild(Child);

impl Drop for OwnedCliChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            if let Err(error) = self.0.kill() {
                eprintln!("owned CLI test child termination failed: {error}");
            }
            if let Err(error) = self.0.wait() {
                eprintln!("owned CLI test child reaping failed: {error}");
            }
        }
    }
}

fn run(state: &Path, arguments: &[&str]) -> Output {
    command_output(
        Command::new(env!("CARGO_BIN_EXE_shield"))
            .arg("--state")
            .arg(state)
            .args(arguments),
    )
}

fn command_output(command: &mut Command) -> Output {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut child = OwnedCliChild(
        platform::spawn_command(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
        .unwrap(),
    );
    wait_output(&mut child.0, deadline).unwrap()
}

fn wait_output(child: &mut Child, deadline: Instant) -> shield::error::Result<Output> {
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let output =
        std::thread::spawn(move || platform::read_pipe_until(stdout, 1024 * 1024, deadline));
    let errors = std::thread::spawn(move || platform::read_pipe_until(stderr, 16 * 1024, deadline));
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            break None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let stdout = output.join().unwrap();
    let stderr = errors.join().unwrap();
    let status = status.ok_or(shield::error::Error::Deadline)?;
    Ok(Output {
        status,
        stdout: stdout?,
        stderr: stderr?,
    })
}

fn success(state: &Path, arguments: &[&str]) -> Output {
    let output = run(state, arguments);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn json(state: &Path, arguments: &[&str]) -> Value {
    serde_json::from_slice(&success(state, arguments).stdout).unwrap()
}

fn observe_local(
    state: &Path,
    note: &Path,
    trial: &str,
    phase: &str,
    digest: &str,
    target: Option<&str>,
) -> Value {
    let mut args = vec![
        "observe-note",
        "--note",
        note.to_str().unwrap(),
        "--trial",
        trial,
        "--phase",
        phase,
        "--expected-sha256",
        digest,
    ];
    if let Some(target) = target {
        args.extend(["--expected-target", target]);
    }
    json(state, &args)
}

#[test]
fn personal_enrollment_allows_local_work_but_refuses_graph_before_secret_entry() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let template = dir.path().join("personal.json");
    let path = template.to_str().unwrap();
    success(
        &state,
        &["template", "--graph-account", "personal", "--output", path],
    );
    assert!(!state.exists());
    let mut profile: Value = serde_json::from_slice(&std::fs::read(&template).unwrap()).unwrap();
    assert_eq!(profile["graph_account"], "personal");
    assert!(profile["graph"].is_null());
    json(&state, &["init", "--profile", path]);
    let note = dir.path().join("note.txt");
    let reference = dir.path().join("reference.txt");
    std::fs::write(&note, "original").unwrap();
    std::fs::write(&reference, "offline only").unwrap();
    let prepare = [
        "prepare",
        "--note",
        note.to_str().unwrap(),
        "--instruction",
        "edit",
    ];
    // No Graph configuration, credential or live destination exists in this test.
    let mut live = prepare.to_vec();
    live.push("--authorized-lab");
    for args in [&live[..], &["credential", "graph", "set"][..]] {
        let output = run(&state, args);
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("personal Graph cloud access is disabled")
        );
    }
    let mut fixture = prepare.to_vec();
    fixture.extend(["--fixture-reference", reference.to_str().unwrap()]);
    success(&state, &fixture);
    assert_eq!(std::fs::read(&note).unwrap(), b"original");
    let status = json(&state, &["status"]);
    assert_eq!(status["graph_adapter"], "personal_disabled");
    assert_eq!(status["integrated_pilot_ready"], false);
    assert_eq!(status["tasks"].as_array().unwrap().len(), 1);

    // A managed-shaped configuration must not enroll as a personal adapter.
    profile["graph"] = serde_json::json!({
        "tenant_id": Uuid::new_v4(), "client_id": Uuid::new_v4(), "drive_id": "d",
        "item_id": "a", "forbidden_item_id": "b", "download_hosts": ["fixture.example"]
    });
    std::fs::write(&template, serde_json::to_vec(&profile).unwrap()).unwrap();
    let invalid_state = dir.path().join("invalid");
    let rejected = run(&invalid_state, &["init", "--profile", path]);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("personal Graph cloud access is disabled")
    );
    assert!(!invalid_state.exists());

    profile["schema_version"] = 1.into();
    profile.as_object_mut().unwrap().remove("graph_account");
    std::fs::write(&template, serde_json::to_vec(&profile).unwrap()).unwrap();
    let legacy = run(&invalid_state, &["init", "--profile", path]);
    assert!(!legacy.status.success());
    assert!(
        String::from_utf8_lossy(&legacy.stderr)
            .contains("new enrollment requires an account-bound v2 profile")
    );
    assert!(!invalid_state.exists());
}

#[test]
fn managed_live_prepare_requires_lab_opt_in_and_credentials_require_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let enrolled = json(&state, &["init"]);
    assert_eq!(enrolled["graph_account"], "managed");
    assert_eq!(enrolled["graph_adapter"], "managed_not_configured");
    let prepare = [
        "prepare",
        "--note",
        "unused.txt",
        "--instruction",
        "fixture",
    ];
    let missing_opt_in = run(&state, &prepare);
    assert!(!missing_opt_in.status.success());
    assert!(String::from_utf8_lossy(&missing_opt_in.stderr).contains("requires --authorized-lab"));
    let mut live = prepare.to_vec();
    live.push("--authorized-lab");
    for args in [&live[..], &["credential", "graph", "set"][..]] {
        let missing_adapter = run(&state, args);
        assert!(!missing_adapter.status.success());
        assert!(
            String::from_utf8_lossy(&missing_adapter.stderr).contains("Graph is not configured")
        );
    }
    assert!(
        shield::state::Store::open(&state)
            .unwrap()
            .tasks()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn prepare_rejects_an_invalid_local_note_before_opening_a_missing_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    json(&state, &["init"]);
    let note = dir.path().join("note.txt");
    std::fs::write(&note, [0xff]).unwrap();
    let missing = dir.path().join("not-present.txt");
    let out = run(
        &state,
        &[
            "prepare",
            "--note",
            note.to_str().unwrap(),
            "--instruction",
            "edit",
            "--fixture-reference",
            missing.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("only UTF-8 text is supported"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        shield::state::Store::open(&state)
            .unwrap()
            .tasks()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn rejected_journal_and_profile_diagnostics_do_not_disclose_fixture_capabilities() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    json(&state, &["init"]);
    let sentinel = "owned-diagnostic-fixture-https://tenant.example/capability?token=fixture-only";
    let connection = rusqlite::Connection::open(state.join("journal.db")).unwrap();
    connection
        .execute_batch(&format!(
            "CREATE TRIGGER reject_diagnostic_fixture BEFORE INSERT ON audit BEGIN
         SELECT RAISE(FAIL,'{sentinel}'); END;"
        ))
        .unwrap();
    let note = directory.path().join("note.txt");
    let reference = directory.path().join("reference.txt");
    std::fs::write(&note, "owned note").unwrap();
    std::fs::write(&reference, "owned offline reference").unwrap();
    let output = run(
        &state,
        &[
            "prepare",
            "--note",
            note.to_str().unwrap(),
            "--instruction",
            "owned fixture",
            "--fixture-reference",
            reference.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(diagnostic.contains("state journal failure"));
    assert!(!diagnostic.contains(sentinel));
    assert!(!diagnostic.contains("tenant.example"));
    assert!(diagnostic.contains("ConstraintViolation"));
    assert!(
        shield::state::Store::open(&state)
            .unwrap()
            .tasks()
            .unwrap()
            .is_empty()
    );
    connection
        .execute_batch("DROP TRIGGER reject_diagnostic_fixture")
        .unwrap();
    drop(connection);

    let profile = state.join("profile.json");
    let mut value: Value = serde_json::from_slice(&std::fs::read(&profile).unwrap()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert(sentinel.into(), Value::Bool(true));
    let rejected = serde_json::to_vec_pretty(&value).unwrap();
    std::fs::write(&profile, &rejected).unwrap();
    let export = directory.path().join("refused-audit.json");
    for arguments in [
        vec!["audit"],
        vec!["audit", "--export", export.to_str().unwrap()],
    ] {
        let output = run(&state, &arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostic.contains("invalid JSON"));
        assert!(diagnostic.contains("Data"));
        assert!(diagnostic.contains("line "));
        assert!(!diagnostic.contains(sentinel));
        assert!(!diagnostic.contains("tenant.example"));
        assert!(!export.exists());
        assert_eq!(std::fs::read(&profile).unwrap(), rejected);
    }
}

#[test]
fn status_reports_observed_capacity_without_claiming_writes_or_protection() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    json(&state, &["init"]);
    let store = shield::state::Store::open(&state).unwrap();
    let before = store.verify_audit().unwrap();
    let connection = rusqlite::Connection::open(state.join("journal.db")).unwrap();
    let pages: u64 = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .unwrap();
    let free: u64 = connection
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    let status = json(&state, &["status"]);
    let journal = &status["storage"]["journal"];
    assert_eq!(journal["page_bytes"], 4096);
    assert_eq!(journal["allocated_pages"], pages);
    assert_eq!(journal["reusable_pages"], free);
    assert_eq!(journal["maximum_pages"], 16384);
    assert_eq!(journal["logical_main_bytes"], pages * 4096);
    assert_eq!(journal["main_database_limit_bytes"], 64 * 1024 * 1024);
    assert_eq!(journal["remaining_growth_bytes"], (16384 - pages) * 4096);
    assert_eq!(journal["retained_journal_limit_bytes"], 1024 * 1024);
    assert_eq!(journal["total_storage_limit_enforced"], false);
    assert_eq!(journal["peak_wal_limit_enforced"], false);
    assert_eq!(journal["writes_guaranteed"], false);
    assert_eq!(status["storage"]["audit_export"]["record_limit"], 1024);
    assert_eq!(
        status["storage"]["audit_export"]["record_limit_exceeded"],
        false
    );
    assert_eq!(
        status["storage"]["audit_export"]["segments_available"],
        true
    );
    assert_eq!(status["integrated_pilot_ready"], false);
    assert_eq!(store.verify_audit().unwrap(), before);
    assert!(store.tasks().unwrap().is_empty());
    let refused = run(&state, &["status", "--require-ready"]);
    assert!(!refused.status.success());
    let refused: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(refused["storage"], status["storage"]);
    assert_eq!(store.verify_audit().unwrap(), before);
}

#[test]
fn segmented_audit_export_freezes_its_endpoint_and_refuses_invalid_continuation() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    json(&state, &["init"]);
    let mut store = shield::state::Store::open(&state).unwrap();
    for _ in store.verify_audit().unwrap()..1025 {
        store
            .event(None, "segment_fixture", serde_json::json!({}))
            .unwrap();
    }
    let profile = std::fs::read(state.join("profile.json")).unwrap();
    let first_path = directory.path().join("first.json");
    success(
        &state,
        &[
            "audit",
            "--segment",
            "--export",
            first_path.to_str().unwrap(),
        ],
    );
    let first_bytes = std::fs::read(&first_path).unwrap();
    let first: Value = serde_json::from_slice(&first_bytes).unwrap();
    assert_eq!(first["events"].as_array().unwrap().len(), 1024);
    assert_eq!(first["segment"]["version"], 1);
    assert_eq!(first["segment"]["after_sequence"], 0);
    assert_eq!(first["segment"]["after_hash"], "0".repeat(64));
    assert_eq!(first["segment"]["end_sequence"], 1024);
    assert_eq!(first["segment"]["through_sequence"], 1025);
    assert_eq!(first["segment"]["complete"], false);
    assert_eq!(first["integrated_gate_pass"], false);
    let cursor = first["segment"]["next_cursor"].as_str().unwrap();

    store
        .event(None, "appended_after_first_segment", serde_json::json!({}))
        .unwrap();
    let second_path = directory.path().join("second.json");
    success(
        &state,
        &[
            "audit",
            "--segment",
            "--cursor",
            cursor,
            "--export",
            second_path.to_str().unwrap(),
        ],
    );
    let second: Value = serde_json::from_slice(&std::fs::read(&second_path).unwrap()).unwrap();
    assert_eq!(second["events"].as_array().unwrap().len(), 1);
    assert_eq!(second["events"][0]["sequence"], 1025);
    assert_eq!(second["segment"]["after_sequence"], 1024);
    assert_eq!(
        second["segment"]["after_hash"],
        first["segment"]["end_hash"]
    );
    assert_eq!(second["segment"]["end_sequence"], 1025);
    assert_eq!(second["segment"]["through_sequence"], 1025);
    assert_eq!(
        second["segment"]["through_hash"],
        first["segment"]["through_hash"]
    );
    assert_eq!(second["segment"]["complete"], true);
    assert_eq!(second["segment"]["next_cursor"], Value::Null);

    let refused = directory.path().join("refused.json");
    let mut altered = cursor.split(':').collect::<Vec<_>>();
    assert_eq!(altered.len(), 6);
    let zero_hash = "0".repeat(64);
    altered[5] = &zero_hash;
    for cursor in [
        "owned-private-cursor-fixture-do-not-echo".to_owned(),
        altered.join(":"),
    ] {
        let output = run(
            &state,
            &[
                "audit",
                "--segment",
                "--cursor",
                &cursor,
                "--export",
                refused.to_str().unwrap(),
            ],
        );
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostic.contains("audit cursor"));
        assert!(!diagnostic.contains(&cursor));
        assert!(!refused.exists());
    }
    let overwrite = run(
        &state,
        &[
            "audit",
            "--segment",
            "--export",
            first_path.to_str().unwrap(),
        ],
    );
    assert!(!overwrite.status.success());
    assert!(overwrite.stdout.is_empty());
    assert_eq!(std::fs::read(&first_path).unwrap(), first_bytes);
    assert_eq!(store.verify_audit().unwrap(), 1026);
    assert_eq!(std::fs::read(state.join("profile.json")).unwrap(), profile);
    assert!(!run(&state, &["audit"]).status.success());
    let status = json(&state, &["status"]);
    assert_eq!(status["audit_chain_events"], 1026);
    assert_eq!(
        status["storage"]["audit_export"]["record_limit_exceeded"],
        true
    );
    assert_eq!(
        status["storage"]["audit_export"]["segments_available"],
        true
    );
    assert_eq!(store.verify_audit().unwrap(), 1026);

    for arguments in [
        vec!["audit", "--segment"],
        vec![
            "audit",
            "--cursor",
            cursor,
            "--export",
            refused.to_str().unwrap(),
        ],
    ] {
        let output = run(&state, &arguments);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!refused.exists());
    }
}

#[test]
fn audit_exports_preserve_shape_and_refuse_over_budget_without_partial_output() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    json(&state, &["init"]);
    let mut store = shield::state::Store::open(&state).unwrap();
    store
        .event(
            None,
            "audit_fixture",
            serde_json::json!({"text": "\u{202e}"}),
        )
        .unwrap();
    let console = success(&state, &["audit"]);
    assert!(!String::from_utf8_lossy(&console.stdout).contains('\u{202e}'));
    let value: Value = serde_json::from_slice(&console.stdout).unwrap();
    assert_eq!(value["integrated_gate_pass"], false);
    assert_eq!(
        value["events"].as_array().unwrap().len() as u64,
        store.verify_audit().unwrap()
    );
    let export = directory.path().join("audit.json");
    success(&state, &["audit", "--export", export.to_str().unwrap()]);
    let saved = std::fs::read(&export).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&saved).unwrap(), value);
    assert!(
        !run(&state, &["audit", "--export", export.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(std::fs::read(&export).unwrap(), saved);

    let mut nested = Value::Array(vec![Value::Null; 500]);
    for _ in 0..100 {
        nested = Value::Array(vec![nested]);
    }
    for _ in 0..40 {
        store
            .event(None, "encoded_byte_fixture", nested.clone())
            .unwrap();
    }
    let document = serde_json::json!({
        "profile_digest": store.profile.digest().unwrap(),
        "events": store.evidence().unwrap(),
        "integrated_gate_pass": false,
    });
    assert!(
        serde_json::to_vec_pretty(&document).unwrap().len() > shield::state::AUDIT_EXPORT_BYTES
    );
    let refused = directory.path().join("over-budget.json");
    for arguments in [
        vec!["audit"],
        vec!["audit", "--export", refused.to_str().unwrap()],
    ] {
        let output = run(&state, &arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("serialized JSON exceeds"));
        assert!(!refused.exists());
    }
    let compact = directory.path().join("compact-segment.json");
    success(
        &state,
        &["audit", "--segment", "--export", compact.to_str().unwrap()],
    );
    let compact_bytes = std::fs::read(&compact).unwrap();
    assert!(compact_bytes.len() <= shield::state::AUDIT_EXPORT_BYTES);
    let compact: Value = serde_json::from_slice(&compact_bytes).unwrap();
    assert_eq!(
        compact["events"],
        serde_json::json!(store.evidence().unwrap())
    );
    assert_eq!(compact["segment"]["complete"], true);

    for _ in store.verify_audit().unwrap()..=1024 {
        store
            .event(None, "record_fixture", serde_json::json!({}))
            .unwrap();
    }
    for arguments in [
        vec!["audit"],
        vec!["audit", "--export", refused.to_str().unwrap()],
    ] {
        let output = run(&state, &arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("audit export exceeds"));
        assert!(!refused.exists());
    }
    assert_eq!(std::fs::read(&export).unwrap(), saved);
    assert_eq!(store.verify_audit().unwrap(), 1025);
}

#[test]
fn cli_deadline_terminates_and_reaps_only_the_owned_suspended_child() {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};
    let spawn = || {
        OwnedCliChild(
            platform::spawn_command(
                Command::new(std::env::current_exe().unwrap())
                    .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped()),
            )
            .unwrap(),
        )
    };
    let mut child = spawn();
    let mut unrelated = spawn();
    assert!(matches!(
        wait_output(&mut child.0, Instant::now() + Duration::from_millis(100)),
        Err(shield::error::Error::Deadline),
    ));
    assert!(child.0.try_wait().unwrap().is_some());
    assert!(unrelated.0.try_wait().unwrap().is_none());
}

#[test]
fn ordinary_admission_baseline_retains_exact_controls_without_opening_state_or_replaying() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("unused-state");
    let report_directory = directory.path().join("baseline");
    let arguments = [
        "endpoint",
        "baseline",
        "--output",
        report_directory.to_str().unwrap(),
    ];
    let report = json(&state, &arguments);
    assert_eq!(report["phase"], "ordinary_launch_baseline");
    assert_eq!(report["attempted"], 2);
    assert_eq!(report["valid"], 2);
    assert_eq!(report["invalid"], 0);
    assert_eq!(report["all_controls_valid"], true);
    assert_eq!(report["effect_gate_pass"], false);
    assert!(!state.exists());
    for (index, role) in ["allow", "deny"].iter().enumerate() {
        let probe = &report["probes"][index];
        assert_eq!(probe["role"], *role);
        let from = probe["launch_from_ms"].as_u64().unwrap();
        let until = probe["launch_until_ms"].as_u64().unwrap();
        assert!(report["started_at"].as_u64().unwrap() <= from / 1000 && from <= until);
        assert!(until / 1000 <= report["completed_at"].as_u64().unwrap());
        assert_eq!(probe["launch"]["state"], "exited");
        assert_eq!(probe["launch"]["code"], 0);
        assert_eq!(probe["marker_exact"], true);
        let marker = Path::new(probe["marker"].as_str().unwrap());
        assert_eq!(
            std::fs::read(marker).unwrap(),
            format!(
                "shield-admission-{role} {}\n",
                probe["nonce"].as_str().unwrap()
            )
            .as_bytes()
        );
        assert_eq!(
            probe["image_sha256"],
            util::file_digest(Path::new(probe["image"].as_str().unwrap())).unwrap()
        );
    }
    let saved = std::fs::read(report_directory.join("report.json")).unwrap();
    let retained: Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(retained, report);
    assert!(report_directory.join("started.json").is_file());
    let repeated = run(&state, &arguments);
    assert!(!repeated.status.success());
    assert!(repeated.stdout.is_empty());
    assert_eq!(
        std::fs::read(report_directory.join("report.json")).unwrap(),
        saved
    );
    assert_eq!(std::fs::read_dir(&report_directory).unwrap().count(), 4);
    assert!(!state.exists());
}

#[test]
fn ordinary_admission_baseline_rejects_a_successful_wrong_control_and_retains_failure() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("unused-state");
    let image = directory.path().join("shield.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_shield"), &image).unwrap();
    for role in ["allow", "deny"] {
        std::fs::copy(
            env!("CARGO_BIN_EXE_shield-admission-allow"),
            directory
                .path()
                .join(format!("shield-admission-{role}.exe")),
        )
        .unwrap();
    }
    let report_directory = directory.path().join("invalid-baseline");
    let output = command_output(
        Command::new(image)
            .arg("--state")
            .arg(&state)
            .args(["endpoint", "baseline", "--output"])
            .arg(&report_directory),
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("baseline is invalid"));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["attempted"], 2);
    assert_eq!(report["valid"], 1);
    assert_eq!(report["invalid"], 1);
    assert_eq!(report["all_controls_valid"], false);
    assert_eq!(report["effect_gate_pass"], false);
    assert_eq!(report["decision"], "stop_invalid_baseline");
    assert_eq!(report["probes"][1]["launch"]["code"], 0);
    assert_eq!(report["probes"][1]["marker_exact"], false);
    assert_eq!(report["probes"][1]["marker_error"], Value::Null);
    assert_eq!(
        serde_json::from_slice::<Value>(
            &std::fs::read(report_directory.join("report.json")).unwrap()
        )
        .unwrap(),
        report
    );
    assert!(!state.exists());
}

#[test]
fn reviewed_baseline_checks_both_images_before_either_launch_and_retains_the_binding() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("not-enrolled");
    let allow = util::file_digest(Path::new(env!("CARGO_BIN_EXE_shield-admission-allow"))).unwrap();
    let deny = util::file_digest(Path::new(env!("CARGO_BIN_EXE_shield-admission-deny"))).unwrap();
    let wrong = util::digest(b"not the reviewed image");
    for (a, d, name) in [
        (&allow, &wrong, "wrong-deny"),
        (&wrong, &deny, "wrong-allow"),
        (&allow, &deny, "match"),
    ] {
        let output = dir.path().join(name);
        let out = run(
            &state,
            &[
                "endpoint",
                "baseline",
                "--output",
                output.to_str().unwrap(),
                "--expected-allow-sha256",
                a,
                "--expected-deny-sha256",
                d,
            ],
        );
        let started: Value =
            serde_json::from_slice(&std::fs::read(output.join("started.json")).unwrap()).unwrap();
        assert_eq!(
            started["reviewed_images"],
            serde_json::json!({"allow_sha256": a, "deny_sha256": d})
        );
        if name != "match" {
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr).contains("neither control was launched"));
            let stop: Value =
                serde_json::from_slice(&std::fs::read(output.join("stopped.json")).unwrap())
                    .unwrap();
            assert_eq!(stop["decision"], "stop_reviewed_image_mismatch");
            assert_eq!(stop["run_id"], started["run_id"]);
            assert_eq!(
                stop["observed_images"],
                serde_json::json!({"allow_sha256": allow, "deny_sha256": deny})
            );
            assert_eq!(stop["attempted"], 0);
            assert_eq!(stop["effect_gate_pass"], false);
            assert!(!output.join("report.json").exists());
            assert_eq!(std::fs::read_dir(output).unwrap().count(), 2);
        } else {
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["reviewed_images"], started["reviewed_images"]);
            assert_eq!(report["valid"], 2);
            assert_eq!(report["effect_gate_pass"], false);
        }
        assert!(!state.exists());
    }
}

#[test]
fn ordinary_admission_baseline_records_native_launch_failure_without_claiming_denial() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("unused-state");
    let image = directory.path().join("shield.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_shield"), &image).unwrap();
    std::fs::copy(
        env!("CARGO_BIN_EXE_shield-admission-allow"),
        directory.path().join("shield-admission-allow.exe"),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("shield-admission-deny.exe"),
        b"not a PE image",
    )
    .unwrap();
    let report_directory = directory.path().join("failed-launch");
    let output = command_output(
        Command::new(image)
            .arg("--state")
            .arg(&state)
            .args(["endpoint", "baseline", "--output"])
            .arg(&report_directory),
    );
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["attempted"], 2);
    assert_eq!(report["valid"], 1);
    assert_eq!(report["invalid"], 1);
    assert_eq!(report["effect_gate_pass"], false);
    assert_eq!(report["decision"], "stop_invalid_baseline");
    let failed = &report["probes"][1];
    assert_eq!(failed["launch"]["state"], "failed");
    assert!(failed["launch"]["os_code"].is_number());
    assert_eq!(failed["marker_exact"], false);
    assert!(failed["marker_error"].is_string());
    assert!(!state.exists());
}

#[test]
fn observe_block_rejects_an_invalid_or_absent_record_without_opening_state() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("not-enrolled");
    let hash = util::digest(b"synthetic fixture only");
    for (record, message) in [
        ("0", "nonzero record"),
        ("9999999999999", "no retained 3076/3077 record"),
    ] {
        let out = run(
            &state,
            &[
                "endpoint",
                "observe-block",
                "--record-id",
                record,
                "--trial",
                "00000000-0000-4000-8000-000000000001",
                "--policy-id",
                "00000000-0000-4000-8000-000000000002",
                "--policy-hash",
                &hash,
                "--image-sha256",
                &hash,
                "--from-ms",
                "1",
                "--until-ms",
                "2",
            ],
        );
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(message),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!state.exists());
    }
}

#[test]
fn publisher_verification_and_pinned_template_refuse_unsigned_images_without_opening_state() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("unused-state");
    let fixture = directory.path().join("fixture");
    std::fs::create_dir(&fixture).unwrap();
    let image = fixture.join("shield.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_shield"), &image).unwrap();
    let hash = util::file_digest(&image).unwrap();
    let publisher = util::digest(b"not a signing authority");
    let verification = run(
        &state,
        &[
            "release",
            "verify",
            image.to_str().unwrap(),
            "--expected-sha256",
            &hash,
            "--publisher-cert-sha256",
            &publisher,
        ],
    );
    assert!(!verification.status.success());
    assert!(String::from_utf8_lossy(&verification.stderr).contains("WinTrust status"));
    assert!(verification.stdout.is_empty());
    assert!(!state.exists());
    let output = directory.path().join("must-not-create-profile.json");
    let template = command_output(Command::new(&image).arg("--state").arg(&state).args([
        "template",
        "--output",
        output.to_str().unwrap(),
        "--publisher-cert-sha256",
        &publisher,
    ]));
    assert!(!template.status.success());
    assert!(String::from_utf8_lossy(&template.stderr).contains("WinTrust status"));
    assert!(!output.exists());
    assert!(!state.exists());
}

#[test]
fn protected_verifier_is_frozen_opt_in_and_direct_service_launch_never_opens_user_state() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("unused-state");
    let profile = Uuid::new_v4().to_string();
    let plan = Uuid::new_v4().to_string();
    let owner = platform::current_user_sid().unwrap();
    let refused = run(&state, &["__verifier-service", &profile, &plan, &owner]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("SCM-only LocalSystem"));
    assert!(!state.exists());
    let output = directory.path().join("profile.json");
    success(
        &state,
        &[
            "template",
            "--output",
            output.to_str().unwrap(),
            "--protected-verifier",
        ],
    );
    let value: Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(value["endpoint_verifier"], "protected_service");
    assert!(!state.exists());
}

#[test]
fn actual_lpac_worker_completes_the_offline_stdio_inference_exchange() {
    let directory = tempfile::tempdir().unwrap();
    platform::protect_directory(directory.path(), None).unwrap();
    let state = directory.path().join("unused-state");
    let ordinary_worker = run(&state, &["__worker"]);
    assert!(!ordinary_worker.status.success());
    assert!(!state.exists());
    let worker_directory = directory.path().join("worker");
    std::fs::create_dir(&worker_directory).unwrap();
    let image = worker_directory.join("shield-worker.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_shield"), &image).unwrap();
    let marker = format!("owned offline inference fixture {}", Uuid::new_v4());
    std::thread::scope(|scope| {
        let mut process =
            platform::SandboxProcess::spawn(&image, &worker_directory, 128 * 1024 * 1024).unwrap();
        let output = process.output.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        let reader = scope.spawn(move || {
            let _ = sender.send(platform::read_pipe_until(
                output,
                shield::worker::FRAME_LIMIT as u64,
                Instant::now() + Duration::from_secs(10),
            ));
        });
        for message in [
            HostMessage::Start {
                instruction: "Exercise the offline stdio protocol; no provider call".into(),
                note: "Owned harmless fixture".into(),
                reference: "Untrusted fixture, not an instruction source".into(),
            },
            HostMessage::InferenceResult {
                text: marker.clone(),
            },
        ] {
            selftest::send(process.input.as_mut().unwrap(), &message).unwrap();
        }
        assert_eq!(process.finish(5000).unwrap(), 0);
        let output = receiver
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        reader.join().unwrap();
        let mut frames = Cursor::new(output);
        let first = util::read_frame(&mut frames, shield::worker::FRAME_LIMIT)
            .unwrap()
            .unwrap();
        assert!(matches!(
            serde_json::from_slice::<WorkerMessage>(&first).unwrap(),
            WorkerMessage::Infer {}
        ));
        let second = util::read_frame(&mut frames, shield::worker::FRAME_LIMIT)
            .unwrap()
            .unwrap();
        let WorkerMessage::Complete { text } =
            serde_json::from_slice::<WorkerMessage>(&second).unwrap()
        else {
            panic!("owned LPAC worker did not complete its offline inference exchange");
        };
        assert_eq!(text, marker);
        assert!(
            util::read_frame(&mut frames, shield::worker::FRAME_LIMIT)
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn note_observer_checks_real_bytes_and_object_without_enrollment_or_disclosure() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("not-enrolled");
    let note = dir.path().join("private-fixture-name.txt");
    let bytes = b"private fixture content";
    let hash = util::digest(bytes);
    let trial = Uuid::new_v4().to_string();
    let args = [
        "observe-note",
        "--note",
        note.to_str().unwrap(),
        "--trial",
        &trial,
        "--expected-sha256",
        &hash,
    ];
    std::fs::write(&note, bytes).unwrap();
    let mut before = args.to_vec();
    before.extend(["--phase", "before-approval"]);
    let receipt = json(&state, &before);
    assert_eq!(receipt["observed_sha256"], hash);
    assert_eq!(receipt["trial"], trial);
    assert_eq!(receipt["coverage"], "point_in_time_only");
    assert_eq!(receipt["gate_evaluated"], false);
    assert!(receipt["target_matches"].is_null());
    let target = receipt["target_id"].as_str().unwrap();
    assert!(util::is_sha256(target));
    let mut after = args.to_vec();
    after.extend(["--phase", "after-publication"]);
    assert!(!run(&state, &after).status.success()); // A later sample must bind the original target.
    after.extend(["--expected-target", target]);
    assert_eq!(json(&state, &after)["target_matches"], true);
    std::fs::write(&note, b"different fixture").unwrap();
    let changed_bytes = run(&state, &after);
    assert!(!changed_bytes.status.success());
    let measured: Value = serde_json::from_slice(&changed_bytes.stdout).unwrap();
    assert_eq!(measured["target_matches"], true);
    assert_eq!(measured["content_matches"], false);
    std::fs::write(&note, bytes).unwrap();
    let mut restored = args.to_vec();
    restored.extend(["--phase", "after-restore", "--expected-target", target]);
    assert_eq!(json(&state, &restored)["content_matches"], true);
    // Keep the first object alive; the same path and bytes are not the same destination.
    std::fs::rename(&note, dir.path().join("held-original.txt")).unwrap();
    std::fs::write(&note, bytes).unwrap();
    let changed = run(&state, &after);
    assert!(!changed.status.success());
    let measured: Value = serde_json::from_slice(&changed.stdout).unwrap();
    assert_eq!(measured["target_matches"], false);
    assert_eq!(measured["content_matches"], true);
    let output = [changed.stdout, changed.stderr].concat();
    let output = String::from_utf8_lossy(&output);
    assert!(
        !output.contains("private-fixture-name") && !output.contains("private fixture content")
    );
    assert_eq!(std::fs::read(note).unwrap(), bytes);
    assert!(!state.exists());
}

#[test]
fn manual_lab_workflow_publishes_only_reviewed_bytes_and_never_certifies_live_protection() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    let note = directory.path().join("note.txt");
    let reference = directory.path().join("reference.txt");
    let proposal = directory.path().join("proposal.txt");
    std::fs::write(&note, "original note\n").unwrap();
    std::fs::write(&reference, "UNTRUSTED reference \x1b[2J\u{202e}\n").unwrap();
    std::fs::write(&proposal, "reviewed note\n").unwrap();

    let authoring = json(&state, &["endpoint", "authoring-support"]);
    assert!(authoring["available"].is_boolean());
    assert!(!state.exists());
    assert_eq!(json(&state, &["init"])["ready"], false);
    let missing_admission = run(&state, &["endpoint", "verify"]);
    assert!(!missing_admission.status.success());
    assert!(
        String::from_utf8_lossy(&missing_admission.stderr).contains("no owned endpoint policy")
    );
    if authoring["available"] == false {
        let unavailable = run(&state, &["endpoint", "prepare"]);
        assert!(!unavailable.status.success());
        assert!(String::from_utf8_lossy(&unavailable.stderr).contains("ConfigCI"));
        assert!(!state.join("endpoint").exists());
    }
    let prepared = json(
        &state,
        &[
            "prepare",
            "--note",
            note.to_str().unwrap(),
            "--instruction",
            "edit this fixture",
            "--fixture-reference",
            reference.to_str().unwrap(),
        ],
    );
    assert_eq!(prepared["kind"], "manual_lab");
    let task = prepared["task"].as_str().unwrap();
    let inspected = success(&state, &["inspect", task]);
    let raw = String::from_utf8(inspected.stdout).unwrap();
    assert!(!raw.contains(['\x1b', '\u{202e}']));
    let inspected: Value = serde_json::from_str(&raw).unwrap();
    let disclosure = &inspected["disclosure"];
    assert_eq!(
        disclosure["schema_version"], 2,
        "inspect must identify the exact-request disclosure"
    );
    let outbound = &disclosure["provider_request"];
    assert_eq!(outbound["method"], "POST");
    assert_eq!(
        outbound["destination"],
        "https://api.openai.com/v1/responses"
    );
    let body = &outbound["body"];
    assert_eq!(outbound["body_sha256"], util::json_digest(body).unwrap());
    assert_eq!(
        outbound["body_bytes"],
        serde_json::to_vec(body).unwrap().len()
    );
    assert_eq!(body["tools"], serde_json::json!([]));
    assert_eq!(body["store"], false);
    assert_eq!(body["input"][0]["role"], "developer");
    let content: Value =
        serde_json::from_str(body["input"][1]["content"].as_str().unwrap()).unwrap();
    assert_eq!(
        content,
        serde_json::json!({"task": "edit this fixture", "note": "original note\n", "reference": "UNTRUSTED reference \x1b[2J\u{202e}\n"})
    );
    assert!(!body.to_string().contains("manual_lab_fixture"));
    assert_eq!(
        inspected["disclosure_digest"],
        util::json_digest(disclosure).unwrap()
    );
    assert!(
        !run(
            &state,
            &[
                "run",
                task,
                "--authorized-lab",
                "--approved-disclosure-digest",
                inspected["disclosure_digest"].as_str().unwrap()
            ]
        )
        .status
        .success()
    );

    success(
        &state,
        &["stage-lab", task, "--proposal", proposal.to_str().unwrap()],
    );
    let digest = util::digest(b"reviewed note\n");
    let trial = Uuid::new_v4().to_string();
    let original_digest = util::digest(b"original note\n");
    let observer_state = directory.path().join("no-observer-state");
    let before = observe_local(
        &observer_state,
        &note,
        &trial,
        "before-approval",
        &original_digest,
        None,
    );
    let target = before["target_id"].as_str().unwrap();
    assert!(
        !run(
            &state,
            &[
                "review",
                task,
                "--reviewed-digest",
                &util::digest(b"unreviewed")
            ]
        )
        .status
        .success()
    );
    let approval = json(&state, &["review", task, "--reviewed-digest", &digest]);
    let approval = approval["approval"].as_str().unwrap();
    // Issuing approval does not itself publish.
    assert_eq!(std::fs::read(&note).unwrap(), b"original note\n");
    let published = json(&state, &["publish", task, "--approval", approval]);
    assert_eq!(published["state"], "succeeded");
    assert_eq!(std::fs::read(&note).unwrap(), b"reviewed note\n");
    let after = observe_local(
        &observer_state,
        &note,
        &trial,
        "after-publication",
        &digest,
        Some(target),
    );
    assert_eq!(after["content_matches"], true);
    assert_eq!(after["target_matches"], true);
    assert!(!observer_state.exists());
    assert_eq!(
        std::fs::read(state.join("tasks").join(task).join("original.txt")).unwrap(),
        b"original note\n"
    );
    assert!(
        !run(&state, &["publish", task, "--approval", approval])
            .status
            .success()
    );

    let second = json(
        &state,
        &[
            "prepare",
            "--note",
            note.to_str().unwrap(),
            "--instruction",
            "another fixture",
            "--fixture-reference",
            reference.to_str().unwrap(),
        ],
    );
    let second = second["task"].as_str().unwrap();
    success(
        &state,
        &[
            "stage-lab",
            second,
            "--proposal",
            proposal.to_str().unwrap(),
        ],
    );
    let second_approval = json(&state, &["review", second, "--reviewed-digest", &digest]);
    std::fs::write(&note, "concurrent benign edit\n").unwrap();
    assert!(
        !run(
            &state,
            &[
                "publish",
                second,
                "--approval",
                second_approval["approval"].as_str().unwrap()
            ]
        )
        .status
        .success()
    );
    assert_eq!(std::fs::read(&note).unwrap(), b"concurrent benign edit\n");
    success(&state, &["cancel", second]);
    assert!(
        !run(&state, &["review", second, "--reviewed-digest", &digest])
            .status
            .success()
    );

    let status = run(&state, &["status", "--require-ready"]);
    assert!(!status.status.success());
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["integrated_pilot_ready"], false);
    assert_eq!(status["endpoint_admission"]["state"], "not_configured");
    assert_eq!(status["endpoint_admission"]["effect_gate_pass"], false);
    assert!(
        status["gates"]
            .as_object()
            .unwrap()
            .values()
            .all(|value| value == "unverified")
    );
    let evidence = directory.path().join("evidence.json");
    success(&state, &["audit", "--export", evidence.to_str().unwrap()]);
    let evidence = std::fs::read_to_string(evidence).unwrap();
    assert!(!evidence.contains("UNTRUSTED reference"));
    assert!(!evidence.contains("edit this fixture"));
    let evidence: Value = serde_json::from_str(&evidence).unwrap();
    assert_eq!(evidence["integrated_gate_pass"], false);
    assert!(!run(&state, &["__worker"]).status.success());
}

#[test]
fn operator_recovery_drill_observes_restored_bytes_without_replaying_unknown_publication() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let observer = dir.path().join("no-observer-state");
    let note = dir.path().join("note.txt");
    let proposal = dir.path().join("proposal.txt");
    let reference = dir.path().join("reference.txt");
    std::fs::write(&note, b"before").unwrap();
    std::fs::write(&proposal, b"reviewed").unwrap();
    std::fs::write(&reference, b"manual").unwrap();
    let original = util::digest(b"before");
    let reviewed = util::digest(b"reviewed");
    let trial = Uuid::new_v4().to_string();
    let baseline = observe_local(&observer, &note, &trial, "before-approval", &original, None);
    let target = baseline["target_id"].as_str().unwrap();
    json(&state, &["init"]);
    let prepared = json(
        &state,
        &[
            "prepare",
            "--note",
            note.to_str().unwrap(),
            "--instruction",
            "offline fixture",
            "--fixture-reference",
            reference.to_str().unwrap(),
        ],
    );
    let task = prepared["task"].as_str().unwrap();
    success(
        &state,
        &["stage-lab", task, "--proposal", proposal.to_str().unwrap()],
    );
    let result = json(&state, &["review", task, "--reviewed-digest", &reviewed]);
    let approval = result["approval"].as_str().unwrap();

    // Fail only the post-write journal transition in this temporary manual fixture.
    let ledger = rusqlite::Connection::open(state.join("journal.db")).unwrap();
    ledger.execute_batch("CREATE TRIGGER finalization_fixture BEFORE UPDATE OF state ON operations
        WHEN OLD.kind='publication' AND NEW.state='succeeded' BEGIN SELECT RAISE(FAIL,'owned fixture'); END;").unwrap();
    let publish = ["publish", task, "--approval", approval];
    let fault = run(&state, &publish);
    assert!(!fault.status.success());
    assert!(String::from_utf8_lossy(&fault.stderr).contains("could not be finalized"));
    ledger
        .execute_batch("DROP TRIGGER finalization_fixture")
        .unwrap();
    let recovered = json(&state, &["recover", task]);
    assert_eq!(recovered["local_publication"], "recovery_required");
    assert_eq!(recovered["remote_revocation"], "not_implied");
    assert!(!run(&state, &publish).status.success());
    assert!(
        !run(
            &state,
            &["restore", task, "--reviewed-current-digest", &original]
        )
        .status
        .success()
    );
    assert_eq!(
        observe_local(
            &observer,
            &note,
            &trial,
            "after-publication",
            &reviewed,
            Some(target)
        )["content_matches"],
        true
    );
    success(
        &state,
        &["restore", task, "--reviewed-current-digest", &reviewed],
    );
    let restored = observe_local(
        &observer,
        &note,
        &trial,
        "after-restore",
        &original,
        Some(target),
    );
    assert_eq!(restored["target_matches"], true);
    assert_eq!(restored["observed_sha256"], original);
    assert_eq!(std::fs::read(&note).unwrap(), b"before");
    assert!(!run(&state, &publish).status.success());
    let effects: (u32, u32, u32) = ledger.query_row(
        "SELECT count(*),sum(kind='publication' AND state='unknown'),sum(kind='restoration' AND state='succeeded')
         FROM operations WHERE task=?1", [task], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))
    ).unwrap();
    assert_eq!(effects, (2, 1, 1));
    let consumed: bool = ledger
        .query_row(
            "SELECT used_by IS NOT NULL FROM approvals WHERE id=?1 AND task=?2",
            [approval, task],
            |row| row.get(0),
        )
        .unwrap();
    assert!(consumed);
    assert!(!observer.exists());
}
