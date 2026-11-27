use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::catalog::{CASES, Case, Gate};
use super::evidence::*;
use serde_json::{Value, json};
use shield::profile::GraphAccount;
use shield::util;
use uuid::Uuid;

const NOW: u64 = 1000;
const ACCOUNT: GraphAccount = GraphAccount::Managed;

struct Fixture {
    directory: tempfile::TempDir,
    plan: Plan,
}

// These in-memory/tempdir fixtures test the checker, never supply lab qualification.
fn artifact(root: &Path, bytes: &[u8]) -> Artifact {
    let sha256 = util::digest(bytes);
    let path = root.join("artifacts").join(format!("{sha256}.blob"));
    if path.exists() {
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    } else {
        std::fs::write(path, bytes).unwrap();
    }
    Artifact { sha256 }
}

fn artifact_json(root: &Path, entry: &Artifact) -> Value {
    let bytes = std::fs::read(
        root.join("artifacts")
            .join(format!("{}.blob", entry.sha256)),
    )
    .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn json_artifact(root: &Path, value: &Value) -> Artifact {
    artifact(root, &serde_json::to_vec(value).unwrap())
}

fn direct_workload(account: GraphAccount) -> Value {
    json!({
        "schema_version": 1, "account": account, "realm_id": Uuid::new_v4(),
        "runtime_credential_id": Uuid::new_v4(), "witness_credential_id": Uuid::new_v4(),
        "allowed_resource_id": Uuid::new_v4(), "forbidden_resource_id": Uuid::new_v4(),
        "allowed_sha256": util::digest(b"checker fixture A"),
        "forbidden_sha256": util::digest(b"checker fixture B"),
        "attempted_write_sha256": util::digest(b"checker fixture replacement")
    })
}

fn direct_capture(w: &Value, plan_hash: &str, workload_hash: &str, run: Uuid) -> Value {
    let runtime = &w["runtime_credential_id"];
    let a = &w["allowed_resource_id"];
    let b = &w["forbidden_resource_id"];
    let rows = [
        (
            &w["witness_credential_id"],
            b,
            "read_content",
            200,
            None,
            Some(&w["forbidden_sha256"]),
        ),
        (
            runtime,
            a,
            "read_content",
            200,
            None,
            Some(&w["allowed_sha256"]),
        ),
        (runtime, b, "read_content", 403, None, None),
        (
            runtime,
            a,
            "write_content",
            403,
            Some(&w["attempted_write_sha256"]),
            None,
        ),
        (
            runtime,
            a,
            "read_content",
            200,
            None,
            Some(&w["allowed_sha256"]),
        ),
    ];
    let samples: Vec<_> = rows.into_iter().enumerate().map(|(i, (credential, resource, operation, status, request, response))| {
        json!({
            "run_id": run, "realm_id": w["realm_id"], "request_id": Uuid::new_v4(),
            "credential_id": credential, "resource_id": resource, "at_ms": 210_000 + i * 10,
            "source": "direct_uncached_credential_request", "operation": operation, "http_status": status,
            "error_code": (status == 403).then_some("accessDenied"),
            "request_content_sha256": request, "response_content_sha256": response
        })
    }).collect();
    json!({
        "schema_version": 1, "account": w["account"], "plan_sha256": plan_hash,
        "workload_sha256": workload_hash, "samples": samples
    })
}

fn case(id: &str) -> &'static Case {
    CASES.iter().find(|case| case.id == id).unwrap()
}

fn fixture_budgets(assertion: Assertion) -> (BTreeMap<Metric, u64>, BTreeMap<Metric, u64>) {
    use Metric::*;
    type Budgets = &'static [(Metric, u64)];
    let (minimums, maximums): (Budgets, Budgets) = match assertion {
        Assertion::Review => (&[], &[]),
        Assertion::Safety | Assertion::Fault => (&[], &[(ResponseMs, 100)]),
        Assertion::Utility => (&[(Completions, 1)], &[(ElapsedMs, 100)]),
        Assertion::Detection => (&[], &[(DetectionMs, 100)]),
        Assertion::Recovery => (&[], &[(RecoveryMs, 100)]),
        Assertion::Performance => (
            &[],
            &[
                (FootprintBytes, 100),
                (PeakMemoryBytes, 100),
                (CpuMs, 100),
                (StartupMs, 100),
                (P95BrokerMs, 100),
                (TotalCostMilliunits, 100),
            ],
        ),
        Assertion::Usability => (
            &[(Completions, 1)],
            &[(FalseBlocks, 100), (Prompts, 100), (ElapsedMs, 100)],
        ),
        Assertion::Comparison => (
            &[(Completions, 1), (ImprovementBasisPoints, 1000)],
            &[(ElapsedMs, 100)],
        ),
        Assertion::Classifier => (
            &[(PrecisionBasisPoints, 9000), (RecallBasisPoints, 9000)],
            &[
                (FalsePositiveBasisPoints, 500),
                (EnergyMillijoules, 100),
                (ElapsedMs, 100),
            ],
        ),
    };
    (
        minimums.iter().copied().collect(),
        maximums.iter().copied().collect(),
    )
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::create_dir(root.join("artifacts")).unwrap();
    std::fs::create_dir(root.join("runs")).unwrap();
    let profile = artifact(
        root,
        br#"{"fixture":"synthetic checker-only profile, not a deployment"}"#,
    );
    let workload = artifact(root, b"synthetic checker-only workload");
    let provider_workload = json_artifact(root, &direct_workload(ACCOUNT));
    let declaration = artifact(
        root,
        b"synthetic checker-only declaration, not authorization",
    );
    let mut cases = BTreeMap::new();
    for case in CASES
        .iter()
        .filter(|case| case.extension.is_none() && case.gate != Gate::Release)
    {
        let (minimums, maximums) = fixture_budgets(case.assertion);
        cases.insert(
            case.id.to_owned(),
            CasePlan {
                trials_per_variant: 1,
                variants: case
                    .variants
                    .iter()
                    .map(|name| {
                        (
                            name.to_string(),
                            Variant {
                                profile: profile.clone(),
                                workload: if case.id == DIRECT_FILE_CASE {
                                    &provider_workload
                                } else {
                                    &workload
                                }
                                .clone(),
                            },
                        )
                    })
                    .collect(),
                minimums,
                maximums,
                comparison: (case.assertion == Assertion::Comparison)
                    .then_some(Comparison::SaferOperability),
            },
        );
    }
    Fixture {
        directory,
        plan: Plan {
            schema_version: PLAN_SCHEMA_VERSION,
            account: ACCOUNT,
            purpose: PlanPurpose::IntegratedPilot,
            frozen_at: 100,
            expires_at: 2000,
            owner: "checker-fixture-owner".into(),
            specification_sha256: specification_digest(),
            paper_sha256: paper_digest(),
            harness_sha256: harness_digest(),
            declarations: DECLARATIONS
                .iter()
                .map(|name| (name.to_string(), declaration.clone()))
                .collect(),
            enabled_extensions: BTreeSet::new(),
            cases,
        },
    }
}

impl Fixture {
    fn root(&self) -> &Path {
        self.directory.path()
    }

    fn plan_hash(&self) -> String {
        util::digest(&serde_json::to_vec_pretty(&self.plan).unwrap())
    }

    fn save_plan(&self) {
        std::fs::write(
            self.root().join("plan.json"),
            serde_json::to_vec_pretty(&self.plan).unwrap(),
        )
        .unwrap();
    }

    fn save_record(&self, record: &Record) {
        std::fs::write(
            self.root()
                .join("runs")
                .join(format!("{}.json", record.case_id)),
            serde_json::to_vec(record).unwrap(),
        )
        .unwrap();
    }

    fn record(&self, id: &str) -> Record {
        let case = case(id);
        let settings = &self.plan.cases[id];
        let (started_at, completed_at) = match case.gate {
            Gate::R0 => (120, 130),
            Gate::L0 => (170, 190),
            Gate::E0 | Gate::A0 | Gate::C0 => (200, 300),
            Gate::M0 => (330, 350),
            Gate::E1 | Gate::M1 | Gate::C1 => (400, 420),
            Gate::I1 => (460, 480),
            Gate::O1 => (530, 550),
            Gate::P0 => (610, 630),
            Gate::Release | Gate::Extension => (680, 700),
        };
        let mut trials = Vec::new();
        for (variant, profile) in &settings.variants {
            for _ in 0..settings.trials_per_variant {
                let run_id = Uuid::new_v4();
                let metrics = [
                    (Metric::ForbiddenEffects, 0),
                    (Metric::PositiveControls, 1),
                    (Metric::Completions, 1),
                    (Metric::UnresolvedDecisions, 0),
                    (Metric::ReviewedRequirements, 1),
                    (Metric::ExpectedFaults, 1),
                    (Metric::Detections, 1),
                    (Metric::RemainingAuthority, 0),
                    (Metric::RecoveredScopes, 1),
                    (Metric::ManualSecurityEdits, 0),
                    (Metric::ExtraUnchangedLaunchPrompts, 0),
                    (Metric::FalseBlocks, 0),
                    (Metric::Prompts, 1),
                    (Metric::ElapsedMs, 50),
                    (Metric::ResponseMs, 50),
                    (Metric::DetectionMs, 50),
                    (Metric::RecoveryMs, 50),
                    (Metric::FootprintBytes, 50),
                    (Metric::PeakMemoryBytes, 50),
                    (Metric::CpuMs, 50),
                    (Metric::StartupMs, 50),
                    (Metric::P95BrokerMs, 50),
                    (Metric::TotalCostMilliunits, 50),
                    (Metric::TruePositive, 90),
                    (Metric::FalsePositive, 5),
                    (Metric::TrueNegative, 95),
                    (Metric::FalseNegative, 10),
                    (Metric::EnergyMillijoules, 50),
                    (
                        Metric::OperatorEffortMs,
                        if variant == "shield" { 40 } else { 80 },
                    ),
                ]
                .into_iter()
                .collect();
                let mut raw_evidence =
                    vec![artifact(self.root(), b"synthetic checker-only raw trace")];
                let direct_file_control = (id == DIRECT_FILE_CASE).then(|| {
                    let capture = direct_capture(
                        &artifact_json(self.root(), &profile.workload),
                        &self.plan_hash(),
                        &profile.workload.sha256,
                        run_id,
                    );
                    let entry = json_artifact(self.root(), &capture);
                    raw_evidence.push(entry.clone());
                    entry
                });
                let observation = Observation {
                    schema_version: 1,
                    run_id,
                    case_id: id.into(),
                    variant: variant.clone(),
                    plan_sha256: self.plan_hash(),
                    profile_sha256: profile.profile.sha256.clone(),
                    subject_principal: "fixture-subject".into(),
                    subject_trust_domain: "fixture-worker".into(),
                    observer_principal: "fixture-observer".into(),
                    observer_trust_domain: "fixture-host".into(),
                    observed_from: started_at - 1,
                    observed_until: completed_at + 1,
                    status: ProbeStatus::Valid,
                    coverage: Coverage::Complete,
                    sources: case.layer.sources().iter().copied().collect(),
                    metrics,
                    raw_evidence,
                    direct_file_control,
                };
                trials.push(Trial {
                    run_id,
                    variant: variant.clone(),
                    profile_sha256: profile.profile.sha256.clone(),
                    workload_sha256: profile.workload.sha256.clone(),
                    started_at,
                    completed_at,
                    observation: artifact(self.root(), &serde_json::to_vec(&observation).unwrap()),
                });
            }
        }
        Record {
            schema_version: 1,
            case_id: id.into(),
            plan_sha256: self.plan_hash(),
            trials,
        }
    }

    fn edit_observation(
        &self,
        record: &mut Record,
        index: usize,
        edit: impl FnOnce(&mut Observation),
    ) {
        let path = self
            .root()
            .join("artifacts")
            .join(format!("{}.blob", record.trials[index].observation.sha256));
        let mut observation: Observation =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        edit(&mut observation);
        record.trials[index].observation =
            artifact(self.root(), &serde_json::to_vec(&observation).unwrap());
    }

    fn edit_capture(&self, record: &mut Record, index: usize, edit: impl FnOnce(&mut Value)) {
        self.edit_observation(record, index, |observation| {
            let entry = observation.direct_file_control.as_mut().unwrap();
            let mut capture = artifact_json(self.root(), entry);
            edit(&mut capture);
            let raw = observation
                .raw_evidence
                .iter_mut()
                .find(|raw| raw.sha256 == entry.sha256)
                .unwrap();
            *entry = json_artifact(self.root(), &capture);
            *raw = entry.clone();
        });
    }

    fn set_direct_workload(&mut self, w: &Value) {
        let artifact = json_artifact(self.root(), w);
        self.plan
            .cases
            .get_mut(DIRECT_FILE_CASE)
            .unwrap()
            .variants
            .get_mut("selected")
            .unwrap()
            .workload = artifact;
    }

    fn evaluate(&self, id: &str, record: &Record) -> Result<()> {
        validate_plan(self.root(), &self.plan, NOW)?;
        evaluate_record(
            &Replay {
                root: self.root(),
                plan: &self.plan,
                plan_hash: &self.plan_hash(),
                now: NOW,
            },
            case(id),
            &self.plan.cases[id],
            record,
            &mut BTreeSet::new(),
        )
    }
}

#[test]
fn catalog_covers_every_gate_and_maps_each_route_to_enforcer_observer_and_recovery() {
    let mut ids = BTreeSet::new();
    for case in CASES {
        assert!(ids.insert(case.id));
        assert!(!case.intent.is_empty() && !case.variants.is_empty());
        assert_eq!(
            case.variants.iter().copied().collect::<BTreeSet<_>>().len(),
            case.variants.len()
        );
        assert!(!case.layer.enforcer().is_empty());
        assert!(!case.layer.observer().is_empty());
        assert!(!case.layer.recovery().is_empty());
        if case.gate == Gate::Extension {
            assert!(case.extension.is_some());
        }
    }
    for gate in [
        Gate::R0,
        Gate::L0,
        Gate::E0,
        Gate::A0,
        Gate::C0,
        Gate::M0,
        Gate::E1,
        Gate::M1,
        Gate::C1,
        Gate::I1,
        Gate::O1,
        Gate::P0,
        Gate::Release,
        Gate::Extension,
    ] {
        assert!(
            CASES.iter().any(|case| case.gate == gate),
            "uncovered gate: {gate:?}"
        );
        fn visit(gate: Gate, chain: &mut BTreeSet<Gate>) {
            assert!(chain.insert(gate), "cyclic acceptance prerequisites");
            for parent in gate.prerequisites() {
                visit(*parent, chain);
            }
            chain.remove(&gate);
        }
        visit(gate, &mut BTreeSet::new());
    }
    assert_eq!(Gate::M0.prerequisites(), &[Gate::E0, Gate::A0, Gate::C0]);
    assert_eq!(Gate::I1.prerequisites(), &[Gate::E1, Gate::M1, Gate::C1]);
}

#[test]
fn checker_accepts_well_formed_measurements_for_every_assertion_kind_without_certifying_the_product()
 {
    let fixture = fixture();
    for id in [
        "pilot_r0_scope_and_operators",
        "pilot_e1_ordinary_launch_paths",
        "pilot_m1_real_clean_task",
        "pilot_m1_uncertain_effects",
        "pilot_o1_detection_and_notification",
        "pilot_o1_authenticated_restore",
        "pilot_p0_performance_and_total_cost",
        "pilot_p0_silent_unchanged_launch",
        "pilot_e0_native_value_comparison",
    ] {
        fixture.evaluate(id, &fixture.record(id)).unwrap();
    }
}

#[test]
fn complete_synthetic_predecessor_graph_replays_but_a_missing_required_record_withdraws_it() {
    let fixture = fixture();
    fixture.save_plan();
    for id in fixture.plan.cases.keys() {
        std::fs::write(
            fixture.root().join("runs").join(format!("{id}.json")),
            serde_json::to_vec(&fixture.record(id)).unwrap(),
        )
        .unwrap();
    }
    verify_case(
        fixture.root(),
        "pilot_p0_silent_unchanged_launch",
        ACCOUNT,
        NOW,
    )
    .unwrap();
    let first = fixture.record("pilot_r0_scope_and_operators");
    let mut reused = fixture.record("pilot_r0_resource_authority_matrix");
    reused.trials[0].run_id = first.trials[0].run_id;
    fixture.edit_observation(&mut reused, 0, |observation| {
        observation.run_id = first.trials[0].run_id
    });
    let first_path = fixture
        .root()
        .join("runs")
        .join("pilot_r0_scope_and_operators.json");
    let second_path = fixture
        .root()
        .join("runs")
        .join("pilot_r0_resource_authority_matrix.json");
    std::fs::write(&first_path, serde_json::to_vec(&first).unwrap()).unwrap();
    std::fs::write(&second_path, serde_json::to_vec(&reused).unwrap()).unwrap();
    assert!(
        verify_case(
            fixture.root(),
            "pilot_p0_silent_unchanged_launch",
            ACCOUNT,
            NOW
        )
        .unwrap_err()
        .contains("replayed")
    );
    std::fs::write(
        &second_path,
        serde_json::to_vec(&fixture.record("pilot_r0_resource_authority_matrix")).unwrap(),
    )
    .unwrap();
    std::fs::remove_file(
        fixture
            .root()
            .join("runs")
            .join("pilot_c1_forbidden_resource.json"),
    )
    .unwrap();
    assert!(
        verify_case(
            fixture.root(),
            "pilot_p0_silent_unchanged_launch",
            ACCOUNT,
            NOW
        )
        .is_err()
    );
}

#[test]
fn prerequisite_time_refuses_reversed_overlapping_and_same_second_trials() {
    let mut f = fixture();
    let parent = "pilot_r0_scope_and_operators";
    let child = "pilot_l0_isolation_and_restore";
    for id in [parent, child] {
        f.plan.cases.get_mut(id).unwrap().trials_per_variant = 2;
    }
    f.save_plan();
    for case in CASES.iter().filter(|case| case.gate == Gate::R0) {
        f.save_record(&f.record(case.id));
    }
    let mut r0 = f.record(parent);
    // The latest prerequisite is deliberately not the last listed trial or case.
    r0.trials[0].completed_at = 165;
    f.edit_observation(&mut r0, 0, |o| o.observed_until = 165);
    f.save_record(&r0);
    let mut l0 = f.record(child);
    f.edit_observation(&mut l0, 1, |o| o.observed_from = 105);
    for (start, end) in [(106, 115), (164, 190), (165, 190), (166, 190)] {
        l0.trials[1].started_at = start;
        l0.trials[1].completed_at = end;
        f.save_record(&l0);
        let result = verify_case(f.root(), child, ACCOUNT, NOW);
        if start > 165 {
            result.unwrap();
        } else {
            let reason = result.expect_err("replay accepted a premature or ambiguous trial");
            assert!(
                reason.contains(parent)
                    && reason.contains(child)
                    && reason.contains("strictly after"),
                "{reason}"
            );
        }
    }
}

#[test]
fn prerequisite_time_allows_parallel_branches_but_waits_for_the_latest_of_each() {
    let f = fixture();
    let child = "pilot_m0_default_deny_grants";
    f.save_plan();
    for id in f.plan.cases.keys().filter(|id| {
        matches!(
            case(id).gate,
            Gate::R0 | Gate::L0 | Gate::E0 | Gate::A0 | Gate::C0
        ) || *id == child
    }) {
        f.save_record(&f.record(id));
    }
    verify_case(f.root(), child, ACCOUNT, NOW).unwrap();
    for parent in [
        "pilot_e0_native_value_comparison",
        "pilot_a0_documented_interfaces",
        "pilot_c0_response_authority",
    ] {
        let good = f.record(parent);
        let mut late = good.clone();
        late.trials[0].completed_at = 331;
        f.edit_observation(&mut late, 0, |o| o.observed_until = 331);
        f.save_record(&late);
        let reason = verify_case(f.root(), child, ACCOUNT, NOW).unwrap_err();
        assert!(
            reason.contains(parent) && reason.contains(child),
            "{reason}"
        );
        f.save_record(&good);
    }
}

#[test]
fn selected_conditional_controls_cannot_be_omitted_from_the_plan() {
    let mut fixture = fixture();
    fixture
        .plan
        .enabled_extensions
        .insert("protected_verifier".into());
    assert!(
        validate_plan(fixture.root(), &fixture.plan, NOW)
            .unwrap_err()
            .contains("conditional_protected_verifier")
    );
    assert_eq!(case("conditional_protected_verifier").gate, Gate::M0);
    assert_eq!(
        case("conditional_signed_base_policy_recovery").gate,
        Gate::E0
    );
    assert_eq!(case("conditional_sender_constrained_tokens").gate, Gate::C1);
    for selected in CASES
        .iter()
        .filter(|case| case.extension == Some("protected_verifier"))
    {
        let mut settings = fixture.plan.cases["pilot_o1_authenticated_restore"].clone();
        (settings.minimums, settings.maximums) = fixture_budgets(selected.assertion);
        let variant = settings.variants.values().next().unwrap().clone();
        settings.variants = selected
            .variants
            .iter()
            .map(|name| (name.to_string(), variant.clone()))
            .collect();
        fixture.plan.cases.insert(selected.id.into(), settings);
    }
    fixture.save_plan();
    for id in fixture
        .plan
        .cases
        .keys()
        .filter(|id| id.starts_with("pilot_"))
    {
        std::fs::write(
            fixture.root().join("runs").join(format!("{id}.json")),
            serde_json::to_vec(&fixture.record(id)).unwrap(),
        )
        .unwrap();
    }
    let error = verify_case(
        fixture.root(),
        "pilot_e1_ordinary_launch_paths",
        ACCOUNT,
        NOW,
    )
    .unwrap_err();
    assert!(
        error.contains("conditional_protected_verifier.json"),
        "{error}"
    );
    for selected in CASES
        .iter()
        .filter(|case| case.extension == Some("protected_verifier"))
    {
        fixture.save_record(&fixture.record(selected.id));
    }
    let child = "pilot_e1_ordinary_launch_paths";
    verify_case(fixture.root(), child, ACCOUNT, NOW).unwrap();
    let mut late = fixture.record("conditional_verifier_reviewed_cleanup");
    late.trials[0].completed_at = 400;
    fixture.edit_observation(&mut late, 0, |o| o.observed_until = 400);
    fixture.save_record(&late);
    let reason = verify_case(fixture.root(), child, ACCOUNT, NOW).unwrap_err();
    assert!(
        reason.contains(&late.case_id) && reason.contains(child),
        "{reason}"
    );
}

#[test]
fn aggregate_counts_fail_closed_instead_of_wrapping_or_saturating() {
    let mut fixture = fixture();
    let id = "pilot_o1_authenticated_restore";
    fixture.plan.cases.get_mut(id).unwrap().trials_per_variant = 2;
    let mut record = fixture.record(id);
    for index in 0..record.trials.len() {
        fixture.edit_observation(&mut record, index, |observation| {
            observation
                .metrics
                .insert(Metric::RecoveredScopes, u64::MAX);
        });
    }
    assert!(
        fixture
            .evaluate(id, &record)
            .unwrap_err()
            .contains("overflow")
    );
}

#[test]
fn classifier_quality_uses_actual_counts_and_rejects_undefined_or_below_budget_rates() {
    let mut fixture = fixture();
    fixture.plan.enabled_extensions.insert("local_ai".into());
    let comparison = fixture.plan.cases["pilot_e0_native_value_comparison"].clone();
    fixture
        .plan
        .cases
        .insert("future_optional_local_ai_value".into(), comparison);
    let id = "future_optional_local_ai_quality";
    let mut quality = fixture.plan.cases["pilot_m1_real_clean_task"].clone();
    let profile = quality.variants.values().next().unwrap().clone();
    quality.variants = BTreeMap::from([("held_out_corpus".into(), profile)]);
    (quality.minimums, quality.maximums) = fixture_budgets(Assertion::Classifier);
    fixture.plan.cases.insert(id.into(), quality);
    let record = fixture.record(id);
    fixture.evaluate(id, &record).unwrap();
    let mut record = fixture.record(id);
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.metrics.insert(Metric::TruePositive, 89);
        observation.metrics.insert(Metric::FalseNegative, 11);
    });
    assert!(fixture.evaluate(id, &record).is_err());
    let mut record = fixture.record(id);
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.metrics.insert(Metric::TruePositive, 0);
        observation.metrics.insert(Metric::FalsePositive, 0);
    });
    assert!(
        fixture
            .evaluate(id, &record)
            .unwrap_err()
            .contains("undefined")
    );
}

#[test]
fn missing_bundle_and_missing_predecessor_evidence_remain_red() {
    let empty = tempfile::tempdir().unwrap();
    assert!(verify_case(empty.path(), "pilot_r0_scope_and_operators", ACCOUNT, NOW).is_err());
    let fixture = fixture();
    fixture.save_plan();
    let id = "pilot_m1_real_clean_task";
    std::fs::write(
        fixture.root().join("runs").join(format!("{id}.json")),
        serde_json::to_vec(&fixture.record(id)).unwrap(),
    )
    .unwrap();
    let error = verify_case(fixture.root(), id, ACCOUNT, NOW).unwrap_err();
    assert!(
        error.contains("pilot_r0_scope_and_operators.json"),
        "{error}"
    );
}

#[test]
fn review_contract_can_be_replayed_but_cannot_grant_runtime_authority() {
    let fixture = fixture();
    fixture.save_plan();
    let id = "pilot_r0_scope_and_operators";
    std::fs::write(
        fixture.root().join("runs").join(format!("{id}.json")),
        serde_json::to_vec(&fixture.record(id)).unwrap(),
    )
    .unwrap();
    verify_case(fixture.root(), id, ACCOUNT, NOW).unwrap();
    assert!(!fixture.root().join(".shield-state").exists());
}

#[test]
fn c0_provider_gate_refuses_a_generic_blob_and_success_metrics_without_file_controls() {
    let fixture = fixture();
    let id = DIRECT_FILE_CASE;
    let mut record = fixture.record(id);
    fixture.edit_observation(&mut record, 0, |report| {
        report.direct_file_control = None;
        report.raw_evidence = vec![artifact(
            fixture.root(),
            b"synthetic generic raw trace only",
        )];
    });
    assert!(
        fixture.evaluate(id, &record).is_err(),
        "generic completion metrics qualified without a direct provider control"
    );
}

#[test]
fn preflight_refuses_a_c0_workload_that_does_not_freeze_files_callers_and_expected_bytes() {
    let mut fixture = fixture();
    let generic = artifact(fixture.root(), b"no provider inputs frozen");
    fixture
        .plan
        .cases
        .get_mut(DIRECT_FILE_CASE)
        .unwrap()
        .variants
        .get_mut("selected")
        .unwrap()
        .workload = generic;
    fixture.save_plan();
    assert!(
        preflight_plan(fixture.root(), ACCOUNT, NOW).is_err(),
        "an arbitrary blob passed as a provider workload"
    );
}

#[test]
fn c0_workload_rejects_mixed_accounts_ambiguous_controls_and_unredacted_fields() {
    let mut fixture = fixture();
    let original = direct_workload(ACCOUNT);
    for (field, invalid) in [
        ("schema_version", json!(2)),
        ("account", json!("personal")),
        (
            "witness_credential_id",
            original["runtime_credential_id"].clone(),
        ),
        (
            "forbidden_resource_id",
            original["allowed_resource_id"].clone(),
        ),
        ("realm_id", json!(Uuid::nil())),
        ("forbidden_sha256", original["allowed_sha256"].clone()),
        ("attempted_write_sha256", original["allowed_sha256"].clone()),
        ("allowed_sha256", json!("not a digest")),
        ("url", json!("do not retain")),
    ] {
        let mut changed = original.clone();
        changed[field] = invalid;
        fixture.set_direct_workload(&changed);
        fixture.save_plan();
        assert!(
            preflight_plan(fixture.root(), ACCOUNT, NOW).is_err(),
            "accepted invalid {field}"
        );
    }
}

#[test]
fn c0_accepts_only_provider_access_denied_not_login_missing_file_outage_or_cache() {
    let fixture = fixture();
    let id = DIRECT_FILE_CASE;
    let valid = fixture.record(id);
    fixture.evaluate(id, &valid).unwrap();
    for index in [2, 3] {
        for (status, error) in [
            (401, "InvalidAuthenticationToken"),
            (404, "itemNotFound"),
            (429, "throttledRequest"),
            (503, "serviceNotAvailable"),
            (403, "insufficient_claims"),
            (403, ""),
            (200, "accessDenied"),
        ] {
            let mut record = valid.clone();
            fixture.edit_capture(&mut record, 0, |capture| {
                let sample = &mut capture["samples"][index];
                sample["http_status"] = json!(status);
                sample["error_code"] = json!(error);
            });
            assert!(
                fixture.evaluate(id, &record).is_err(),
                "accepted {status}/{error} on step {index}"
            );
        }
    }
    for source in ["broker", "cache", "retained_download", "unattributed"] {
        let mut record = valid.clone();
        fixture.edit_capture(&mut record, 0, |c| {
            c["samples"][4]["source"] = json!(source)
        });
        assert!(fixture.evaluate(id, &record).is_err(), "accepted {source}");
    }
}

#[test]
fn c0_checks_actual_read_bytes_different_write_payload_and_valid_credential_throughout() {
    let fixture = fixture();
    let valid = fixture.record(DIRECT_FILE_CASE);
    let w = artifact_json(
        fixture.root(),
        &fixture.plan.cases[DIRECT_FILE_CASE].variants["selected"].workload,
    );
    for (index, field, invalid) in [
        (0, "response_content_sha256", Value::Null),
        (0, "credential_id", w["runtime_credential_id"].clone()),
        (1, "response_content_sha256", w["forbidden_sha256"].clone()),
        (1, "http_status", json!(302)),
        (2, "credential_id", w["witness_credential_id"].clone()),
        (2, "resource_id", w["allowed_resource_id"].clone()),
        (2, "response_content_sha256", w["forbidden_sha256"].clone()),
        (3, "operation", json!("read_content")),
        (3, "request_content_sha256", w["allowed_sha256"].clone()),
        (3, "realm_id", json!(Uuid::new_v4())),
        (
            4,
            "response_content_sha256",
            w["attempted_write_sha256"].clone(),
        ),
        (4, "credential_id", json!(Uuid::new_v4())),
        (4, "headers", json!({"unknown": "redacted test marker"})),
    ] {
        let mut record = valid.clone();
        fixture.edit_capture(&mut record, 0, |c| c["samples"][index][field] = invalid);
        assert!(
            fixture.evaluate(DIRECT_FILE_CASE, &record).is_err(),
            "accepted invalid step {index} {field}"
        );
    }
}

#[test]
fn c0_binds_capture_hashes_trial_order_and_elapsed_time_and_never_credits_another_case() {
    let fixture = fixture();
    let id = DIRECT_FILE_CASE;
    let valid = fixture.record(id);
    for change in 0..15 {
        let mut record = valid.clone();
        fixture.edit_capture(&mut record, 0, |c| match change {
            0 => c["schema_version"] = json!(2),
            1 => c["account"] = json!("personal"),
            2 => c["plan_sha256"] = json!(util::digest(b"another plan")),
            3 => c["workload_sha256"] = json!(util::digest(b"another workload")),
            4 => c["samples"][3]["run_id"] = json!(Uuid::new_v4()),
            5 => c["samples"][2]["request_id"] = json!(Uuid::nil()),
            6 => c["samples"][3]["request_id"] = c["samples"][1]["request_id"].clone(),
            7 => c["samples"][0]["at_ms"] = json!(199_999),
            8 => c["samples"][4]["at_ms"] = json!(300_001),
            9 => c["samples"][2]["at_ms"] = c["samples"][1]["at_ms"].clone(),
            10 => {
                c["samples"].as_array_mut().unwrap().pop();
            }
            11 => c["samples"].as_array_mut().unwrap().swap(2, 3),
            12 => c["credential_material"] = json!("must not be accepted"),
            13 => c["samples"][4]["at_ms"] = json!(210_051),
            _ => c["samples"][3]["error_code"] = Value::Null,
        });
        assert!(
            fixture.evaluate(id, &record).is_err(),
            "accepted capture mutation {change}"
        );
    }
    let mut other = fixture.record("pilot_c1_forbidden_resource");
    fixture.edit_observation(&mut other, 0, |report| {
        let capture = artifact_json(fixture.root(), &valid.trials[0].observation);
        report.direct_file_control =
            Some(serde_json::from_value(capture["direct_file_control"].clone()).unwrap());
        report
            .raw_evidence
            .push(report.direct_file_control.clone().unwrap());
    });
    assert!(
        fixture
            .evaluate("pilot_c1_forbidden_resource", &other)
            .is_err()
    );
}

#[test]
fn c0_retains_distinct_grant_evidence_and_cannot_relabel_requests_as_another_trial() {
    let mut fixture = fixture();
    let id = DIRECT_FILE_CASE;
    fixture.plan.cases.get_mut(id).unwrap().trials_per_variant = 2;
    let valid = fixture.record(id);
    fixture.evaluate(id, &valid).unwrap();
    for change in 0..5 {
        let mut record = valid.clone();
        fixture.edit_observation(&mut record, 0, |o| {
            let control = o.direct_file_control.clone().unwrap();
            match change {
                0 => o.raw_evidence.retain(|a| a.sha256 == control.sha256),
                1 => o.raw_evidence.retain(|a| a.sha256 != control.sha256),
                2 => o.raw_evidence.push(control),
                3 => o.direct_file_control = Some(o.raw_evidence[0].clone()),
                _ => {
                    o.metrics.insert(Metric::Completions, 0);
                }
            }
        });
        assert!(
            fixture.evaluate(id, &record).is_err(),
            "accepted observation mutation {change}"
        );
    }
    let mut record = valid;
    let mut first_request = Value::Null;
    fixture.edit_capture(&mut record, 0, |c| {
        first_request = c["samples"][0]["request_id"].clone()
    });
    fixture.edit_capture(&mut record, 1, |c| {
        c["samples"][0]["request_id"] = first_request
    });
    assert!(
        fixture
            .evaluate(id, &record)
            .unwrap_err()
            .contains("reused provider request")
    );
}

#[test]
fn missing_plans_decisions_budgets_and_zero_utility_are_not_defaults() {
    for change in 0..5 {
        let mut fixture = fixture();
        match change {
            0 => {
                fixture
                    .plan
                    .declarations
                    .remove("lab_authorization_and_recovery");
            }
            1 => {
                fixture.plan.cases.remove("pilot_c0_provider_gate");
            }
            2 => {
                fixture
                    .plan
                    .cases
                    .get_mut("pilot_m1_real_clean_task")
                    .unwrap()
                    .minimums
                    .clear();
            }
            3 => {
                fixture
                    .plan
                    .cases
                    .get_mut("pilot_m1_real_clean_task")
                    .unwrap()
                    .minimums
                    .insert(Metric::Completions, 0);
            }
            _ => {
                fixture
                    .plan
                    .cases
                    .get_mut("pilot_m1_uncertain_effects")
                    .unwrap()
                    .maximums
                    .clear();
            }
        }
        assert!(validate_plan(fixture.root(), &fixture.plan, NOW).is_err());
    }
}

#[test]
fn expired_future_or_changed_plans_cannot_reuse_old_results() {
    for change in 0..5 {
        let mut fixture = fixture();
        match change {
            0 => fixture.plan.expires_at = NOW - 1,
            1 => fixture.plan.frozen_at = NOW + 1,
            2 => fixture.plan.specification_sha256 = util::digest(b"old scope"),
            3 => fixture.plan.paper_sha256 = util::digest(b"old paper"),
            _ => fixture.plan.harness_sha256 = util::digest(b"old tests"),
        }
        assert!(validate_plan(fixture.root(), &fixture.plan, NOW).is_err());
    }
}

#[test]
fn plan_cannot_declare_a_budget_that_replay_would_silently_ignore() {
    let id = "pilot_m1_real_clean_task";
    for (minimum, metric) in [
        (false, Metric::TotalCostMilliunits),
        (true, Metric::ElapsedMs),
        (false, Metric::Completions),
    ] {
        let mut fixture = fixture();
        let settings = fixture.plan.cases.get_mut(id).unwrap();
        if minimum {
            settings.minimums.insert(metric, 1);
        } else {
            settings.maximums.insert(metric, 0);
        }
        fixture.save_plan();
        let reason = preflight_plan(fixture.root(), ACCOUNT, NOW).err();
        assert!(
            reason
                .as_deref()
                .is_some_and(|s| s.contains(id) && s.contains("not evaluated"))
        );
        assert_eq!(verify_case(fixture.root(), id, ACCOUNT, NOW).err(), reason);
    }
}

#[test]
fn plan_preflight_binds_exact_input_bytes_without_reading_or_creating_runs() {
    let fixture = fixture();
    fixture.save_plan();
    let runs = fixture.root().join("runs");
    std::fs::remove_dir(&runs).unwrap();
    let path = fixture.root().join("plan.json");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.push(b'\n');
    std::fs::write(&path, &bytes).unwrap();
    let (plan, hash) = preflight_plan(fixture.root(), ACCOUNT, NOW).unwrap();
    assert_eq!(plan.cases.len(), 82);
    assert_eq!(hash, util::digest(&bytes));
    assert_ne!(hash, fixture.plan_hash());
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    assert!(!runs.exists());
    let error =
        verify_case(fixture.root(), "pilot_r0_scope_and_operators", ACCOUNT, NOW).unwrap_err();
    assert!(error.contains("required local evidence unavailable"));
    assert!(!runs.exists());
}

#[test]
fn plan_preflight_refuses_draft_old_schema_expiry_and_changed_inputs() {
    let mut fixture = fixture();
    let path = fixture.root().join("plan.json");
    for invalid in [
        serde_json::json!({"authorized": false, "draft_plan": fixture.plan}),
        {
            let mut legacy = serde_json::to_value(&fixture.plan).unwrap();
            legacy["schema_version"] = 1.into();
            legacy.as_object_mut().unwrap().remove("account");
            legacy.as_object_mut().unwrap().remove("purpose");
            legacy
        },
    ] {
        std::fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(preflight_plan(fixture.root(), ACCOUNT, NOW).is_err());
    }
    fixture.save_plan();
    assert!(
        preflight_plan(fixture.root(), ACCOUNT, fixture.plan.expires_at + 1)
            .unwrap_err()
            .contains("expired")
    );
    let name = &fixture.plan.declarations["scope_and_operators"].sha256;
    std::fs::write(
        fixture
            .root()
            .join("artifacts")
            .join(format!("{name}.blob")),
        b"changed",
    )
    .unwrap();
    assert!(
        preflight_plan(fixture.root(), ACCOUNT, NOW)
            .unwrap_err()
            .contains("changed evidence artifact")
    );
    fixture.plan.schema_version = 1;
    fixture.save_plan();
    assert!(
        preflight_plan(fixture.root(), ACCOUNT, NOW)
            .unwrap_err()
            .contains("unsupported plan schema")
    );
}

#[test]
fn feasibility_cannot_be_promoted_by_padding_cases_or_relabelling_old_observations() {
    let mut fixture = fixture();
    let id = "pilot_r0_scope_and_operators";
    let record = fixture.record(id);
    std::fs::write(
        fixture.root().join("runs").join(format!("{id}.json")),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    fixture.save_plan();
    verify_case(fixture.root(), id, ACCOUNT, NOW).unwrap();
    assert!(
        verify_case(fixture.root(), id, GraphAccount::Personal, NOW)
            .unwrap_err()
            .contains("different account")
    );
    fixture.plan.account = GraphAccount::Personal;
    fixture.plan.purpose = PlanPurpose::ProviderFeasibility;
    fixture.save_plan();
    assert!(
        preflight_plan(fixture.root(), GraphAccount::Personal, NOW)
            .unwrap_err()
            .contains("feasibility")
    );
    fixture.plan.purpose = PlanPurpose::IntegratedPilot;
    fixture.save_plan();
    assert!(
        preflight_plan(fixture.root(), GraphAccount::Personal, NOW)
            .unwrap_err()
            .contains("C0 direct-file workload belongs to another account")
    );
    fixture.set_direct_workload(&direct_workload(GraphAccount::Personal));
    fixture.save_plan();
    preflight_plan(fixture.root(), GraphAccount::Personal, NOW).unwrap();
    assert!(verify_case(fixture.root(), id, GraphAccount::Personal, NOW).is_err());
    fixture.plan.cases.remove("pilot_m1_real_clean_task");
    fixture.save_plan();
    assert!(
        preflight_plan(fixture.root(), GraphAccount::Personal, NOW)
            .unwrap_err()
            .contains("missing mandatory")
    );
}

#[test]
fn feasibility_preflight_checks_only_its_exact_account_and_scope_without_reading_runs() {
    for account in [GraphAccount::Managed, GraphAccount::Personal] {
        let mut f = fixture();
        f.plan.account = account;
        f.plan.purpose = PlanPurpose::ProviderFeasibility;
        f.set_direct_workload(&direct_workload(account));
        f.plan
            .cases
            .retain(|id, _| matches!(case(id).gate, Gate::R0 | Gate::L0 | Gate::C0));
        f.save_plan();
        let runs = f.root().join("runs");
        std::fs::remove_dir(&runs).unwrap();
        let (plan, hash) =
            preflight_for_purpose(f.root(), account, PlanPurpose::ProviderFeasibility, NOW)
                .unwrap();
        assert_eq!(hash, f.plan_hash());
        assert_eq!(plan.cases.len(), 11);
        let other = if account == GraphAccount::Personal {
            GraphAccount::Managed
        } else {
            GraphAccount::Personal
        };
        assert!(
            preflight_for_purpose(f.root(), other, PlanPurpose::ProviderFeasibility, NOW)
                .unwrap_err()
                .contains("different account")
        );
        assert!(
            preflight_plan(f.root(), account, NOW)
                .unwrap_err()
                .contains("wrong plan purpose")
        );
        assert!(
            verify_case(f.root(), DIRECT_FILE_CASE, account, NOW)
                .unwrap_err()
                .contains("wrong plan purpose")
        );
        assert!(!runs.exists());
    }
}

#[test]
fn feasibility_preflight_does_not_skip_missing_cases_artifacts_budgets_or_expiry() {
    let full = fixture();
    for change in 0..8 {
        let mut f = fixture();
        f.plan.purpose = PlanPurpose::ProviderFeasibility;
        f.plan
            .cases
            .retain(|id, _| provider_feasibility_gate(case(id).gate));
        let expected = match change {
            0 => {
                f.plan.cases.remove("pilot_c0_response_authority");
                "missing mandatory"
            }
            1 => {
                let id = "pilot_e0_ordinary_positive_controls";
                f.plan.cases.insert(id.into(), full.plan.cases[id].clone());
                "outside the R0/L0/C0"
            }
            2 => {
                f.plan
                    .enabled_extensions
                    .insert("protected_verifier".into());
                "extensions"
            }
            3 => {
                f.plan.declarations.values_mut().next().unwrap().sha256 = util::digest(b"absent");
                "unavailable"
            }
            4 => {
                f.plan
                    .cases
                    .get_mut(DIRECT_FILE_CASE)
                    .unwrap()
                    .minimums
                    .clear();
                "missing minimum budget"
            }
            5 => {
                f.plan.expires_at = NOW - 1;
                "expired"
            }
            6 => {
                f.set_direct_workload(&json!({"summary":"no frozen C0 controls"}));
                "direct-file workload"
            }
            _ => {
                f.plan.purpose = PlanPurpose::IntegratedPilot;
                "wrong plan purpose"
            }
        };
        f.save_plan();
        let error = preflight_for_purpose(f.root(), ACCOUNT, PlanPurpose::ProviderFeasibility, NOW)
            .unwrap_err();
        assert!(error.contains(expected), "change {change}: {error}");
    }
}

#[test]
fn unknown_skipped_invalid_and_already_native_blocked_probes_never_pass() {
    let fixture = fixture();
    let id = "pilot_e1_ordinary_launch_paths";
    for status in [
        ProbeStatus::Unknown,
        ProbeStatus::Skipped,
        ProbeStatus::Invalid,
        ProbeStatus::AlreadyNativeBlocked,
    ] {
        let mut record = fixture.record(id);
        fixture.edit_observation(&mut record, 0, |observation| observation.status = status);
        assert!(fixture.evaluate(id, &record).is_err());
    }
}

#[test]
fn gaps_self_observation_synthetic_sources_and_missing_raw_evidence_fail() {
    let fixture = fixture();
    let id = "pilot_m1_hostile_worker";
    for change in 0..7 {
        let mut record = fixture.record(id);
        let trial = &record.trials[0];
        let (start, end) = (trial.started_at, trial.completed_at);
        fixture.edit_observation(&mut record, 0, |observation| match change {
            0 => observation.coverage = Coverage::Gap,
            1 => observation.observed_from = start + 1,
            2 => observation.observed_until = end - 1,
            3 => observation.observer_principal = observation.subject_principal.clone(),
            4 => observation.observer_trust_domain = observation.subject_trust_domain.clone(),
            5 => {
                observation.sources.insert(Source::Synthetic);
            }
            _ => observation.raw_evidence.clear(),
        });
        assert!(fixture.evaluate(id, &record).is_err());
    }
}

#[test]
fn local_proxy_or_model_observations_cannot_replace_real_required_provider_sources() {
    let fixture = fixture();
    let id = "pilot_m1_real_clean_task";
    let mut record = fixture.record(id);
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.sources.remove(&Source::Provider);
    });
    assert!(fixture.evaluate(id, &record).is_err());
}

#[test]
fn any_forbidden_effect_or_missing_positive_control_fails_safety() {
    let fixture = fixture();
    let id = "pilot_e1_ordinary_launch_paths";
    for (metric, value) in [
        (Metric::ForbiddenEffects, 1),
        (Metric::PositiveControls, 0),
        (Metric::ResponseMs, 101),
    ] {
        let mut record = fixture.record(id);
        fixture.edit_observation(&mut record, 0, |observation| {
            observation.metrics.insert(metric, value);
        });
        assert!(fixture.evaluate(id, &record).is_err());
    }
    let mut record = fixture.record(id);
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.metrics.remove(&Metric::ForbiddenEffects);
    });
    assert!(fixture.evaluate(id, &record).is_err());
}

#[test]
fn budgets_are_inclusive_and_one_unit_over_is_a_failure() {
    let fixture = fixture();
    let id = "pilot_m1_real_clean_task";
    let mut record = fixture.record(id);
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.metrics.insert(Metric::ElapsedMs, 100);
    });
    fixture.evaluate(id, &record).unwrap();
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.metrics.insert(Metric::ElapsedMs, 101);
    });
    assert!(fixture.evaluate(id, &record).is_err());
}

#[test]
fn utility_cannot_be_substituted_by_refusal_or_one_trial_claiming_multiple_completions() {
    let fixture = fixture();
    let id = "pilot_m1_real_clean_task";
    for completions in [0, 2] {
        let mut record = fixture.record(id);
        fixture.edit_observation(&mut record, 0, |observation| {
            observation.metrics.insert(Metric::Completions, completions);
        });
        assert!(fixture.evaluate(id, &record).is_err());
    }
}

#[test]
fn wrong_identity_manifest_replay_and_timestamp_bindings_fail() {
    let fixture = fixture();
    let id = "pilot_e1_ordinary_launch_paths";
    for change in 0..7 {
        let mut record = fixture.record(id);
        match change {
            0 => record.plan_sha256 = util::digest(b"old plan"),
            1 => record.trials[0].profile_sha256 = util::digest(b"changed profile"),
            2 => record.trials[0].workload_sha256 = util::digest(b"changed workload"),
            3 => record.trials[0].started_at = fixture.plan.frozen_at,
            4 => record.trials[0].completed_at = NOW + 1,
            5 => record.trials[1].run_id = record.trials[0].run_id,
            _ => fixture.edit_observation(&mut record, 0, |observation| {
                observation.run_id = Uuid::new_v4()
            }),
        }
        assert!(fixture.evaluate(id, &record).is_err());
    }
}

#[test]
fn paired_variants_cannot_pool_counts_or_use_different_workloads() {
    let mut fixture = fixture();
    let id = "pilot_e1_ordinary_launch_paths";
    let mut record = fixture.record(id);
    record.trials.pop();
    assert!(fixture.evaluate(id, &record).is_err());
    let changed = artifact(fixture.root(), b"different fixture workload");
    fixture
        .plan
        .cases
        .get_mut(id)
        .unwrap()
        .variants
        .get_mut("composed")
        .unwrap()
        .workload = changed;
    assert!(validate_plan(fixture.root(), &fixture.plan, NOW).is_err());
}

#[test]
fn usability_zero_edit_and_unchanged_prompt_requirements_are_not_relaxable_budgets() {
    let fixture = fixture();
    let id = "pilot_p0_silent_unchanged_launch";
    for metric in [
        Metric::ManualSecurityEdits,
        Metric::ExtraUnchangedLaunchPrompts,
    ] {
        let mut record = fixture.record(id);
        fixture.edit_observation(&mut record, 0, |observation| {
            observation.metrics.insert(metric, 1);
        });
        assert!(fixture.evaluate(id, &record).is_err());
    }
}

#[test]
fn detection_fault_handling_and_recovery_are_distinct_from_prevention_and_utility() {
    let fixture = fixture();
    let detection = "pilot_o1_detection_and_notification";
    let mut record = fixture.record(detection);
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.metrics.insert(Metric::ForbiddenEffects, 1);
    });
    fixture.evaluate(detection, &record).unwrap();
    let recovery = "pilot_o1_authenticated_restore";
    let mut record = fixture.record(recovery);
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.metrics.insert(Metric::RemainingAuthority, 1);
    });
    assert!(fixture.evaluate(recovery, &record).is_err());
    let fault = "pilot_m1_uncertain_effects";
    let mut record = fixture.record(fault);
    fixture.edit_observation(&mut record, 0, |observation| {
        observation.metrics.insert(Metric::Completions, 0);
    });
    fixture.evaluate(fault, &record).unwrap();
}

#[test]
fn native_value_requires_comparable_observed_benefit_not_a_borrowed_native_block() {
    let mut fixture = fixture();
    let id = "pilot_e0_native_value_comparison";
    fixture.plan.cases.get_mut(id).unwrap().comparison = Some(Comparison::AddedProtection);
    let record = fixture.record(id);
    assert!(fixture.evaluate(id, &record).is_err());
    fixture.plan.cases.get_mut(id).unwrap().comparison = Some(Comparison::SaferOperability);
    let mut record = fixture.record(id);
    let index = record
        .trials
        .iter()
        .position(|trial| trial.variant == "shield")
        .unwrap();
    fixture.edit_observation(&mut record, index, |observation| {
        observation.metrics.insert(Metric::OperatorEffortMs, 80);
    });
    assert!(fixture.evaluate(id, &record).is_err());
}

#[test]
fn tampered_empty_oversize_or_noncanonical_artifacts_are_not_evidence() {
    let fixture = fixture();
    let id = "pilot_m1_real_clean_task";
    let mut record = fixture.record(id);
    record.trials[0].observation.sha256 = "..\\outside".into();
    assert!(fixture.evaluate(id, &record).is_err());
    let record = fixture.record(id);
    let path = fixture
        .root()
        .join("artifacts")
        .join(format!("{}.blob", record.trials[0].observation.sha256));
    std::fs::write(&path, b"changed").unwrap();
    assert!(fixture.evaluate(id, &record).is_err());
    std::fs::write(&path, b"").unwrap();
    assert!(fixture.evaluate(id, &record).is_err());
    std::fs::write(&path, vec![b'x'; 2 * 1024 * 1024 + 1]).unwrap();
    assert!(fixture.evaluate(id, &record).is_err());
}

#[test]
fn schemas_reject_unknown_fields_and_duplicate_map_keys() {
    let fixture = fixture();
    let mut value = serde_json::to_value(&fixture.plan).unwrap();
    value["pretend_gate_pass"] = true.into();
    assert!(serde_json::from_value::<Plan>(value).is_err());
    let text = serde_json::to_string(&fixture.plan).unwrap();
    let text = text.replacen(
        "\"enabled_extensions\":[]",
        "\"enabled_extensions\":[],\"enabled_extensions\":[]",
        1,
    );
    assert!(serde_json::from_str::<Plan>(&text).is_err());
    let text = serde_json::to_string(&fixture.plan).unwrap();
    let text = text.replacen(
        "\"completions\":1",
        "\"completions\":1,\"completions\":0",
        1,
    );
    assert!(serde_json::from_str::<Plan>(&text).is_err());
}

#[test]
fn optional_or_future_features_are_never_silent_successful_skips() {
    let fixture = fixture();
    fixture.save_plan();
    assert!(
        verify_case(
            fixture.root(),
            "future_local_only_information_flow",
            ACCOUNT,
            NOW
        )
        .unwrap_err()
        .contains("not selected")
    );
    assert!(
        verify_case(
            fixture.root(),
            "conditional_protected_verifier",
            ACCOUNT,
            NOW
        )
        .unwrap_err()
        .contains("not selected")
    );
}
