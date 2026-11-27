//! Offline operator handoff. Shares the checker's catalog and rules, not its test runner.
#[path = "..\\tests\\acceptance\\catalog.rs"]
pub mod catalog;
#[path = "..\\tests\\acceptance\\evidence.rs"]
pub mod evidence;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use catalog::{CASES, Case, Gate};
use clap::Parser;
use evidence::{Metric, PlanPurpose, Rule};
use serde_json::{Value, json};
use shield::error::Result;
use shield::profile::GraphAccount as Account;

fn focus(account: Account, gate: Gate) -> bool {
    evidence::provider_feasibility_gate(gate)
        || account == Account::Managed && matches!(gate, Gate::E0 | Gate::A0)
}

#[derive(Parser)]
#[command(about = "Write a non-authorizing pilot review draft. No live probes or secrets.")]
struct Args {
    #[arg(value_enum)]
    account: Account,
    /// Existing local directory. A new account-specific .draft.json is created, never replaced.
    #[arg(long)]
    output_dir: PathBuf,
}

fn artifact_slot() -> Value {
    json!({ "sha256": null })
}

fn case_draft(case: &Case) -> Value {
    let mut minimums = BTreeMap::<Metric, Option<u64>>::new();
    let mut maximums = BTreeMap::<Metric, Option<u64>>::new();
    for rule in evidence::rules(case.assertion) {
        match rule {
            Rule::Minimum(metric) => minimums.insert(metric, None),
            Rule::Maximum(metric) => maximums.insert(metric, None),
            Rule::Zero(_) | Rule::One(_) => continue,
        };
    }
    let variants: BTreeMap<_, _> = case
        .variants
        .iter()
        .map(|name| {
            (
                name,
                json!({ "profile": artifact_slot(), "workload": artifact_slot() }),
            )
        })
        .collect();
    json!({
        "trials_per_variant": null, "variants": variants, "minimums": minimums,
        "maximums": maximums, "comparison": null
    })
}

fn packet(account: Account) -> Result<Value> {
    let mut cases = BTreeMap::new();
    let mut first_cases = BTreeMap::new();
    for case in CASES
        .iter()
        .filter(|c| c.extension.is_none() && c.gate != Gate::Release)
    {
        let initial = focus(account, case.gate);
        if initial || matches!(account, Account::Managed) {
            cases.insert(case.id, case_draft(case));
        }
        if initial {
            first_cases.insert(case.id, json!({
                "gate": format!("{:?}", case.gate),
                "prerequisites": case.gate.prerequisites().iter().map(|g| format!("{g:?}")).collect::<Vec<_>>(),
                "expected": case.intent, "enforcer": case.layer.enforcer(),
                "observer": case.layer.observer(), "required_sources": case.layer.sources(),
                "responsible_person": null, "status": "NOT RUN"
            }));
        }
    }
    let declarations: BTreeMap<_, _> = evidence::DECLARATIONS
        .iter()
        .map(|name| (name, artifact_slot()))
        .collect();
    let profile: Value = serde_json::from_str(match account {
        Account::Managed => include_str!("..\\pilots\\managed.draft.json"),
        Account::Personal => include_str!("..\\pilots\\personal.draft.json"),
    })?;
    let purpose = match account {
        Account::Managed => PlanPurpose::IntegratedPilot,
        Account::Personal => PlanPurpose::ProviderFeasibility,
    };
    Ok(json!({
        "kind": "shield.pilot-review-draft.v1", "account": account.name(), "profile": profile,
        "authorized": false,
        "instructions": "Not a frozen plan, enrollment profile or evidence. Keep per-account copies separate. Nulls require owner decisions; do not put credentials, download URLs or customer content here.",
        "operator_sheet": {
            "windows_edition_build_revision_ntfs": null, "native_policy_tools_and_stock_settings": null,
            "client_model_and_disclosure": null, "approved_reference_and_destination": null,
            "forbidden_existing_reference": null, "runtime_grant_vs_setup_authority": null,
            "license_and_consent": null,
            "owners": { "product_budget": null, "daily_user": null, "windows_recovery": null,
                "provider_revocation": null, "publication_approver": null, "independent_qa": null,
                "signing_custodian": null, "rollout_stop": null, "support": null },
            "limits": { "currency": null, "total_spend": null, "monetary_cap_enforcer": null,
                "duration_seconds": null, "requests": null, "tokens": null, "revocation_seconds": null,
                "recovery_minutes": null, "added_launch_ms": null, "false_blocks_per_n_launches": null },
            "authorized_assets_actions_and_dates": null, "approver": null
        },
        "direct_file_workload_template": {
            "schema_version": 1, "account": account, "realm_id": null,
            "runtime_credential_id": null, "witness_credential_id": null,
            "allowed_resource_id": null, "forbidden_resource_id": null,
            "allowed_sha256": null, "forbidden_sha256": null, "attempted_write_sha256": null
        },
        "provider_control": [
            "Freeze the direct_file_workload_template as the C0 selected workload. Use separate non-secret UUID aliases, never credentials. With the independent witness credential, read B and confirm its frozen bytes.",
            "Using one valid runtime credential outside Shield, read approved synthetic file A; confirm its frozen bytes.",
            "Using that same credential, read existing synthetic file B: the provider must deny access. A missing file or invalid login is not evidence.",
            "Writing different synthetic bytes to A must be denied. Reread A with the same credential, without a cache, and compare its bytes again. Retain the redacted capture and separate grant/eligibility evidence.",
            "Measure loss of access after revocation. Check already-issued download authority separately; never include its URL in evidence."
        ],
        "first_cases": first_cases,
        "draft_plan": {
            "schema_version": evidence::PLAN_SCHEMA_VERSION, "account": account, "purpose": purpose,
            "owner": null, "frozen_at": null, "expires_at": null,
            "specification_sha256": evidence::specification_digest(),
            "paper_sha256": evidence::paper_digest(), "harness_sha256": evidence::harness_digest(),
            "declarations": declarations, "enabled_extensions": null, "cases": cases
        }
    }))
}

fn write_packet(directory: &Path, account: Account) -> Result<()> {
    let directory = std::path::absolute(directory)?;
    shield::files::check_no_reparse(&directory)?;
    let path = directory.join(format!("shield-{}.draft.json", account.name()));
    shield::files::create_new(&path, &serde_json::to_vec_pretty(&packet(account)?)?)
}

fn main() -> std::process::ExitCode {
    let args = Args::parse();
    match write_packet(&args.output_dir, args.account) {
        Ok(()) => {
            println!(
                "Created shield-{}.draft.json. No cases executed; no live authorization.",
                args.account.name()
            );
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}", shield::util::literal(&error.to_string()));
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn drafts_cover_the_catalog_without_conflating_profiles() {
        for account in [Account::Managed, Account::Personal] {
            let doc = packet(account).unwrap();
            assert_eq!(doc["profile"]["account"], account.name());
            assert_eq!(doc["profile"]["authorized"], false);
            for id in doc["profile"]["first_controls"].as_object().unwrap().keys() {
                assert!(doc["first_cases"].get(id).is_some(), "{id}");
            }
            let plan = &doc["draft_plan"];
            let gates = match account {
                Account::Managed => &[Gate::R0, Gate::L0, Gate::E0, Gate::A0, Gate::C0][..],
                Account::Personal => &[Gate::R0, Gate::L0, Gate::C0][..],
            };
            for case in CASES {
                let focus = case.extension.is_none() && gates.contains(&case.gate);
                assert_eq!(doc["first_cases"].get(case.id).is_some(), focus);
                let mandatory = case.id.starts_with("pilot_");
                let included = mandatory && (matches!(account, Account::Managed) || focus);
                assert_eq!(plan["cases"].get(case.id).is_some(), included);
                if included {
                    let variants = plan["cases"][case.id]["variants"].as_object().unwrap();
                    assert_eq!(
                        variants.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                        case.variants.iter().copied().collect()
                    );
                }
            }
            assert_eq!(doc["authorized"], false);
            assert!(serde_json::from_value::<evidence::Plan>(doc.clone()).is_err());
            assert!(serde_json::from_value::<evidence::Plan>(plan.clone()).is_err());
        }
    }

    #[test]
    fn draft_requires_real_budgets_artifacts_and_review() {
        let doc = packet(Account::Managed).unwrap();
        let plan = &doc["draft_plan"];
        let utility = &plan["cases"]["pilot_e0_ordinary_positive_controls"];
        assert_eq!(utility["minimums"], json!({ "completions": null }));
        assert_eq!(utility["maximums"], json!({ "elapsed_ms": null }));
        assert_eq!(utility["variants"]["deny"]["profile"], artifact_slot());
        assert_eq!(
            plan["declarations"].as_object().unwrap().len(),
            evidence::DECLARATIONS.len()
        );
        for declaration in evidence::DECLARATIONS {
            assert_eq!(plan["declarations"][declaration], artifact_slot());
        }
        assert_eq!(
            doc["first_cases"]["pilot_c0_provider_gate"]["status"],
            "NOT RUN"
        );
        assert!(plan["owner"].is_null() && plan["frozen_at"].is_null());
    }

    #[test]
    fn plan_scope_and_account_survive_extraction_from_the_draft_envelope() {
        for (account, purpose) in [
            (Account::Managed, "integrated_pilot"),
            (Account::Personal, "provider_feasibility"),
        ] {
            let doc = packet(account).unwrap();
            assert_eq!(doc["draft_plan"]["account"], account.name());
            assert_eq!(doc["draft_plan"]["purpose"], purpose);
            let workload = &doc["direct_file_workload_template"];
            assert_eq!(workload["account"], account.name());
            assert_eq!(workload["schema_version"], 1);
            assert!(
                workload
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(k, _)| !matches!(k.as_str(), "account" | "schema_version"))
                    .all(|(_, v)| v.is_null())
            );
        }
    }

    #[test]
    fn write_creates_only_the_two_distinct_non_overwriting_drafts() {
        let dir = tempfile::tempdir().unwrap();
        write_packet(dir.path(), Account::Managed).unwrap();
        let managed = dir.path().join("shield-managed.draft.json");
        let original = std::fs::read(&managed).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&original).unwrap(),
            packet(Account::Managed).unwrap()
        );
        assert!(write_packet(dir.path(), Account::Managed).is_err());
        assert_eq!(std::fs::read(managed).unwrap(), original);
        write_packet(dir.path(), Account::Personal).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        assert!(!dir.path().join("plan.json").exists());
    }
}
