//! Check a frozen plan and its input artifacts without loading any trial records.
#[path = "..\\tests\\acceptance\\catalog.rs"]
pub mod catalog;
#[path = "..\\tests\\acceptance\\evidence.rs"]
pub mod evidence;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use serde_json::{Value, json};
use shield::{profile::GraphAccount, util};

#[derive(Parser)]
#[command(about = "Read-only frozen plan check. Does not authorize or run trials.")]
struct Args {
    /// Expected account class, independent of the plan's own label.
    #[arg(long, value_enum)]
    account: GraphAccount,
    /// Require this exact scope; feasibility can never pass integrated replay.
    #[arg(long, value_enum, default_value_t = evidence::PlanPurpose::IntegratedPilot)]
    purpose: evidence::PlanPurpose,
    /// Absolute local NTFS directory containing plan.json and its artifacts.
    #[arg(long)]
    bundle: PathBuf,
}

fn check(args: Args) -> evidence::Result<Value> {
    let (plan, hash) = evidence::preflight_for_purpose(
        &args.bundle,
        args.account,
        args.purpose,
        util::now().map_err(|error| error.to_string())?,
    )?;
    Ok(json!({
        "check": "plan_structure_only", "account": plan.account, "purpose": plan.purpose,
        "plan_sha256": hash, "planned_cases": plan.cases.len(),
        "run_records_read": 0, "gates_evaluated": 0, "authorizes_trials": false
    }))
}

fn main() -> ExitCode {
    match check(Args::parse()) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Plan preflight refused: {}", util::literal(&error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evidence::PlanPurpose;

    #[test]
    fn integrated_is_the_default_and_feasibility_needs_an_explicit_cli_choice() {
        let args = ["preflight", "--account", "personal", "--bundle", "unused"];
        assert_eq!(
            Args::try_parse_from(args).unwrap().purpose,
            PlanPurpose::IntegratedPilot
        );
        assert_eq!(
            Args::try_parse_from(
                args.into_iter()
                    .chain(["--purpose", "provider-feasibility"])
            )
            .unwrap()
            .purpose,
            PlanPurpose::ProviderFeasibility
        );
        assert!(Args::try_parse_from(args.into_iter().chain(["--purpose", "auto"])).is_err());
    }
}
