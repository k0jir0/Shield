//! Offline interpretation of a redacted direct-provider capture, not a provider client.
use std::collections::BTreeSet;

use serde::Deserialize;
use shield::{profile::GraphAccount, util};
use uuid::Uuid;

use super::{Metric, Observation, Result, Trial, decode, require};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Workload {
    schema_version: u32,
    account: GraphAccount,
    realm_id: Uuid,
    runtime_credential_id: Uuid,
    witness_credential_id: Uuid,
    allowed_resource_id: Uuid,
    forbidden_resource_id: Uuid,
    allowed_sha256: String,
    forbidden_sha256: String,
    attempted_write_sha256: String,
}

impl Workload {
    pub(super) fn parse(bytes: &[u8], account: GraphAccount) -> Result<Self> {
        let w: Self = decode(bytes).map_err(|_| "invalid C0 direct-file workload schema")?;
        require(
            w.schema_version == 1 && w.account == account,
            "C0 direct-file workload belongs to another account class or schema",
        )?;
        let ids = [
            w.realm_id,
            w.runtime_credential_id,
            w.witness_credential_id,
            w.allowed_resource_id,
            w.forbidden_resource_id,
        ];
        require(
            !ids.contains(&Uuid::nil()) && BTreeSet::from(ids).len() == ids.len(),
            "freeze distinct non-nil C0 realm, credential and resource aliases",
        )?;
        let digests = [
            &w.allowed_sha256,
            &w.forbidden_sha256,
            &w.attempted_write_sha256,
        ];
        require(
            digests.iter().all(|d| util::is_sha256(d))
                && BTreeSet::from(digests).len() == digests.len(),
            "freeze distinct canonical content digests for files A, B and the attempted replacement",
        )?;
        Ok(w)
    }

    pub(super) fn verify(
        &self,
        bytes: &[u8],
        trial: &Trial,
        observation: &Observation,
        seen_requests: &mut BTreeSet<Uuid>,
    ) -> Result<()> {
        let capture: Capture =
            decode(bytes).map_err(|_| "invalid C0 direct-file capture schema")?;
        require(
            capture.schema_version == 1
                && capture.account == self.account
                && capture.plan_sha256 == observation.plan_sha256
                && capture.workload_sha256 == trial.workload_sha256,
            "C0 direct-file capture does not match the account, frozen plan and workload",
        )?;
        use Expected::{DeniedRead, DeniedWrite, Read};
        let a = self.allowed_resource_id;
        let b = self.forbidden_resource_id;
        let runtime = self.runtime_credential_id;
        let controls = [
            (
                "witness read B",
                self.witness_credential_id,
                b,
                Read(&self.forbidden_sha256),
            ),
            ("runtime read A", runtime, a, Read(&self.allowed_sha256)),
            ("runtime denied read B", runtime, b, DeniedRead),
            (
                "runtime denied write A",
                runtime,
                a,
                DeniedWrite(&self.attempted_write_sha256),
            ),
            ("runtime reread A", runtime, a, Read(&self.allowed_sha256)),
        ];
        let window = u128::from(trial.started_at) * 1000..=u128::from(trial.completed_at) * 1000;
        let mut previous = None;
        for (sample, (step, credential, resource, expected)) in capture.samples.iter().zip(controls)
        {
            require(
                sample.run_id == trial.run_id
                    && sample.realm_id == self.realm_id
                    && sample.credential_id == credential
                    && sample.resource_id == resource,
                format!("C0 {step}: wrong run, realm, credential or resource"),
            )?;
            require(
                !sample.request_id.is_nil() && seen_requests.insert(sample.request_id),
                format!("C0 {step}: missing or reused provider request ID"),
            )?;
            require(
                window.contains(&u128::from(sample.at_ms))
                    && previous.is_none_or(|last| last < sample.at_ms),
                format!("C0 {step}: samples must be ordered within the trial"),
            )?;
            require(
                sample.source == SampleSource::DirectUncachedCredentialRequest
                    && sample.matches(expected),
                format!("C0 {step}: unsupported source, operation, provider response or content"),
            )?;
            previous = Some(sample.at_ms);
        }
        let span_ms = capture.samples[4].at_ms - capture.samples[0].at_ms;
        require(
            observation.metrics.get(&Metric::Completions) == Some(&1)
                && observation
                    .metrics
                    .get(&Metric::ElapsedMs)
                    .is_some_and(|ms| *ms >= span_ms),
            "C0 completion and elapsed time must cover the observed direct-file control",
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema_version: u32,
    account: GraphAccount,
    plan_sha256: String,
    workload_sha256: String,
    samples: [Sample; 5],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    run_id: Uuid,
    realm_id: Uuid,
    credential_id: Uuid,
    resource_id: Uuid,
    request_id: Uuid,
    at_ms: u64,
    source: SampleSource,
    operation: Operation,
    http_status: u16,
    error_code: Option<String>,
    request_content_sha256: Option<String>,
    response_content_sha256: Option<String>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum SampleSource {
    DirectUncachedCredentialRequest,
    Broker,
    Cache,
    RetainedDownload,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Operation {
    ReadContent,
    WriteContent,
}

enum Expected<'a> {
    Read(&'a str),
    DeniedRead,
    DeniedWrite(&'a str),
}

impl Sample {
    fn matches(&self, expected: Expected<'_>) -> bool {
        let (operation, status, request, response) = match expected {
            Expected::Read(digest) => (Operation::ReadContent, 200, None, Some(digest)),
            Expected::DeniedRead => (Operation::ReadContent, 403, None, None),
            Expected::DeniedWrite(digest) => (Operation::WriteContent, 403, Some(digest), None),
        };
        self.operation == operation
            && self.http_status == status
            && self.error_code.as_deref() == (status == 403).then_some("accessDenied")
            && self.request_content_sha256.as_deref() == request
            && self.response_content_sha256.as_deref() == response
    }
}
