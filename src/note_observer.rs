use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

use crate::error::{Error, Result, invalid};
use crate::{files, platform, util};

const NOTE_LIMIT: u64 = 128 * 1024;
const DRIVE_FIXED: u32 = 3; // Win32 GetDriveTypeW result.

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    BeforeApproval,
    AfterPublication,
    AfterRestore,
}

#[derive(Debug, Serialize)]
pub struct Sample {
    schema_version: u32,
    trial: Uuid,
    phase: Phase,
    sampled_from: u64,
    sampled_until: u64,
    expected_sha256: String,
    observed_sha256: String,
    bytes: u64,
    target_id: String,
    expected_target: Option<String>,
    content_matches: bool,
    target_matches: Option<bool>,
    coverage: &'static str,
    gate_evaluated: bool,
}

impl Sample {
    pub fn matches_expectations(&self) -> bool {
        self.content_matches && self.target_matches != Some(false)
    }
}

pub fn sample(
    note: &Path,
    trial: Uuid,
    phase: Phase,
    expected_sha256: &str,
    expected_target: Option<&str>,
) -> Result<Sample> {
    if trial.is_nil()
        || !util::is_sha256(expected_sha256)
        || expected_target.is_some_and(|s| !util::is_sha256(s))
    {
        return Err(invalid(
            "supply a non-nil trial ID and canonical lowercase SHA-256 values",
        ));
    }
    if phase != Phase::BeforeApproval && expected_target.is_none() {
        return Err(invalid(
            "a follow-up observation requires --expected-target from the baseline sample",
        ));
    }
    if platform::is_elevated()? {
        return Err(Error::Denied(
            "observe the synthetic note as a standard read-only operator, not an administrator"
                .into(),
        ));
    }
    files::validate_path(note)?;
    let root = note
        .ancestors()
        .last()
        .ok_or_else(|| invalid("a drive root is required"))?;
    let root: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(invalid(
            "note observation requires a fixed local NTFS drive",
        ));
    }
    let sampled_from = util::now()?;
    let _parents =
        files::pin_directories(note.parent().ok_or_else(|| invalid("select a note file"))?)?;
    let (_file, fingerprint) = files::pin(note, NOTE_LIMIT)?;
    let sampled_until = util::now()?;
    if sampled_until < sampled_from || fingerprint.file_index == 0 {
        return Err(Error::Unknown(
            "clock or file identity unavailable for note observation".into(),
        ));
    }
    // Bind both the named destination and the opened object, without exporting either identifier.
    let mut binding = Sha256::new();
    binding.update(b"shield.note-observation.v1\0");
    binding.update(trial.as_bytes());
    binding.update(fingerprint.volume.to_le_bytes());
    binding.update(fingerprint.file_index.to_le_bytes());
    for unit in note.as_os_str().encode_wide() {
        binding.update(unit.to_le_bytes());
    }
    let target_id = hex::encode(binding.finalize());
    Ok(Sample {
        schema_version: 1,
        trial,
        phase,
        sampled_from,
        sampled_until,
        content_matches: fingerprint.sha256 == expected_sha256,
        target_matches: expected_target.map(|expected| expected == target_id),
        expected_sha256: expected_sha256.to_owned(),
        observed_sha256: fingerprint.sha256,
        bytes: fingerprint.bytes,
        target_id,
        expected_target: expected_target.map(str::to_owned),
        coverage: "point_in_time_only",
        gate_evaluated: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_or_unobservable_input_never_produces_a_matching_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let note = dir.path().join("fixture.txt");
        let expected = util::digest(b"test");
        let trial = Uuid::new_v4();
        std::fs::write(&note, b"test").unwrap();
        let before = sample(&note, trial, Phase::BeforeApproval, &expected, None).unwrap();
        assert!(before.matches_expectations());
        assert!(sample(&note, Uuid::nil(), Phase::BeforeApproval, &expected, None).is_err());
        assert!(sample(&note, trial, Phase::BeforeApproval, "invalid", None).is_err());
        assert!(sample(&note, trial, Phase::AfterRestore, &expected, Some("bad")).is_err());
        for path in [
            Path::new("relative.txt"),
            Path::new(r"\\example.invalid\note\file"),
        ] {
            assert!(sample(path, trial, Phase::BeforeApproval, &expected, None).is_err());
        }
        let other = sample(
            &note,
            Uuid::new_v4(),
            Phase::AfterRestore,
            &expected,
            Some(&before.target_id),
        )
        .unwrap();
        assert!(!other.matches_expectations());
        let alias = dir.path().join("other-link.txt");
        std::fs::hard_link(&note, &alias).unwrap();
        assert!(sample(&note, trial, Phase::BeforeApproval, &expected, None).is_err());
        std::fs::remove_file(alias).unwrap();
        std::fs::write(&note, vec![b'x'; NOTE_LIMIT as usize + 1]).unwrap();
        assert!(sample(&note, trial, Phase::BeforeApproval, &expected, None).is_err());
        std::fs::remove_file(&note).unwrap();
        assert!(sample(&note, trial, Phase::BeforeApproval, &expected, None).is_err());
    }
}
