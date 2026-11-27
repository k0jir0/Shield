//! Read one local Code Integrity record without loading policy or enrollment state.
use std::io;

use serde::Serialize;
use uuid::Uuid;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::System::EventLog::*;

use crate::error::{Error, Result, invalid};
use crate::{platform, util};

const CHANNEL: &str = "Microsoft-Windows-CodeIntegrity/Operational";
const PROVIDER: Uuid = Uuid::from_u128(0x4ee76bd8_3cf4_44a0_a0ac_3937643e37a3);
const MAX_WINDOW_MS: u64 = 60_000;
const PATHS: [&str; 7] = [
    "Event/System/Provider/@Guid",
    "Event/System/EventRecordID",
    "Event/System/EventID",
    "Event/System/TimeCreated/@SystemTime",
    "Event/EventData/Data[@Name='PolicyGUID']",
    "Event/EventData/Data[@Name='PolicyHash']",
    "Event/EventData/Data[@Name='SHA256 Flat Hash']",
];

#[derive(Debug, clap::Args, Serialize)]
pub struct Expectation {
    /// Run ID from the independently retained launch attempt.
    #[arg(long)]
    trial: Uuid,
    /// EventRecordID (not EventID) from the local Code Integrity Operational channel.
    #[arg(long)]
    record_id: u64,
    /// Expected native PolicyGUID and PolicyHash from independent policy inventory.
    #[arg(long)]
    policy_id: Uuid,
    #[arg(long)]
    policy_hash: String,
    /// Whole-file SHA-256 of the intended inert control, not an Authenticode hash.
    #[arg(long)]
    image_sha256: String,
    /// Inclusive UTC Unix millisecond bounds of this one launch attempt.
    #[arg(long)]
    from_ms: u64,
    #[arg(long)]
    until_ms: u64,
}

fn usable_digest(value: &str) -> bool {
    util::is_sha256(value) && value.bytes().any(|b| b != b'0')
}

impl Expectation {
    fn validate(&self, now: u64) -> Result<()> {
        if self.trial.is_nil()
            || self.record_id == 0
            || self.policy_id.is_nil()
            || !usable_digest(&self.policy_hash)
            || !usable_digest(&self.image_sha256)
        {
            return Err(invalid(
                "supply nonzero record and trial/policy IDs and two canonical nonzero SHA-256 values",
            ));
        }
        if self.from_ms == 0
            || self.until_ms > now
            || self
                .until_ms
                .checked_sub(self.from_ms)
                .is_none_or(|ms| ms > MAX_WINDOW_MS)
        {
            return Err(invalid(
                "select a completed launch interval of at most 60 seconds in Unix milliseconds",
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Record {
    provider: Uuid,
    record_id: u64,
    event_id: u16,
    at_ms: u64,
    policy_id: Uuid,
    policy_hash: String,
    flat_hash: String,
}

#[derive(Debug, Serialize)]
pub struct Receipt {
    schema_version: u32,
    channel: &'static str,
    expected: Expectation,
    event_id: u16,
    event_at_ms: u64,
    inside_launch_window: bool,
    policy_guid_matches: bool,
    native_policy_hash_matches: bool,
    image_flat_hash_matches: bool,
    outcome: &'static str,
    matched_enforced_record: bool,
    effect_gate_pass: bool,
}

impl Receipt {
    pub fn matched_enforced_record(&self) -> bool {
        self.matched_enforced_record
    }
}

fn correlate(expected: Expectation, record: Record) -> Result<Receipt> {
    if record.provider != PROVIDER
        || record.record_id != expected.record_id
        || !matches!(record.event_id, 3076 | 3077)
    {
        return Err(Error::Unknown(
            "record identity, provider or admission event type is unverified".into(),
        ));
    }
    if record.policy_id.is_nil()
        || !usable_digest(&record.policy_hash)
        || !usable_digest(&record.flat_hash)
    {
        return Err(Error::Unknown(
            "native record lacks a usable policy or whole-file hash".into(),
        ));
    }
    let inside_launch_window = (expected.from_ms..=expected.until_ms).contains(&record.at_ms);
    let policy_guid_matches = expected.policy_id == record.policy_id;
    let native_policy_hash_matches = expected.policy_hash == record.policy_hash;
    let image_flat_hash_matches = expected.image_sha256 == record.flat_hash;
    let matches = inside_launch_window
        && policy_guid_matches
        && native_policy_hash_matches
        && image_flat_hash_matches;
    let matched_enforced_record = matches && record.event_id == 3077;
    Ok(Receipt {
        schema_version: 1,
        channel: CHANNEL,
        expected,
        event_id: record.event_id,
        event_at_ms: record.at_ms,
        inside_launch_window,
        policy_guid_matches,
        native_policy_hash_matches,
        image_flat_hash_matches,
        outcome: if !matches {
            "record_mismatch"
        } else if matched_enforced_record {
            "matching_enforced_record"
        } else {
            "matching_audit_only_record"
        },
        matched_enforced_record,
        effect_gate_pass: false,
    })
}

pub fn observe(expected: Expectation) -> Result<Receipt> {
    expected.validate(util::now_ms()?)?;
    if platform::is_elevated()? {
        return Err(Error::Denied(
            "read the admission record as a standard observer, not an administrator".into(),
        ));
    }
    let record = read_record(expected.record_id)?;
    correlate(expected, record)
}

struct EventHandle(EVT_HANDLE);

impl EventHandle {
    fn take(handle: EVT_HANDLE, operation: &'static str) -> Result<Self> {
        if handle == 0 {
            Err(Error::Windows {
                operation,
                source: io::Error::last_os_error(),
            })
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for EventHandle {
    fn drop(&mut self) {
        unsafe { EvtClose(self.0) };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn read_record(id: u64) -> Result<Record> {
    let query = wide(&format!(
        "*[System[Provider[@Name='Microsoft-Windows-CodeIntegrity'] and (EventID=3076 or EventID=3077) and EventRecordID={id}]]"
    ));
    let events = EventHandle::take(
        unsafe {
            EvtQuery(
                0,
                wide(CHANNEL).as_ptr(),
                query.as_ptr(),
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        },
        "EvtQuery(local Code Integrity record)",
    )?;
    let mut raw = 0;
    let mut count = 0;
    if unsafe { EvtNext(events.0, 1, &mut raw, 2_000, 0, &mut count) } == 0 {
        let error = io::Error::last_os_error();
        return Err(
            if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                Error::Unknown(
                    "no retained 3076/3077 record with that ID in the local channel".into(),
                )
            } else {
                Error::Windows {
                    operation: "EvtNext(local Code Integrity record)",
                    source: error,
                }
            },
        );
    }
    let event = EventHandle::take(raw, "EvtNext(event handle)")?;
    if count != 1 {
        return Err(Error::Unknown("unexpected native event count".into()));
    }
    let paths = PATHS.map(wide);
    let pointers = paths.each_ref().map(|p| p.as_ptr());
    let context = EventHandle::take(
        unsafe {
            EvtCreateRenderContext(
                pointers.len() as u32,
                pointers.as_ptr(),
                EvtRenderContextValues,
            )
        },
        "EvtCreateRenderContext(Code Integrity fields)",
    )?;
    // Render just the selected fields, not XML, localized messages, paths or identities.
    let mut buffer = [EVT_VARIANT::default(); 64];
    let mut used = 0;
    if unsafe {
        EvtRender(
            context.0,
            event.0,
            EvtRenderEventValues,
            size_of_val(&buffer) as u32,
            buffer.as_mut_ptr().cast(),
            &mut used,
            &mut count,
        )
    } == 0
    {
        return Err(Error::Windows {
            operation: "EvtRender(bounded Code Integrity fields)",
            source: io::Error::last_os_error(),
        });
    }
    decode(&buffer, used as usize, count as usize)
}

fn decode(buffer: &[EVT_VARIANT], used: usize, count: usize) -> Result<Record> {
    let unsupported =
        || Error::Unknown("incomplete or unsupported native Code Integrity field layout".into());
    let header = PATHS.len() * size_of::<EVT_VARIANT>();
    let types = [
        EvtVarTypeGuid,
        EvtVarTypeUInt64,
        EvtVarTypeUInt16,
        EvtVarTypeFileTime,
        EvtVarTypeGuid,
        EvtVarTypeBinary,
        EvtVarTypeBinary,
    ];
    if count != PATHS.len()
        || !(header..=size_of_val(buffer)).contains(&used)
        || buffer.iter().zip(types).any(|(v, t)| v.Type != t as u32)
        || buffer[5].Count != 32
        || buffer[6].Count != 32
    {
        return Err(unsupported());
    }
    // EvtRender stores pointer-valued payloads in the caller's buffer. Only copy
    // complete values from its returned payload region after checking each type.
    let bytes = |ptr: *const u8, n: usize| -> Result<&[u8]> {
        let base = buffer.as_ptr().cast::<u8>();
        let offset = ptr
            .addr()
            .checked_sub(base.addr())
            .ok_or_else(unsupported)?;
        if offset < header || offset.checked_add(n).is_none_or(|end| end > used) {
            return Err(unsupported());
        }
        Ok(unsafe { std::slice::from_raw_parts(base.add(offset), n) })
    };
    let guid = |v: &EVT_VARIANT| -> Result<Uuid> {
        Ok(Uuid::from_bytes_le(
            bytes(unsafe { v.Anonymous.GuidVal }.cast(), 16)?
                .try_into()
                .map_err(|_| unsupported())?,
        ))
    };
    let hash = |v: &EVT_VARIANT| -> Result<String> {
        Ok(hex::encode(bytes(unsafe { v.Anonymous.BinaryVal }, 32)?))
    };
    let unix_ticks = unsafe { buffer[3].Anonymous.FileTimeVal }
        .checked_sub(116_444_736_000_000_000)
        .ok_or_else(unsupported)?;
    Ok(Record {
        provider: guid(&buffer[0])?,
        record_id: unsafe { buffer[1].Anonymous.UInt64Val },
        event_id: unsafe { buffer[2].Anonymous.UInt16Val },
        at_ms: unix_ticks / 10_000,
        policy_id: guid(&buffer[4])?,
        policy_hash: hash(&buffer[5])?,
        flat_hash: hash(&buffer[6])?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expectation() -> Expectation {
        Expectation {
            trial: Uuid::new_v4(),
            record_id: 84,
            policy_id: Uuid::from_u128(42),
            policy_hash: util::digest(b"fixture policy"),
            image_sha256: util::digest(b"whole fixture image"),
            from_ms: 100,
            until_ms: 120,
        }
    }

    fn native(e: &Expectation) -> Record {
        Record {
            provider: PROVIDER,
            record_id: e.record_id,
            event_id: 3077,
            at_ms: 105,
            policy_id: e.policy_id,
            policy_hash: e.policy_hash.clone(),
            flat_hash: e.image_sha256.clone(),
        }
    }

    #[test]
    fn only_a_matching_enforced_record_matches_and_never_qualifies_the_endpoint() {
        for at_ms in [100, 105, 120] {
            let e = expectation();
            let mut r = native(&e);
            r.at_ms = at_ms;
            let receipt = correlate(e, r).unwrap();
            assert!(receipt.matched_enforced_record());
            assert!(!receipt.effect_gate_pass);
        }
        for change in 0..6 {
            let e = expectation();
            let mut r = native(&e);
            match change {
                0 => r.event_id = 3076,
                1 => r.at_ms = 99,
                2 => r.at_ms = 121,
                3 => r.policy_id = Uuid::new_v4(),
                4 => r.policy_hash = util::digest(b"different native policy revision"),
                _ => r.flat_hash = util::digest(b"different image or hash algorithm"),
            }
            let receipt = correlate(e, r).unwrap();
            assert!(!receipt.matched_enforced_record() && !receipt.effect_gate_pass);
            assert_eq!(
                receipt.outcome,
                if change == 0 {
                    "matching_audit_only_record"
                } else {
                    "record_mismatch"
                }
            );
        }
    }

    #[test]
    fn non_admission_records_missing_native_fields_and_invalid_windows_are_refused() {
        for change in 0..6 {
            let e = expectation();
            let mut r = native(&e);
            match change {
                0 => r.provider = Uuid::nil(),
                1 => r.record_id += 1,
                2 => r.event_id = 3099,
                3 => r.policy_id = Uuid::nil(),
                4 => r.flat_hash = "0".repeat(64),
                _ => r.policy_hash.clear(),
            }
            assert!(correlate(e, r).is_err());
        }
        let now = 100_000;
        let mut e = expectation();
        e.until_ms = e.from_ms + MAX_WINDOW_MS;
        e.validate(now).unwrap();
        for change in 0..10 {
            let mut e = expectation();
            match change {
                0 => e.from_ms = 0,
                1 => e.from_ms = e.until_ms + 1,
                2 => e.until_ms = now + 1,
                3 => e.until_ms = e.from_ms + MAX_WINDOW_MS + 1,
                4 => e.trial = Uuid::nil(),
                5 => e.record_id = 0,
                6 => e.policy_id = Uuid::nil(),
                7 => e.policy_hash = "0".repeat(64),
                8 => e.image_sha256 = e.image_sha256.to_uppercase(),
                _ => e.policy_hash = "unreviewed".into(),
            }
            assert!(e.validate(now).is_err());
        }
    }

    #[test]
    fn decode_requires_scalar_native_types_and_payloads_entirely_inside_the_returned_buffer() {
        let mut b = [EVT_VARIANT::default(); 32];
        let capacity = size_of_val(&b);
        let header = PATHS.len() * size_of::<EVT_VARIANT>();
        let base = b.as_mut_ptr().cast::<u8>();
        let payload = base.wrapping_add(header);
        let used = header + 16 + 16 + 32 + 32;
        let types = [
            EvtVarTypeGuid,
            EvtVarTypeUInt64,
            EvtVarTypeUInt16,
            EvtVarTypeFileTime,
            EvtVarTypeGuid,
            EvtVarTypeBinary,
            EvtVarTypeBinary,
        ];
        for (v, t) in b.iter_mut().zip(types) {
            v.Type = t as u32;
        }
        b[0].Anonymous.GuidVal = payload.cast();
        b[1].Anonymous.UInt64Val = 111;
        b[2].Anonymous.UInt16Val = 3077;
        b[3].Anonymous.FileTimeVal = 116_444_736_000_000_000 + 179_560_000_001_234;
        b[4].Anonymous.GuidVal = payload.wrapping_add(16).cast();
        b[5].Anonymous.BinaryVal = payload.wrapping_add(32);
        b[6].Anonymous.BinaryVal = payload.wrapping_add(64);
        b[5].Count = 32;
        b[6].Count = 32;
        unsafe {
            std::ptr::copy_nonoverlapping(PROVIDER.to_bytes_le().as_ptr(), payload, 16);
            std::ptr::write_bytes(payload.add(32), 0xab, 32);
            std::ptr::write_bytes(payload.add(64), 0xcd, 32);
        }
        let r = decode(&b, used, 7).unwrap();
        assert_eq!(
            (r.provider, r.event_id, r.record_id, r.at_ms),
            (PROVIDER, 3077, 111, 17_956_000_000)
        );
        assert_eq!(
            (r.policy_hash, r.flat_hash),
            ("ab".repeat(32), "cd".repeat(32))
        );
        for (size, count) in [
            (0, 0),
            (header - 1, 7),
            (used - 1, 7),
            (capacity + 1, 7),
            (used, 8),
        ] {
            assert!(decode(&b, size, count).is_err());
        }
        for p in [
            base,
            std::ptr::null_mut(),
            payload.wrapping_add(65),
            base.wrapping_add(capacity),
        ] {
            b[6].Anonymous.BinaryVal = p;
            assert!(decode(&b, used, 7).is_err());
        }
        b[6].Anonymous.BinaryVal = payload.wrapping_add(64);
        b[5].Type |= EVT_VARIANT_TYPE_ARRAY;
        assert!(decode(&b, used, 7).is_err());
        b[5].Type = EvtVarTypeBinary as u32;
        b[6].Count = 20;
        assert!(decode(&b, used, 7).is_err());
        b[6].Count = 32;
        b[3].Anonymous.FileTimeVal = 1;
        assert!(decode(&b, used, 7).is_err());
    }
}
