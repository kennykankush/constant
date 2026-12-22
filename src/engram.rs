//! True-Name Shepardized Engrams & Zero-LLM Mechanical Scar Harvester.
//!
//! Architectural doctrine (Pluto × Earthsea × Chainsaw Man × Talmud):
//! - Canonical durable truth lives in `~/.constant/engrams.jsonl`, protected by
//!   an exclusive `flock` (`~/.constant/.engrams.lock`) and atomic tmp+fsync+rename.
//!   `~/.constant/index.sqlite` mirrors engrams as a strictly derived view.
//! - Every Engram is strictly fenced by canonical `repo_root` (A.T. Field —
//!   zero cross-repo contamination) and bound to Earthsea True Names
//!   (`file_path`, `blob_sha256`, optional `symbol_hint`, `commit_sha`).
//! - Before entering waking context, every Engram is Shepardized in `<5ms` with
//!   zero LLM calls against live files on disk:
//!     * `good_law` — `blob_sha256` still matches verbatim.
//!     * `distinguished` — file shifted nearby, but `symbol_hint` survives.
//!     * `dormant` — dependencies absent or incompatible until an exact match
//!     * `overruled` — an explicit or legacy veto, silenced permanently
//!       (zero Chainsaw Man ghost-limbs) while kept auditable.
//! - Every persisted string is recursively redacted via `alembic::redact_text`.

use std::collections::BTreeSet;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::alembic::ir::UniversalSession;
#[cfg(test)]
use crate::alembic::ir::SessionEvent;
use crate::alembic::{self, render, sha256};

pub const ENGRAM_SCHEMA: &str = "constant-engram/v1";
pub const DEFAULT_WHISPER_BUDGET_CHARS: usize = 320;
const MAX_WHISPERS_PER_TURN: usize = 2;
pub const MAX_ENGRAM_DEPS: usize = 4_096;
pub const MAX_ENGRAM_LEGACY_IDS: usize = 4_096;
pub const MAX_ENGRAM_EVIDENCE_IDS: usize = 16_384;
pub const MAX_ENGRAM_VETO_EVENTS: usize = 4_096;

fn deserialize_bounded_deps<'de, D>(deserializer: D) -> std::result::Result<Vec<TrueNameDep>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    crate::experience::check::deserialize_bounded_vec::<D, TrueNameDep, MAX_ENGRAM_DEPS>(
        deserializer,
    )
}

fn deserialize_bounded_legacy_ids<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    crate::experience::check::deserialize_bounded_vec::<D, String, MAX_ENGRAM_LEGACY_IDS>(
        deserializer,
    )
}

fn deserialize_bounded_evidence_ids<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    crate::experience::check::deserialize_bounded_vec::<D, String, MAX_ENGRAM_EVIDENCE_IDS>(
        deserializer,
    )
}

fn deserialize_bounded_veto_events<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    crate::experience::check::deserialize_bounded_vec::<D, String, MAX_ENGRAM_VETO_EVENTS>(
        deserializer,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngramKind {
    /// Negative scar earned from a verified failure or repeated trap.
    Scar,
    /// Talmudic minority dissent: rejected approach + why it failed.
    Dissent,
    /// Calibrated positive heuristic prior backed by winning outcomes.
    Prior,
    /// Compiled deterministic check/command pulled out of LLM tokens.
    Reflex,
}

impl EngramKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "scar" => Ok(Self::Scar),
            "dissent" => Ok(Self::Dissent),
            "prior" => Ok(Self::Prior),
            "reflex" => Ok(Self::Reflex),
            other => bail!("unknown engram kind `{other}` (expected scar|dissent|prior|reflex)"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Scar => "scar",
            Self::Dissent => "dissent",
            Self::Prior => "prior",
            Self::Reflex => "reflex",
        }
    }

    fn whisper_priority(self) -> u8 {
        match self {
            Self::Scar => 4,
            Self::Dissent => 3,
            Self::Prior => 2,
            Self::Reflex => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LawStatus {
    /// True-Name dependencies match live disk state verbatim.
    GoodLaw,
    /// Underlying file shifted, but the bound symbol still survives.
    Distinguished,
    /// Dependencies are unavailable in this checkout. Only an exact match
    /// can reactivate the lesson. Its original dependencies remain immutable.
    Dormant,
    /// Permanent veto, including ambiguous historical overrules.
    Overruled,
}

impl LawStatus {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "good_law" | "good" | "active" => Ok(Self::GoodLaw),
            "distinguished" => Ok(Self::Distinguished),
            "dormant" => Ok(Self::Dormant),
            "overruled" | "stale" => Ok(Self::Overruled),
            other => bail!(
                "unknown engram status `{other}` (expected good_law|distinguished|dormant|overruled)"
            ),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GoodLaw => "good_law",
            Self::Distinguished => "distinguished",
            Self::Overruled => "overruled",
            Self::Dormant => "dormant",
        }
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::GoodLaw | Self::Distinguished)
    }
}

/// Earthsea True-Name anchor tying an Engram to verifiable disk/git ontology.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrueNameDep {
    pub file_path: String,
    pub blob_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
}

/// Immutable provenance address back to the sealed Dry Master tape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngramProvenance {
    pub handle: String,
    pub chapter: u32,
    pub turn: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub evidence: Option<crate::experience::Evidence>,
}

/// One typed, redacted, scope-fenced, True-Name-anchored cognitive engram.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Engram {
    #[serde(default = "default_engram_schema")]
    pub schema: String,
    pub id: String,
    pub kind: EngramKind,
    /// Canonical repository root — hard A.T. Field preventing cross-repo leaks.
    pub repo_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_glob: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dissent_reason: Option<String>,
    /// Calibrated decision weight (negative for scars/dissents, positive for priors).
    pub valence: f32,
    #[serde(default)]
    pub wins: u32,
    #[serde(default)]
    pub losses: u32,
    #[serde(default, deserialize_with = "deserialize_bounded_deps")]
    pub deps: Vec<TrueNameDep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<EngramProvenance>,
    #[serde(default = "default_good_law")]
    pub status: LawStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overruled_by: Option<String>,
    #[serde(default)]
    pub dream_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dream_run_id: Option<String>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
    // Additive PortableEngramV2 identity & merge fields (Phase 1C)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_bounded_legacy_ids"
    )]
    pub legacy_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_key: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_bounded_evidence_ids"
    )]
    pub evidence_ids: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_bounded_veto_events"
    )]
    pub veto_events: Vec<String>,
    /// Transaction-unique mutation UUID (`P0-07`) so surgical rollback never relies on
    /// 1-second wall-clock resolution (preserving same-second concurrent vetoes/harvests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_mutation_id: Option<String>,
}

fn default_engram_schema() -> String {
    ENGRAM_SCHEMA.to_string()
}

fn default_good_law() -> LawStatus {
    LawStatus::GoodLaw
}

#[derive(Clone, Debug, Serialize)]
pub struct ShepardizeHitBatch {
    pub repo_root: String,
    pub path: String,
    pub active_hits: Vec<Engram>,
    pub newly_overruled: usize,
    pub newly_dormant: usize,
    pub reactivated: usize,
    pub newly_distinguished: usize,
    pub whisper_text: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ShepardizeSummary {
    pub repo_root: String,
    pub checked: usize,
    pub good_law: usize,
    pub distinguished: usize,
    pub overruled: usize,
    pub dormant: usize,
    pub reactivated: usize,
    pub changed: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct HarvestReport {
    pub sessions_scanned: usize,
    pub engrams_minted: usize,
    pub engrams_reinforced: usize,
    pub minted_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Paths, flock & atomic persistence
// ---------------------------------------------------------------------------

fn constant_home() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".constant"))
}

pub fn engrams_path() -> Result<PathBuf> {
    Ok(constant_home()?.join("engrams.jsonl"))
}

struct EngramLock {
    #[cfg(unix)]
    _file: fs::File,
}

impl EngramLock {
    fn acquire() -> Result<Self> {
        let dir = constant_home()?;
        Self::acquire_in(&dir)
    }

    fn acquire_in(dir: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = crate::brain::archive::open_lock_file_contained(dir, ".engrams.lock")?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self { _file: file })
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)?;
            restrict_dir(dir);
            Ok(Self {})
        }
    }
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::brain::archive::write_atomic_file_mode(path, bytes, 0o600, true)
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Hardened descriptor-relative no-follow loader for `engrams.jsonl` (`P0-06` & `P0-07`).
/// When `strict == true`, ANY undecodable non-empty JSONL line fails closed so destructive
/// read-modify-write paths can NEVER silently discard corrupt or newer rows!
/// Strict schema and structural validator enforced on EVERY strict read, pending load,
/// merge input, rollback output, and durable publication (`R7-P0-02` & `P0-07`).
pub fn validate_engram_schema(eng: &Engram) -> Result<()> {
    if eng.schema != ENGRAM_SCHEMA {
        bail!(
            "unsupported engram schema `{}` (expected `{ENGRAM_SCHEMA}`) — refusing unsafe publication or rewrite (R7-P0-02)",
            eng.schema
        );
    }
    if !eng.valence.is_finite() {
        bail!(
            "invalid non-finite engram valence for `{}` — refusing publication",
            eng.id
        );
    }
    if eng
        .stable_id
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        bail!(
            "invalid empty/whitespace stable_id on engram `{}` — refusing publication (R9-06)",
            eng.id
        );
    }
    if eng.deps.len() > MAX_ENGRAM_DEPS {
        bail!(
            "engram `{}` deps cardinality ({}) exceeds limit ({MAX_ENGRAM_DEPS}) (R9-11)",
            eng.id,
            eng.deps.len()
        );
    }
    if eng.legacy_ids.len() > MAX_ENGRAM_LEGACY_IDS {
        bail!(
            "engram `{}` legacy_ids cardinality ({}) exceeds limit ({MAX_ENGRAM_LEGACY_IDS}) (R9-11)",
            eng.id,
            eng.legacy_ids.len()
        );
    }
    if eng.evidence_ids.len() > MAX_ENGRAM_EVIDENCE_IDS {
        bail!(
            "engram `{}` evidence_ids cardinality ({}) exceeds limit ({MAX_ENGRAM_EVIDENCE_IDS}) (R9-11)",
            eng.id,
            eng.evidence_ids.len()
        );
    }
    if eng.veto_events.len() > MAX_ENGRAM_VETO_EVENTS {
        bail!(
            "engram `{}` veto_events cardinality ({}) exceeds limit ({MAX_ENGRAM_VETO_EVENTS}) (R9-11)",
            eng.id,
            eng.veto_events.len()
        );
    }
    if let Some(ev) = eng.provenance.as_ref().and_then(|p| p.evidence.as_ref()) {
        let max_t = crate::experience::check::MAX_EVIDENCE_TEST_IDS;
        let max_c = crate::experience::episode::MAX_EVIDENCE_CONSTRAINT_TURNS;
        if ev.initial_tests.passed_ids.len() > max_t || ev.initial_tests.failed_ids.len() > max_t {
            bail!(
                "engram `{}` provenance initial_tests cardinality exceeds limit ({max_t}) (R9-11)",
                eng.id
            );
        }
        if let Some(ref rt) = ev.recheck_tests
            && (rt.passed_ids.len() > max_t || rt.failed_ids.len() > max_t)
        {
            bail!(
                "engram `{}` provenance recheck_tests cardinality exceeds limit ({max_t}) (R9-11)",
                eng.id
            );
        }
        if ev.constraint_turns.len() > max_c {
            bail!(
                "engram `{}` provenance constraint_turns cardinality ({}) exceeds limit ({max_c}) (R9-11)",
                eng.id,
                ev.constraint_turns.len()
            );
        }
    }
    Ok(())
}

struct ResilientBoundedStr(Option<String>);

impl<'de> Deserialize<'de> for ResilientBoundedStr {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ResilientBoundedStr;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                let capped = if v.len() <= 256 {
                    v.to_string()
                } else {
                    let mut end = 256;
                    while end > 0 && !v.is_char_boundary(end) {
                        end -= 1;
                    }
                    v[..end].to_string()
                };
                Ok(ResilientBoundedStr(Some(capped)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(ResilientBoundedStr(None))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<Self::Value, E> {
                Ok(ResilientBoundedStr(None))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientBoundedStr(None))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientBoundedStr(None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientBoundedStr(None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(ResilientBoundedStr(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(ResilientBoundedStr(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct ResilientNonNullFlag(bool);

impl<'de> Deserialize<'de> for ResilientNonNullFlag {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ResilientNonNullFlag;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(ResilientNonNullFlag(false))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<Self::Value, E> {
                Ok(ResilientNonNullFlag(true))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientNonNullFlag(true))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientNonNullFlag(true))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientNonNullFlag(true))
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<Self::Value, E> {
                Ok(ResilientNonNullFlag(true))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(ResilientNonNullFlag(true))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(ResilientNonNullFlag(true))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Resilient streaming probe for `veto_events`: empty array or `null` -> `false`, non-empty array
/// (streamed via `IgnoredAny`) -> `true`, AND any malformed non-null non-array value -> `true`
/// (fail-closed, never aborting the surrounding `EngramErrorProbe` visit!).
struct ResilientVetoEventsFlag(bool);

impl<'de> Deserialize<'de> for ResilientVetoEventsFlag {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ResilientVetoEventsFlag;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON array or null")
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(ResilientVetoEventsFlag(false))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut any = false;
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    any = true;
                }
                Ok(ResilientVetoEventsFlag(any))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<Self::Value, E> {
                Ok(ResilientVetoEventsFlag(true))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientVetoEventsFlag(true))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientVetoEventsFlag(true))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> {
                Ok(ResilientVetoEventsFlag(true))
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<Self::Value, E> {
                Ok(ResilientVetoEventsFlag(true))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(ResilientVetoEventsFlag(true))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Resilient single-pass streaming probe for rejected engram lines (`R10-08` & R12 review):
/// avoids allocating a full `serde_json::Value` DOM for oversized nested arrays, bounds retained
/// `id`/`status` strings to `<= 256` bytes, and ignores wrong-typed sibling fields without
/// aborting map traversal so a malformed field alongside `"status": "overruled"` ALWAYS fails
/// closed!
struct EngramErrorProbe {
    id: Option<String>,
    status: Option<String>,
    saw_overruled_status: bool,
    has_overruled_by: bool,
    has_veto_events: bool,
    has_summary: bool,
}

impl<'de> Deserialize<'de> for EngramErrorProbe {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = EngramErrorProbe;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut probe = EngramErrorProbe {
                    id: None,
                    status: None,
                    saw_overruled_status: false,
                    has_overruled_by: false,
                    has_veto_events: false,
                    has_summary: false,
                };
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "id" => {
                            let v: ResilientBoundedStr = map.next_value()?;
                            if v.0.is_some() {
                                probe.id = v.0;
                            }
                        }
                        "status" => {
                            let v: ResilientBoundedStr = map.next_value()?;
                            if v.0.as_deref() == Some("overruled") {
                                probe.saw_overruled_status = true;
                            }
                            if v.0.is_some() {
                                probe.status = v.0;
                            }
                        }
                        "overruled_by" => {
                            let v: ResilientNonNullFlag = map.next_value()?;
                            probe.has_overruled_by |= v.0;
                        }
                        "veto_events" => {
                            let v: ResilientVetoEventsFlag = map.next_value()?;
                            probe.has_veto_events |= v.0;
                        }
                        "summary" => {
                            let v: ResilientNonNullFlag = map.next_value()?;
                            probe.has_summary |= v.0;
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(probe)
            }
        }
        deserializer.deserialize_map(V)
    }
}

fn load_engrams_from_no_follow(path: &Path, strict: bool) -> Result<Vec<Engram>> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(e).with_context(|| format!("could not stat {}", path.display()));
        }
    }
    let file = crate::brain::archive::open_regular_no_follow(path)
        .with_context(|| format!("could not open {}", path.display()))?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "refusing engrams ledger {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                euid
            );
        }
        if strict && meta.nlink() != 1 {
            bail!(
                "refusing hard-linked engrams ledger {} (nlink={})",
                path.display(),
                meta.nlink()
            );
        }
    }
    if meta.len() > MAX_LOCAL_ENGRAMS_BYTES {
        bail!(
            "engrams ledger {} exceeds read cap ({} > {} bytes)",
            path.display(),
            meta.len(),
            MAX_LOCAL_ENGRAMS_BYTES
        );
    }
    let mut raw_bytes = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    let mut limited = file.take(MAX_LOCAL_ENGRAMS_BYTES.saturating_add(1));
    limited.read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() as u64 > MAX_LOCAL_ENGRAMS_BYTES {
        bail!(
            "engrams ledger {} grew past read cap ({} bytes)",
            path.display(),
            MAX_LOCAL_ENGRAMS_BYTES
        );
    }
    let raw = String::from_utf8(raw_bytes)
        .with_context(|| format!("invalid UTF-8 in {}", path.display()))?;
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Engram>(trimmed) {
            Ok(eng) => {
                if strict {
                    validate_engram_schema(&eng).with_context(|| {
                        format!(
                            "invalid engram row at {}:{} — refusing lossy rewrite",
                            path.display(),
                            idx + 1
                        )
                    })?;
                }
                out.push(eng);
            }
            Err(e) if strict => {
                let probe = serde_json::from_str::<EngramErrorProbe>(trimmed).ok();
                let id_tag = probe
                    .as_ref()
                    .and_then(|p| p.id.as_deref())
                    .map(|id| format!(" `{id}`"))
                    .unwrap_or_default();
                return Err(e).with_context(|| {
                    format!(
                        "corrupted or oversized engram row{id_tag} at {}:{} — refusing lossy rewrite",
                        path.display(),
                        idx + 1
                    )
                });
            }
            Err(e) => {
                // R10-08: NEVER silently discard a well-formed historical engram row that exceeds
                // a new cardinality cap OR carries permanent veto state (`status == "overruled"`,
                // `overruled_by`, `veto_events`) — fail CLOSED explicitly using our resilient
                // streaming `EngramErrorProbe` so oversized or partially-malformed rows neither
                // allocate full JSON DOM trees nor bypass vetoes!
                let err_msg = e.to_string();
                let is_cardinality_cap = err_msg.contains("exceeds hard limit");
                let probe = serde_json::from_str::<EngramErrorProbe>(trimmed).ok();
                let is_historical_engram_or_veto = probe.as_ref().is_some_and(|p| {
                    p.saw_overruled_status
                        || p.status.as_deref() == Some("overruled")
                        || p.has_overruled_by
                        || p.has_veto_events
                        || (is_cardinality_cap && (p.id.is_some() || p.has_summary))
                });
                if is_cardinality_cap || is_historical_engram_or_veto {
                    let row_id = probe
                        .as_ref()
                        .and_then(|p| p.id.as_deref())
                        .unwrap_or("<unknown>");
                    bail!(
                        "historical engram row `{row_id}` at {}:{} failed bounded deserialization ({err_msg}); failing closed to prevent silent veto/engram loss (R10-08)",
                        path.display(),
                        idx + 1
                    );
                }
            }
        }
    }
    Ok(out)
}

fn load_engrams_strict() -> Result<Vec<Engram>> {
    let path = engrams_path()?;
    load_engrams_from_no_follow(&path, true)
}

/// Load all canonical engrams from `~/.constant/engrams.jsonl` (read-only, no-follow).
pub fn load_engrams() -> Result<Vec<Engram>> {
    let path = engrams_path()?;
    load_engrams_from_no_follow(&path, false)
}

pub const MAX_LOCAL_ENGRAMS_BYTES: u64 = 256 * 1024 * 1024;

fn serialize_engrams_checked(engrams: &[Engram]) -> Result<String> {
    serialize_engrams_checked_with_limit(engrams, MAX_LOCAL_ENGRAMS_BYTES)
}

fn serialize_engrams_checked_with_limit(engrams: &[Engram], max_bytes: u64) -> Result<String> {
    let mut buf = String::new();
    for eng in engrams {
        validate_engram_schema(eng)?;
        buf.push_str(&serde_json::to_string(eng)?);
        buf.push('\n');
    }
    if buf.len() as u64 > max_bytes {
        bail!(
            "merged engrams.jsonl ({} bytes) would exceed local readable bound ({max_bytes} bytes); refusing write (R6-P0-03)",
            buf.len()
        );
    }
    Ok(buf)
}

fn save_engrams_locked(engrams: &[Engram]) -> Result<()> {
    let path = engrams_path()?;
    let buf = serialize_engrams_checked(engrams)?;
    atomic_write_bytes(&path, buf.as_bytes())
}

/// Redact all prose fields of an engram before persisting or exporting
/// (AGENTS.md Invariant #4).
pub fn redact_engram(engram: &mut Engram) {
    let (sum, _) = alembic::redact_text(&engram.summary);
    engram.summary = clip_clean(&sum, 240);
    if let Some(ref dissent) = engram.dissent_reason {
        let (d, _) = alembic::redact_text(dissent);
        let clipped = clip_clean(&d, 220);
        engram.dissent_reason = if clipped.is_empty() {
            None
        } else {
            Some(clipped)
        };
    }
}

/// Mint a deterministic content-addressed engram ID (`eng-<12hex>`).
pub fn mint_engram_id(
    repo_root: &str,
    kind: EngramKind,
    summary: &str,
    deps: &[TrueNameDep],
) -> String {
    let mut dep_paths: Vec<&str> = deps.iter().map(|d| d.file_path.as_str()).collect();
    dep_paths.sort_unstable();
    dep_paths.dedup();
    let norm_sum = summary
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let key = format!(
        "{}|{}|{}|{}",
        repo_root,
        kind.label(),
        dep_paths.join(","),
        norm_sum
    );
    let hex = sha256::hex_bytes(key.as_bytes());
    format!("eng-{}", &hex[..12])
}

/// Mint a machine-independent portable engram identity (`peng-<16hex>`) keyed by
/// `repo_key` instead of an absolute filesystem `repo_root`.
pub fn mint_portable_engram_id(
    repo_key: &str,
    kind: EngramKind,
    summary: &str,
    deps: &[TrueNameDep],
) -> String {
    let mut dep_paths: Vec<&str> = deps.iter().map(|d| d.file_path.as_str()).collect();
    dep_paths.sort_unstable();
    dep_paths.dedup();
    let norm_sum = summary
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let key = format!(
        "constant-engram/v2|{}|{}|{}|{}",
        repo_key,
        kind.label(),
        dep_paths.join(","),
        norm_sum
    );
    let hex = sha256::hex_bytes(key.as_bytes());
    format!("peng-{}", &hex[..16])
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EngramMergeReport {
    pub inserted: usize,
    pub merged: usize,
    pub unchanged: usize,
    pub rebound: usize,
    pub vetoes_preserved: usize,
    pub suppressed_by_tombstone: usize,
    /// Transaction-unique mutation UUID stamped onto rows touched by this merge (P0-07).
    #[serde(skip)]
    pub mutation_id: String,
    /// Exact IDs newly inserted by this merge (for surgical rollback — P0-07).
    #[serde(skip)]
    pub inserted_ids: Vec<String>,
    /// Exact pre-merge snapshots of pre-existing rows modified by this merge (P0-07).
    #[serde(skip)]
    pub merged_preimages: Vec<Engram>,
}

fn engram_evidence_fingerprint(e: &Engram) -> Option<String> {
    let p = e.provenance.as_ref()?;
    let raw = format!(
        "{}:{}:{}:{}",
        p.handle,
        p.chapter,
        p.turn,
        p.source_sha256.as_deref().unwrap_or("")
    );
    Some(sha256::hex(&raw).chars().take(16).collect())
}

/// Collect every normalized identity token belonging to an engram (`id`, `legacy_ids`,
/// `stable_id`, and read-only computed canonical `stable_id` when `repo_key` is present).
fn engram_all_identities(e: &Engram) -> Vec<String> {
    let mut ids = Vec::new();
    if !e.id.is_empty() {
        ids.push(e.id.clone());
    }
    for leg in &e.legacy_ids {
        if !leg.is_empty() && !ids.contains(leg) {
            ids.push(leg.clone());
        }
    }
    if let Some(ref sid) = e.stable_id
        && !sid.is_empty()
        && !ids.contains(sid)
    {
        ids.push(sid.clone());
    }
    if let Some(computed) = compute_canonical_stable_id_readonly(e)
        && !ids.contains(&computed)
    {
        ids.push(computed);
    }
    ids
}

fn engrams_match_identity(a: &Engram, b: &Engram) -> bool {
    let a_ids = engram_all_identities(a);
    let b_ids = engram_all_identities(b);
    a_ids.iter().any(|id| b_ids.contains(id))
}

/// Compute the full transitive equivalence class of row indices in `all` reachable from
/// `seed_ids` across ANY identity edge (`id`, `legacy_ids`, `stable_id`, computed `stable_id`).
fn engram_identity_closure_indices(all: &[Engram], seed_ids: &[String]) -> Vec<usize> {
    let mut group_ids: std::collections::HashSet<String> = seed_ids.iter().cloned().collect();
    loop {
        let mut grew = false;
        for e in all {
            let ids = engram_all_identities(e);
            if ids.iter().any(|id| group_ids.contains(id)) {
                for id in ids {
                    if group_ids.insert(id) {
                        grew = true;
                    }
                }
            }
        }
        if !grew {
            break;
        }
    }
    all.iter()
        .enumerate()
        .filter(|(_, e)| {
            engram_all_identities(e)
                .iter()
                .any(|id| group_ids.contains(id))
        })
        .map(|(idx, _)| idx)
        .collect()
}

/// Cross-machine portable engram merge (Phase 1C/2):
/// - Matches by `stable_id`, `id`, or `legacy_ids` (never re-mints IDs).
/// - Permanent veto ALWAYS wins (never clears `overruled_by` or `veto_events`).
/// - Deduplicates `evidence_ids` so re-importing the same archive produces ZERO reinforcement.
/// - Rebinds `repo_root` via approved `bindings.json` and re-verifies True-Name dependencies
///   without touching vetoed entries.
pub fn merge_portable_engrams(
    incoming_list: &[Engram],
    bindings: &crate::brain::bindings::BindingsStore,
) -> Result<EngramMergeReport> {
    let mut_id = uuid::Uuid::new_v4().to_string();
    merge_portable_engrams_with_wal(incoming_list, bindings, &mut_id, |_, _| Ok(()))
}

/// Write-ahead transactional portable engram merge (`P0-02` & `P0-07`):
/// acquires `EngramLock`, stamps a unique `mutation_id` onto every inserted/mutated row,
/// invokes `before_commit(&inserted_ids, &merged_preimages)` BEFORE writing `engrams.jsonl`
/// so recovery WAL & rollback preimage files are durable BEFORE any ledger mutation!
pub fn merge_portable_engrams_with_wal<F>(
    incoming_list: &[Engram],
    bindings: &crate::brain::bindings::BindingsStore,
    mutation_id: &str,
    before_commit: F,
) -> Result<EngramMergeReport>
where
    F: FnOnce(&[String], &[Engram]) -> Result<()>,
{
    merge_portable_engrams_with_wal_and_limit(
        incoming_list,
        bindings,
        mutation_id,
        MAX_LOCAL_ENGRAMS_BYTES,
        before_commit,
    )
}

fn merge_portable_engrams_with_wal_and_limit<F>(
    incoming_list: &[Engram],
    bindings: &crate::brain::bindings::BindingsStore,
    mutation_id: &str,
    max_ledger_bytes: u64,
    before_commit: F,
) -> Result<EngramMergeReport>
where
    F: FnOnce(&[String], &[Engram]) -> Result<()>,
{
    let tomb = crate::brain::tombstone::TombstoneIndex::load()?;
    let _lock = EngramLock::acquire()?;
    // Strict decoding before any read-modify-write so malformed rows can never disappear (P0-07)!
    let mut all = load_engrams_strict()?;
    // R8-P0-04: Reject ambiguous duplicate or empty IDs in the existing ledger BEFORE mutating,
    // and snapshot every pre-existing row ID so no newly inserted ID can ever drop a pre-existing row!
    let mut pre_existing_ids: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(all.len());
    for e in &all {
        if e.id.trim().is_empty() {
            bail!(
                "refusing portable merge over existing engram ledger with empty row id (R8-P0-04)"
            );
        }
        if !pre_existing_ids.insert(e.id.clone()) {
            bail!(
                "refusing portable merge over existing engram ledger with duplicate row id `{}` (R8-P0-04)",
                e.id
            );
        }
    }
    let mut report = EngramMergeReport::default();
    let ts = now_unix();
    report.mutation_id = mutation_id.to_string();

    let mut preimage_recorded: std::collections::HashSet<String> = std::collections::HashSet::new();

    for raw_inc in incoming_list {
        validate_engram_schema(raw_inc).with_context(|| {
            format!(
                "refusing incoming portable engram `{}` with invalid schema (R7-P0-02)",
                raw_inc.id
            )
        })?;
        let mut inc = raw_inc.clone();
        redact_engram(&mut inc);

        // Canonicalize incoming `stable_id` BEFORE identity lookup (P1-30)!
        if inc.stable_id.is_none()
            && let Some(ref rk) = inc.repo_key
        {
            inc.stable_id = Some(mint_portable_engram_id(
                rk,
                inc.kind,
                &inc.summary,
                &inc.deps,
            ));
        }

        // Enforce durable purge tombstones on provenance handles/sources.
        if let Some(ref prov) = inc.provenance
            && tomb.is_volume_suppressed(
                None,
                prov.source_sha256.as_deref(),
                None,
                Some(&prov.handle),
            )
        {
            report.suppressed_by_tombstone += 1;
            continue;
        }

        // Collect evidence fingerprints cleanly.
        if let Some(fp) = engram_evidence_fingerprint(&inc)
            && !inc.evidence_ids.contains(&fp)
        {
            inc.evidence_ids.push(fp);
        }

        // Resolve local checkout binding ONLY after live Git fingerprint revalidation (P1-10)!
        let brain_paths = crate::brain::pack::RuntimePaths::discover().ok();
        let bound_checkout = inc
            .repo_key
            .as_deref()
            .and_then(|rk| bindings.find_by_repo_key(rk))
            .filter(|b| {
                brain_paths.as_ref().is_some_and(|bp| {
                    crate::brain::unpack::validate_binding_live(bp, bindings, b)
                })
            })
            .map(|b| PathBuf::from(&b.checkout));

        let is_inc_vetoed = inc.status == LawStatus::Overruled
            || inc.overruled_by.is_some()
            || !inc.veto_events.is_empty();

        // R8-P0-04: Establish incoming row ID BEFORE identity matching! If `inc.id` is empty,
        // deterministically mint it against the effective destination `repo_root` first so it
        // ALWAYS matches an existing local row with that deterministic ID instead of taking the
        // insertion branch and recording a pre-existing ID in `inserted_ids`!
        let effective_repo_root = if let Some(ref checkout) = bound_checkout {
            canonical_repo_root(checkout).to_string_lossy().to_string()
        } else {
            inc.repo_root.clone()
        };
        if inc.id.trim().is_empty() {
            inc.id = inc
                .stable_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    mint_engram_id(&effective_repo_root, inc.kind, &inc.summary, &inc.deps)
                });
        }

        // Collect the FULL transitive identity closure so duplicate/chained identity groups
        // merge & cascade vetoes together without mutating untouched rows (P0-07 & P1-30)!
        let mut inc_identities = engram_all_identities(&inc);
        if effective_repo_root != inc.repo_root {
            let raw_minted = mint_engram_id(&inc.repo_root, inc.kind, &inc.summary, &inc.deps);
            if !inc_identities.contains(&raw_minted) {
                inc_identities.push(raw_minted);
            }
        }
        let matching_indices = engram_identity_closure_indices(&all, &inc_identities);

        if !matching_indices.is_empty() {
            let group_vetoed = is_inc_vetoed
                || matching_indices.iter().any(|&idx| {
                    let e = &all[idx];
                    e.status == LawStatus::Overruled
                        || e.overruled_by.is_some()
                        || !e.veto_events.is_empty()
                });
            let mut any_changed = false;
            for (pos, &idx) in matching_indices.iter().enumerate() {
                let pre = all[idx].clone();
                let existing = &mut all[idx];
                let mut changed = false;
                // Centralize missing `stable_id` normalization inside tracked preimage + mutation_id
                // accounting (never silently mutating unrelated rows outside WAL accounting — P0-07)!
                if existing.stable_id.is_none() {
                    if let Some(computed) = compute_canonical_stable_id_readonly(existing) {
                        existing.stable_id = Some(computed);
                        changed = true;
                    } else if inc.stable_id.is_some() {
                        existing.stable_id = inc.stable_id.clone();
                        changed = true;
                    }
                }
                if existing.repo_key.is_none() && inc.repo_key.is_some() {
                    existing.repo_key = inc.repo_key.clone();
                    changed = true;
                }
                if !inc.id.is_empty()
                    && inc.id != existing.id
                    && !existing.legacy_ids.contains(&inc.id)
                {
                    existing.legacy_ids.push(inc.id.clone());
                    changed = true;
                }
                for lid in &inc.legacy_ids {
                    if !lid.is_empty() && lid != &existing.id && !existing.legacy_ids.contains(lid)
                    {
                        existing.legacy_ids.push(lid.clone());
                        changed = true;
                    }
                }

                // Permanent veto invariant: once overruled on EITHER machine, EVERY matching row stays overruled!
                if group_vetoed {
                    for ve in &inc.veto_events {
                        if !existing.veto_events.contains(ve) {
                            existing.veto_events.push(ve.clone());
                            changed = true;
                        }
                    }
                    if existing.status != LawStatus::Overruled {
                        existing.status = LawStatus::Overruled;
                        changed = true;
                    }
                    if existing.overruled_by.is_none() {
                        existing.overruled_by = inc
                            .overruled_by
                            .clone()
                            .or_else(|| Some("portable-veto".to_string()));
                        changed = true;
                    }
                    if pos == 0 {
                        report.vetoes_preserved += 1;
                    }
                } else if pos == 0 {
                    // Deduplicated evidence reinforcement on canonical row: ONLY new evidence_ids count!
                    let mut new_ev = 0u32;
                    for eid in &inc.evidence_ids {
                        if !existing.evidence_ids.contains(eid) {
                            existing.evidence_ids.push(eid.clone());
                            new_ev += 1;
                        }
                    }
                    if new_ev > 0 {
                        if inc.wins > 0 {
                            existing.wins = existing.wins.saturating_add(1);
                        }
                        if inc.losses > 0 {
                            existing.losses = existing.losses.saturating_add(1);
                        }
                        existing.valence =
                            calibrated_valence(existing.kind, existing.wins, existing.losses);
                        changed = true;
                    }
                }

                if let Some(ref checkout) = bound_checkout {
                    let canon = canonical_repo_root(checkout);
                    let canon_s = canon.to_string_lossy().to_string();
                    if existing.repo_root != canon_s {
                        existing.repo_root = canon_s;
                        if pos == 0 {
                            report.rebound += 1;
                        }
                        changed = true;
                    }
                    if existing.status != LawStatus::Overruled && !existing.deps.is_empty() {
                        let live_status = evaluate_deps_status(&canon, &existing.deps);
                        if existing.status != live_status {
                            existing.status = live_status;
                            changed = true;
                        }
                    }
                }

                if changed {
                    // R9-06: Capture preimages EXCLUSIVELY for rows present BEFORE this batch!
                    // A row newly inserted earlier in the SAME batch and later reinforced must
                    // stay strictly in `inserted_ids` so rollback removes it instead of restoring it!
                    if pre_existing_ids.contains(&pre.id) && preimage_recorded.insert(pre.id.clone())
                    {
                        report.merged_preimages.push(pre);
                    }
                    existing.updated_at_unix = ts;
                    existing.last_mutation_id = Some(mutation_id.to_string());
                    any_changed = true;
                }
            }
            if any_changed {
                report.merged += 1;
            } else {
                report.unchanged += 1;
            }
        } else {
            // New portable engram on this machine!
            if is_inc_vetoed {
                inc.status = LawStatus::Overruled;
                if inc.overruled_by.is_none() {
                    inc.overruled_by = Some("portable-veto".to_string());
                }
                report.vetoes_preserved += 1;
            }
            if let Some(ref checkout) = bound_checkout {
                let canon = canonical_repo_root(checkout);
                inc.repo_root = canon.to_string_lossy().to_string();
                report.rebound += 1;
                if inc.status != LawStatus::Overruled && !inc.deps.is_empty() {
                    inc.status = evaluate_deps_status(&canon, &inc.deps);
                }
            } else if inc.status != LawStatus::Overruled {
                // No local checkout bound yet: park safely as Dormant until calibrated!
                inc.status = LawStatus::Dormant;
            }
            if inc.id.trim().is_empty() {
                inc.id = inc
                    .stable_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        mint_engram_id(&inc.repo_root, inc.kind, &inc.summary, &inc.deps)
                    });
            }
            if inc.id.trim().is_empty() {
                bail!(
                    "internal engram merge invariant violated: refused to insert empty engram id (R9-06)"
                );
            }
            if pre_existing_ids.contains(&inc.id) || all.iter().any(|e| e.id == inc.id) {
                bail!(
                    "internal engram merge invariant violated: freshly inserted id `{}` collides with an existing row (R8-P0-04)",
                    inc.id
                );
            }
            inc.updated_at_unix = ts;
            inc.last_mutation_id = Some(mutation_id.to_string());
            if !report.inserted_ids.contains(&inc.id) {
                report.inserted_ids.push(inc.id.clone());
            }
            all.push(inc);
            report.inserted += 1;
        }
    }

    if report.inserted > 0 || report.merged > 0 {
        // R9-06: Validate the complete prospective identity inventory AND strict disjointness
        // between `inserted_ids` and `merged_preimages` BEFORE WAL publication or disk write!
        let mut final_ids: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(all.len());
        for e in &all {
            if e.id.trim().is_empty() {
                bail!(
                    "internal engram merge invariant violated: prospective ledger contains empty row id (R9-06)"
                );
            }
            if !final_ids.insert(e.id.as_str()) {
                bail!(
                    "internal engram merge invariant violated: prospective ledger contains duplicate row id `{}` (R9-06)",
                    e.id
                );
            }
        }
        let pre_ids: std::collections::HashSet<&str> = report
            .merged_preimages
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        for ins_id in &report.inserted_ids {
            if pre_ids.contains(ins_id.as_str()) || pre_existing_ids.contains(ins_id) {
                bail!(
                    "internal engram merge invariant violated: inserted id `{ins_id}` overlaps pre-existing/preimage set (R9-06)"
                );
            }
        }
        // Validate & serialize the COMPLETE prospective ledger BEFORE recording WAL intent
        // or writing to disk so an invalid/oversized ledger NEVER poisons WAL or disk (`R7-P0-02`)!
        let payload = serialize_engrams_checked_with_limit(&all, max_ledger_bytes)?;
        before_commit(&report.inserted_ids, &report.merged_preimages)?;
        let path = engrams_path()?;
        atomic_write_bytes(&path, payload.as_bytes())?;
    }
    Ok(report)
}

/// Surgically roll back ONLY engram insertions/modifications stamped with this transaction's
/// unique `mutation_id` (independent of wall-clock seconds!), acquiring `EngramLock` inside
/// `constant_home` so even same-second concurrent harvests or vetoes survive untouched (P0-07).
pub fn rollback_portable_engrams(
    constant_home: &Path,
    inserted_ids: &[String],
    preimages: &[Engram],
    mutation_id: &str,
) -> Result<usize> {
    if (inserted_ids.is_empty() && preimages.is_empty()) || mutation_id.trim().is_empty() {
        return Ok(0);
    }
    let path = constant_home.join("engrams.jsonl");
    if !path.is_file() {
        return Ok(0);
    }
    let _lock = EngramLock::acquire_in(constant_home)?;
    // Strict no-follow decoding before any destructive rewrite (P0-06 & P0-07)!
    let mut all = load_engrams_from_no_follow(&path, true)?;
    let drop_ids: std::collections::HashSet<&str> =
        inserted_ids.iter().map(String::as_str).collect();
    let mut pre_map: std::collections::HashMap<&str, &Engram> =
        preimages.iter().map(|e| (e.id.as_str(), e)).collect();

    let mut reverted = 0usize;
    let mut next = Vec::with_capacity(all.len());
    for e in all.drain(..) {
        let owned_by_tx = e.last_mutation_id.as_deref() == Some(mutation_id);
        // R8-P0-04: Always restore a saved pre-existing preimage FIRST before ever consulting
        // `drop_ids`, so an inserted ID can NEVER authorize dropping a pre-existing row!
        if owned_by_tx && let Some(pre) = pre_map.remove(e.id.as_str()) {
            next.push(pre.clone());
            reverted += 1;
            continue;
        }
        if owned_by_tx && drop_ids.contains(e.id.as_str()) {
            reverted += 1;
            continue;
        }
        next.push(e);
    }
    if reverted > 0 {
        let payload = serialize_engrams_checked(&next)?;
        crate::brain::archive::write_atomic_file_mode(&path, payload.as_bytes(), 0o600, true)?;
    }
    Ok(reverted)
}

fn evaluate_deps_status(repo_root: &Path, deps: &[TrueNameDep]) -> LawStatus {
    let mut saw_distinguished = false;
    for dep in deps {
        let Some(rel) = normalize_rel_path(&dep.file_path, repo_root, repo_root) else {
            return LawStatus::Dormant;
        };
        let full = repo_root.join(rel);
        let Ok(bytes) = fs::read(&full) else {
            return LawStatus::Dormant;
        };
        if sha256::hex_bytes(&bytes) == dep.blob_sha256 {
            continue;
        }
        if let Some(ref sym) = dep.symbol_hint
            && let Ok(text) = std::str::from_utf8(&bytes)
            && text.contains(sym.as_str())
        {
            saw_distinguished = true;
            continue;
        }
        return LawStatus::Dormant;
    }
    if saw_distinguished {
        LawStatus::Distinguished
    } else {
        LawStatus::GoodLaw
    }
}

/// Atomically insert or reinforce an engram under `flock`.
/// Returns `(saved_engram, was_created)`.
pub fn upsert_engram(mut incoming: Engram) -> Result<(Engram, bool)> {
    redact_engram(&mut incoming);
    if incoming.repo_key.is_none()
        && !incoming.repo_root.trim().is_empty()
        && Path::new(&incoming.repo_root).is_dir()
        && let Ok(home) = std::env::var("HOME")
        && let Ok(bindings) = crate::brain::bindings::BindingsStore::load()
        && let Ok(fp) = crate::brain::bindings::fingerprint_repo(
            Path::new(&incoming.repo_root),
            Path::new(&home),
            &bindings.remote_aliases,
        )
        && fp.is_high_confidence_git()
    {
        incoming.repo_key = Some(fp.repo_key);
    }
    if incoming.stable_id.is_none()
        && let Some(ref rk) = incoming.repo_key
    {
        incoming.stable_id = Some(mint_portable_engram_id(
            rk,
            incoming.kind,
            &incoming.summary,
            &incoming.deps,
        ));
    }
    if incoming.id.trim().is_empty() {
        incoming.id = mint_engram_id(
            &incoming.repo_root,
            incoming.kind,
            &incoming.summary,
            &incoming.deps,
        );
    }
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams_strict()?;
    let ts = now_unix();
    // Enforce full transitive vetoed-group closure BEFORE upserting so a local harvest
    // can NEVER resurrect an engram linked transitively to a vetoed row (P1-17 & P1-30)!
    let vetoed_ids = canonical_vetoed_identities(&all);
    if is_vetoed_in_group(&incoming, &vetoed_ids) {
        if let Some(existing) = all.iter().find(|e| engrams_match_identity(e, &incoming)) {
            return Ok((existing.clone(), false));
        }
        incoming.status = LawStatus::Overruled;
        return Ok((incoming, false));
    }
    // Use unified portable identity matching (`id`, `stable_id`, `legacy_ids`,
    // and `(repo_key, kind, summary, deps)`) so local harvesting can NEVER bypass
    // a cross-machine permanent veto under a different local path ID (P1-17!).
    if let Some(existing) = all.iter_mut().find(|e| engrams_match_identity(e, &incoming)) {
        // NEVER resurrect a manually overruled or Thymic-Dream-apoptosed engram
        // on subsequent `harvest` / `Stop` hook passes (F-015c / P1-17).
        if existing.status == LawStatus::Overruled
            || existing.status == LawStatus::Dormant
            || existing.overruled_by.is_some()
            || !existing.veto_events.is_empty()
        {
            let snapshot = existing.clone();
            return Ok((snapshot, false));
        }
        // Avoid endlessly double-counting the exact same `(handle, chapter, turn)`
        // provenance on repeated harvest passes.
        // Reprocessing a longer chapter must not turn the same events into
        // independent evidence or rebind an old lesson to today's changed file.
        if let (Some(old), Some(new)) = (&existing.provenance, &incoming.provenance)
            && let (Some(previous), Some(current)) = (&old.evidence, &new.evidence)
            && previous.failure == current.failure
            && previous.edit == current.edit
            && previous.recheck == current.recheck
            && previous.check_sha256 == current.check_sha256
            && previous.failure_sha256 == current.failure_sha256
            && previous.task == current.task
        {
            if old.chapter == 0 && new.chapter > 0 {
                let mut sealed = new.clone();
                sealed.evidence = old.evidence.clone();
                existing.provenance = Some(sealed);
                existing.updated_at_unix = now_unix();
                // Stamp a fresh independent mutation ID so rollback of an earlier
                // transaction NEVER overwrites this independently sealed provenance (P0-07)!
                existing.last_mutation_id = Some(uuid::Uuid::new_v4().to_string());
                let saved = existing.clone();
                save_engrams_locked(&all)?;
                return Ok((saved, false));
            }
            return Ok((existing.clone(), false));
        }
        let same_provenance =
            existing.provenance.is_some() && existing.provenance == incoming.provenance;
        if !same_provenance {
            existing.wins = existing.wins.saturating_add(incoming.wins);
            existing.losses = existing.losses.saturating_add(incoming.losses);
            existing.valence = calibrated_valence(existing.kind, existing.wins, existing.losses);
        }
        if incoming
            .provenance
            .as_ref()
            .is_some_and(|p| p.evidence.is_some())
            && !same_provenance
        {
            existing.provenance = incoming.provenance.clone();
            existing.dissent_reason = incoming.dissent_reason.clone();
            existing.dream_verified = false;
            existing.dream_run_id = None;
        }
        if !incoming.deps.is_empty() {
            // The ID includes dependency paths, not their contents. An old
            // verification cannot certify a replacement dependency revision.
            if existing.deps != incoming.deps {
                existing.dream_verified = false;
                existing.dream_run_id = None;
            }
            existing.deps = incoming.deps;
        }
        if incoming.dissent_reason.is_some() && existing.dissent_reason.is_none() {
            existing.dissent_reason = incoming.dissent_reason;
        }
        if incoming.dream_verified {
            existing.dream_verified = true;
            existing.dream_run_id = incoming.dream_run_id.or(existing.dream_run_id.clone());
        }
        existing.updated_at_unix = ts;
        existing.last_mutation_id = Some(uuid::Uuid::new_v4().to_string());
        let snapshot = existing.clone();
        save_engrams_locked(&all)?;
        return Ok((snapshot, false));
    }

    if incoming.created_at_unix == 0 {
        incoming.created_at_unix = ts;
    }
    incoming.updated_at_unix = ts;
    incoming.last_mutation_id = Some(uuid::Uuid::new_v4().to_string());
    all.push(incoming.clone());
    save_engrams_locked(&all)?;
    Ok((incoming, true))
}

/// Mark an engram permanently overruled under the ledger lock, cascading across ALL
/// duplicate rows sharing the same portable identity (`P1-30`) and stamping a fresh
/// `last_mutation_id` so even same-second concurrent transaction rollback preserves
/// this veto (`P0-07`).
pub fn overrule_engram(id_prefix: &str, reason: &str) -> Result<Engram> {
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams_strict()?;
    let needle = id_prefix.trim();
    let matches: Vec<usize> = all
        .iter()
        .enumerate()
        .filter(|(_, e)| e.id == needle || e.id.starts_with(needle))
        .map(|(i, _)| i)
        .collect();
    if matches.is_empty() {
        bail!("no engram matches `{needle}`");
    }
    if matches.len() > 1 {
        bail!(
            "ambiguous engram prefix `{needle}` matches {} entries",
            matches.len()
        );
    }
    let idx = matches[0];
    let target_snapshot = all[idx].clone();
    let group_indices = engram_identity_closure_indices(&all, &engram_all_identities(&target_snapshot));
    let (clean_reason, _) = alembic::redact_text(reason);
    let reason_clipped = clip_clean(&clean_reason, 120);
    let ts = now_unix();
    let veto_event_id = format!("veto:{}", uuid::Uuid::new_v4());
    let mut_id = uuid::Uuid::new_v4().to_string();

    for &gi in &group_indices {
        let row = &mut all[gi];
        if row.stable_id.is_none()
            && let Some(computed) = compute_canonical_stable_id_readonly(row)
        {
            row.stable_id = Some(computed);
        }
        row.status = LawStatus::Overruled;
        row.overruled_by = Some(reason_clipped.clone());
        if !row.veto_events.contains(&veto_event_id) {
            row.veto_events.push(veto_event_id.clone());
        }
        row.updated_at_unix = ts;
        row.last_mutation_id = Some(mut_id.clone());
    }
    let updated = all[idx].clone();
    save_engrams_locked(&all)?;
    Ok(updated)
}

/// Apply a Dream decision only if its exact candidate is still current. A
/// concurrent manual withdrawal, purge, or revision always wins.
pub(crate) fn commit_dream_verdict(expected: &Engram, run_id: &str, promote: bool) -> Result<bool> {
    Ok(update_dream_status(&expected.id, Some(expected), run_id, promote)?.is_some())
}

/// Mark an engram as dream-verified after surviving counterfactual replay.
pub fn mark_dream_verified(id: &str, run_id: &str) -> Result<Option<Engram>> {
    update_dream_status(id, None, run_id, true)
}

fn update_dream_status(
    id: &str,
    expected: Option<&Engram>,
    run_id: &str,
    promote: bool,
) -> Result<Option<Engram>> {
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams_strict()?;
    let Some(eng) = all.iter_mut().find(|e| e.id == id) else {
        return Ok(None);
    };
    if expected.is_some_and(|before| before != eng)
        || evaluate_engram_law(eng, Path::new(&eng.repo_root)) != LawStatus::GoodLaw
    {
        return Ok(None);
    }
    if promote {
        eng.dream_verified = true;
        eng.dream_run_id = Some(run_id.to_owned());
        eng.wins = eng.wins.saturating_add(1);
        eng.valence = calibrated_valence(eng.kind, eng.wins, eng.losses);
    } else {
        eng.status = LawStatus::Overruled;
        eng.overruled_by = Some(format!("dream:apoptosis:{run_id}"));
    }
    eng.updated_at_unix = now_unix();
    eng.last_mutation_id = Some(uuid::Uuid::new_v4().to_string());
    let updated = eng.clone();
    save_engrams_locked(&all)?;
    Ok(Some(updated))
}

/// Remove all engrams whose provenance handle was expunged by `constant purge`
/// (AGENTS.md Invariant #9 — zero ghost memories after purge).
pub fn prune_engrams_for_handles(handles: &BTreeSet<String>) -> Result<usize> {
    if handles.is_empty() {
        return Ok(0);
    }
    let path = engrams_path()?;
    if !path.is_file() {
        return Ok(0);
    }
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams_strict()?;
    let before = all.len();
    all.retain(|e| {
        e.provenance
            .as_ref()
            .is_none_or(|p| !handles.contains(&p.handle))
    });
    let removed = before.saturating_sub(all.len());
    if removed > 0 {
        save_engrams_locked(&all)?;
    }
    Ok(removed)
}

/// Remove ONLY engrams whose exact `provenance.source_sha256` belongs to a purged
/// volume (falling back to `(handle, chapter)` ONLY for legacy engrams lacking
/// `source_sha256`), NEVER pruning surviving divergent same-chapter peer heads (P1-23)!
pub fn prune_engrams_for_volumes(
    purged_source_shas: &BTreeSet<String>,
    purged_handle_chapters: &BTreeSet<(String, u32)>,
) -> Result<usize> {
    Ok(
        prune_engrams_for_volumes_returning_ids(purged_source_shas, purged_handle_chapters)?.len(),
    )
}

/// Same as `prune_engrams_for_volumes`, returning the exact removed engram IDs so
/// `constant purge` can also prune matching observations without affecting surviving chapters.
pub fn prune_engrams_for_volumes_returning_ids(
    purged_source_shas: &BTreeSet<String>,
    purged_handle_chapters: &BTreeSet<(String, u32)>,
) -> Result<Vec<String>> {
    if purged_source_shas.is_empty() && purged_handle_chapters.is_empty() {
        return Ok(Vec::new());
    }
    let path = engrams_path()?;
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams_strict()?;
    let mut removed_ids = Vec::new();
    all.retain(|e| {
        let Some(ref p) = e.provenance else {
            return true;
        };
        let drop_it = if let Some(src_sha) = p.source_sha256.as_deref() {
            purged_source_shas.contains(src_sha)
        } else {
            purged_handle_chapters.contains(&(p.handle.clone(), p.chapter))
        };
        if drop_it {
            removed_ids.push(e.id.clone());
            false
        } else {
            true
        }
    });
    if !removed_ids.is_empty() {
        save_engrams_locked(&all)?;
    }
    Ok(removed_ids)
}

// ---------------------------------------------------------------------------
// True-Name resolution & Live Shepardizing (<5ms, zero LLM)
// ---------------------------------------------------------------------------

/// Canonical repository root for hard A.T. Field scope isolation.
pub fn canonical_repo_root(start: &Path) -> PathBuf {
    let candidate = std::process::Command::new("git")
        .arg("-C")
        .arg(start)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .unwrap_or_else(|| start.to_path_buf());
    fs::canonicalize(&candidate).unwrap_or(candidate)
}

pub fn git_short_head(repo_root: &Path) -> Option<String> {
    let (_, commit) = render::git_head(Some(repo_root));
    commit
}

/// Normalize a raw path to a clean repo-relative slash path, returning `None`
/// if it escapes `repo_root` (including via symlinks pointing outside `repo_root`).
pub fn normalize_rel_path(raw: &str, cwd: &Path, repo_root: &Path) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';' | ')'));
    if trimmed.is_empty() || trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return None;
    }
    let canon_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let candidate = Path::new(trimmed);
    let abs = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        let from_repo = canon_root.join(candidate);
        if fs::symlink_metadata(&from_repo).is_ok() {
            from_repo
        } else {
            cwd.join(candidate)
        }
    };

    // If the path (or symlink) exists on disk, canonicalize MUST succeed and
    // stay strictly inside `canon_root` — NEVER fall back to accepting an
    // escaping or dangling symlink!
    let resolved = if fs::symlink_metadata(&abs).is_ok() {
        fs::canonicalize(&abs).ok()?
    } else {
        // Non-existent path: walk components forward, canonicalizing every
        // existing prefix before applying `..`, so symlinks cannot be bypassed.
        use std::path::Component;
        let mut cur = PathBuf::new();
        let mut has_root = false;
        for comp in abs.components() {
            match comp {
                Component::Prefix(p) => cur.push(p.as_os_str()),
                Component::RootDir => {
                    has_root = true;
                    cur.push(comp.as_os_str());
                }
                Component::CurDir => {}
                Component::ParentDir => match cur.components().next_back() {
                    Some(Component::Normal(_)) => {
                        cur.pop();
                    }
                    Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                    _ => {
                        if !has_root {
                            return None;
                        }
                    }
                },
                Component::Normal(seg) => {
                    cur.push(seg);
                    if let Ok(c) = fs::canonicalize(&cur) {
                        cur = c;
                    }
                }
            }
        }
        cur
    };

    let rel = resolved.strip_prefix(&canon_root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

pub fn file_sha256(abs_path: &Path) -> Option<String> {
    let bytes = fs::read(abs_path).ok()?;
    Some(sha256::hex_bytes(&bytes))
}

/// Build a True-Name dependency snapshot for `rel_path` inside `repo_root`.
pub fn build_true_name_dep(
    repo_root: &Path,
    rel_path: &str,
    symbol_hint: Option<String>,
) -> Option<TrueNameDep> {
    let root = fs::canonicalize(repo_root).ok()?;
    let abs = resolve_contained_dep_path(&root, rel_path)?;
    let blob_sha256 = file_sha256(&abs)?;
    Some(TrueNameDep {
        file_path: rel_path.to_string(),
        blob_sha256,
        symbol_hint: symbol_hint.filter(|s| !s.trim().is_empty()),
        commit_sha: git_short_head(repo_root),
    })
}

/// Validate that a True-Name dependency path is strictly repo-relative and
/// resolves to a regular file inside `canon_root` (blocking `/etc/*`, `..`,
/// symlinks escaping the repo, and device files like `/dev/zero`).
pub(crate) fn resolve_contained_dep_path(canon_root: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('~') {
        return None;
    }
    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return None;
    }
    for comp in rel.components() {
        match comp {
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return None,
            _ => {}
        }
    }
    let candidate = canon_root.join(rel);
    let canon_target = fs::canonicalize(&candidate).ok()?;
    if !canon_target.starts_with(canon_root) {
        return None;
    }
    let meta = fs::metadata(&canon_target).ok()?;
    // Regular files only, capped at 16 MiB to prevent device/OOM DoS.
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return None;
    }
    Some(canon_target)
}

/// Live-evaluate an engram's True-Name dependencies against `repo_root`.
pub fn evaluate_engram_law(engram: &Engram, repo_root: &Path) -> LawStatus {
    evaluate_in_context(engram, repo_root, &std::cell::OnceCell::new())
}

fn evaluate_in_context(
    engram: &Engram,
    repo_root: &Path,
    config: &std::cell::OnceCell<Option<String>>,
) -> LawStatus {
    if engram.status == LawStatus::Overruled {
        return LawStatus::Overruled;
    }
    // Retain legacy records for audit, but never re-inject a causal statement
    // generated by the old two-token heuristic.
    if engram.summary.ends_with("before fix landed")
        && engram
            .dissent_reason
            .as_deref()
            .is_some_and(|s| s.contains("verified clean after revision"))
    {
        return LawStatus::Dormant;
    }
    if let Some(ev) = engram.provenance.as_ref().and_then(|p| p.evidence.as_ref())
        && (ev.config_sha256.is_none()
            || &ev.config_sha256
                != config.get_or_init(|| crate::experience::episode::config_digest(repo_root)))
    {
        return LawStatus::Dormant;
    }
    if engram.deps.is_empty() {
        return LawStatus::GoodLaw;
    }

    let canon_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let mut any_distinguished = false;
    for dep in &engram.deps {
        let Some(abs) = resolve_contained_dep_path(&canon_root, &dep.file_path) else {
            return LawStatus::Dormant;
        };
        let Some(live_bytes) = fs::read(&abs).ok() else {
            return LawStatus::Dormant;
        };
        let live_sha = sha256::hex_bytes(&live_bytes);
        if live_sha == dep.blob_sha256 {
            continue;
        }
        // File changed — check whether the True-Name symbol still survives verbatim.
        if let Some(sym) = dep.symbol_hint.as_deref()
            && !sym.trim().is_empty()
        {
            let text = String::from_utf8_lossy(&live_bytes);
            if text.contains(sym) {
                any_distinguished = true;
                continue;
            }
        }
        return LawStatus::Dormant;
    }

    if any_distinguished && engram.status == LawStatus::Dormant {
        LawStatus::Dormant
    } else if any_distinguished {
        LawStatus::Distinguished
    } else {
        LawStatus::GoodLaw
    }
}

/// Shepardize every engram belonging to `repo_root`, persisting any status
/// transitions atomically while honoring durable tombstones & live checkout identity (P1-10/P1-16).
pub fn shepardize_repo(repo_root: &Path) -> Result<ShepardizeSummary> {
    let canon = canonical_repo_root(repo_root);
    let config = std::cell::OnceCell::new();
    let live_identity = std::cell::OnceCell::<Option<LiveCheckoutIdentity>>::new();
    let canon_str = canon.to_string_lossy().to_string();
    let tomb = crate::brain::tombstone::TombstoneIndex::load()?;

    let _lock = EngramLock::acquire()?;
    let mut all = load_engrams_strict()?;
    let mut summary = ShepardizeSummary {
        repo_root: canon_str.clone(),
        ..Default::default()
    };
    let ts = now_unix();
    let mut dirty = false;

    for eng in &mut all {
        if eng.repo_root != canon_str {
            continue;
        }
        if let Some(ref prov) = eng.provenance
            && tomb.is_volume_suppressed(
                None,
                prov.source_sha256.as_deref(),
                None,
                Some(&prov.handle),
            )
        {
            continue;
        }
        if let Some(ref rk) = eng.repo_key {
            let ok = live_identity
                .get_or_init(|| LiveCheckoutIdentity::compute(&canon))
                .as_ref()
                .is_some_and(|ctx| ctx.matches_repo_key(rk));
            if !ok {
                continue;
            }
        }
        summary.checked += 1;
        let next = evaluate_in_context(eng, &canon, &config);
        if next != eng.status {
            if eng.status == LawStatus::Dormant {
                summary.reactivated += 1;
            }
            eng.status = next;
            eng.updated_at_unix = ts;
            eng.last_mutation_id = Some(uuid::Uuid::new_v4().to_string());
            summary.changed += 1;
            dirty = true;
        }
        match eng.status {
            LawStatus::GoodLaw => summary.good_law += 1,
            LawStatus::Distinguished => summary.distinguished += 1,
            LawStatus::Overruled => summary.overruled += 1,
            LawStatus::Dormant => summary.dormant += 1,
        }
    }

    if dirty {
        save_engrams_locked(&all)?;
    }
    Ok(summary)
}

/// Sub-5ms Just-in-Time Somatic Whisper lookup for a single touched path inside
/// `repo_root`. Enforces strict A.T. Field repo scoping, live Shepardizing,
/// session deduplication, and hard Frenzy/character budget caps.
pub fn shepardize_for_path(
    repo_root: &Path,
    rel_path: &str,
    already_whispered: &[String],
    budget_chars: usize,
) -> Result<ShepardizeHitBatch> {
    lookup_for_path(repo_root, rel_path, already_whispered, budget_chars, true)
}

/// Lazily computed live repository identity context for enforcing `P1-10` on
/// previously rebound engrams at lookup, shepardize, and chip-export time.
pub(crate) struct LiveCheckoutIdentity {
    canon: PathBuf,
    paths: crate::brain::pack::RuntimePaths,
    bindings: crate::brain::bindings::BindingsStore,
    live_repo_key: Option<String>,
}

impl LiveCheckoutIdentity {
    pub(crate) fn compute(canon: &Path) -> Option<Self> {
        let paths = crate::brain::pack::RuntimePaths::discover().ok()?;
        let bindings = crate::brain::bindings::BindingsStore::load().ok()?;
        let live_repo_key = crate::brain::bindings::fingerprint_repo(
            canon,
            &paths.home,
            &bindings.remote_aliases,
        )
        .ok()
        .map(|fp| fp.repo_key);
        Some(Self {
            canon: canon.to_path_buf(),
            paths,
            bindings,
            live_repo_key,
        })
    }

    pub(crate) fn matches_repo_key(&self, repo_key: &str) -> bool {
        if let Some(binding) = self.bindings.find_by_repo_key(repo_key) {
            let bcanon = fs::canonicalize(&binding.checkout)
                .unwrap_or_else(|_| PathBuf::from(&binding.checkout));
            return bcanon == self.canon
                && crate::brain::unpack::validate_binding_live(
                    &self.paths,
                    &self.bindings,
                    binding,
                );
        }
        self.live_repo_key.as_deref() == Some(repo_key)
    }
}

pub(crate) fn lookup_for_path(
    repo_root: &Path,
    rel_path: &str,
    already_whispered: &[String],
    budget_chars: usize,
    persist: bool,
) -> Result<ShepardizeHitBatch> {
    let canon = canonical_repo_root(repo_root);
    let config = std::cell::OnceCell::new();
    let live_identity = std::cell::OnceCell::<Option<LiveCheckoutIdentity>>::new();
    let canon_str = canon.to_string_lossy().to_string();
    let clean_rel = rel_path.trim().trim_start_matches("./");

    // Fail CLOSED if the tombstone ledger is corrupt/unreadable (P1-16).
    let tomb = crate::brain::tombstone::TombstoneIndex::load()?;
    let _lock = EngramLock::acquire()?;
    let mut all = if persist {
        load_engrams_strict()?
    } else {
        load_engrams()?
    };
    let mut newly_dormant = 0usize;
    let mut reactivated = 0usize;
    let mut newly_distinguished = 0usize;
    let mut dirty = false;
    let ts = now_unix();

    // Load verified repo-chip engrams FIRST and compute fixed-point canonical vetoed-identity
    // closure over the UNION of local engrams AND repo-chip engrams (including each chip row's
    // live local ID and live portable `stable_id`) so transitive identity bridges living ONLY in
    // `.constant/chip.json` ALWAYS participate in veto suppression (`P1-17` & `P1-30`)!
    let repo_chip_engrams = crate::chip::load_verified_repo_chip_engrams(&canon);
    let mut closure_corpus: Vec<Engram> = Vec::with_capacity(all.len() + repo_chip_engrams.len());
    closure_corpus.extend(all.iter().cloned());
    for chip_eng in &repo_chip_engrams {
        let mut enriched = chip_eng.clone();
        let local_id = mint_engram_id(&canon_str, enriched.kind, &enriched.summary, &enriched.deps);
        if !enriched.legacy_ids.contains(&local_id) {
            enriched.legacy_ids.push(local_id);
        }
        if let Some(sid) = live_identity
            .get_or_init(|| LiveCheckoutIdentity::compute(&canon))
            .as_ref()
            .and_then(|ctx| ctx.live_repo_key.as_deref())
            .map(|rk| mint_portable_engram_id(rk, enriched.kind, &enriched.summary, &enriched.deps))
            && enriched.stable_id.as_deref() != Some(sid.as_str())
            && !enriched.legacy_ids.contains(&sid)
        {
            enriched.legacy_ids.push(sid);
        }
        closure_corpus.push(enriched);
    }
    let vetoed_ids = canonical_vetoed_identities(&closure_corpus);

    let mut candidates: Vec<Engram> = Vec::new();
    for eng in &mut all {
        if eng.repo_root != canon_str {
            continue;
        }
        // Revalidate live repository fingerprint for any engram carrying `repo_key`
        // so swapping a checkout at the same path stops stale engrams immediately (P1-10).
        if let Some(ref rk) = eng.repo_key {
            let ok = live_identity
                .get_or_init(|| LiveCheckoutIdentity::compute(&canon))
                .as_ref()
                .is_some_and(|ctx| ctx.matches_repo_key(rk));
            if !ok {
                continue;
            }
        }
        // Respect durable tombstones in live whisper lookup (P1-16).
        if let Some(ref prov) = eng.provenance
            && tomb.is_volume_suppressed(
                None,
                prov.source_sha256.as_deref(),
                None,
                Some(&prov.handle),
            )
        {
            continue;
        }
        // Permanent veto ALWAYS suppresses whispers — including across legacy/duplicate rows
        // sharing the same normalized portable identity (P1-17 & P1-30).
        if is_vetoed_in_group(eng, &vetoed_ids) {
            continue;
        }
        let dep_match = eng.deps.iter().any(|d| d.file_path == clean_rel);
        let glob_match = eng
            .scope_glob
            .as_deref()
            .is_some_and(|g| simple_glob_match(g, clean_rel));
        if !dep_match && !glob_match {
            continue;
        }

        let next = evaluate_in_context(eng, &canon, &config);
        let restored = eng.status == LawStatus::Dormant && next == LawStatus::GoodLaw;
        if next != eng.status {
            eng.status = next;
            if restored {
                reactivated += 1;
            } else if next == LawStatus::Dormant {
                newly_dormant += 1;
            } else if next == LawStatus::Distinguished {
                newly_distinguished += 1;
            }
            eng.updated_at_unix = ts;
            // Stamp a fresh independent mutation ID whenever live status changes persist (P0-07)!
            eng.last_mutation_id = Some(uuid::Uuid::new_v4().to_string());
            dirty = true;
        }

        if eng.status.is_active() && ((persist && restored) || !already_whispered.contains(&eng.id))
        {
            candidates.push(eng.clone());
        }
    }

    if persist && dirty {
        save_engrams_locked(&all)?;
    }
    drop(_lock);

    // Auto-discover verified Git-tracked Cognitive Lockfile (`<repo>/.constant/chip.json`)
    // so teammates get ~13ms $0 PreToolUse whispers straight after `git pull` with zero
    // manual graft commands. Security boundary: repo-chip engrams MUST carry a real
    // in-repo True-Name file dependency matching the exact touched file (`dep_match`)
    // AND pass strict exact-hash `LawStatus::GoodLaw` verification (no wildcard
    // `deps: []` and no dummy-hash `Distinguished` symbol-hint spoofing).
    for mut chip_eng in repo_chip_engrams {
        // Respect durable tombstones on repo-chip candidates too (P1-16)!
        if let Some(ref prov) = chip_eng.provenance
            && tomb.is_volume_suppressed(
                None,
                prov.source_sha256.as_deref(),
                None,
                Some(&prov.handle),
            )
        {
            continue;
        }
        // A local veto wins over a portable copy, even after ID reminting.
        if !chip_eng.deps.iter().any(|d| d.file_path == clean_rel) {
            continue;
        }
        let local_id = mint_engram_id(&canon_str, chip_eng.kind, &chip_eng.summary, &chip_eng.deps);
        // Use the SAME transitive canonical vetoed-identity closure across ALL locally overruled
        // engrams (plus computed portable stable_id from live checkout `repo_key`) so repo-chip
        // engrams can NEVER bypass a transitive or cross-machine permanent veto (P1-17 & P1-30)!
        let chip_live_stable = live_identity
            .get_or_init(|| LiveCheckoutIdentity::compute(&canon))
            .as_ref()
            .and_then(|ctx| ctx.live_repo_key.as_deref())
            .map(|rk| mint_portable_engram_id(rk, chip_eng.kind, &chip_eng.summary, &chip_eng.deps));
        if is_vetoed_in_group(&chip_eng, &vetoed_ids)
            || vetoed_ids.contains(&local_id)
            || chip_live_stable
                .as_deref()
                .is_some_and(|sid| vetoed_ids.contains(sid))
        {
            continue;
        }
        let live = evaluate_in_context(&chip_eng, &canon, &config);
        if live != LawStatus::GoodLaw {
            continue;
        }
        chip_eng.status = live;
        if already_whispered.iter().any(|id| id == &chip_eng.id) {
            continue;
        }
        let already_in_local = candidates.iter().any(|c| {
            c.id == chip_eng.id || (c.kind == chip_eng.kind && c.summary == chip_eng.summary)
        });
        if !already_in_local {
            candidates.push(chip_eng);
        }
    }

    // Rank highest-signal hits first: dream-verified > GoodLaw > Scar/Dissent > |valence|
    candidates.sort_by(|a, b| {
        b.dream_verified
            .cmp(&a.dream_verified)
            .then_with(|| (b.status == LawStatus::GoodLaw).cmp(&(a.status == LawStatus::GoodLaw)))
            .then_with(|| b.kind.whisper_priority().cmp(&a.kind.whisper_priority()))
            .then_with(|| {
                b.valence
                    .abs()
                    .partial_cmp(&a.valence.abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.updated_at_unix.cmp(&a.updated_at_unix))
    });
    candidates.truncate(MAX_WHISPERS_PER_TURN);

    let whisper_text = format_somatic_whispers(&candidates, clean_rel, budget_chars);
    Ok(ShepardizeHitBatch {
        repo_root: canon_str,
        path: clean_rel.to_string(),
        active_hits: candidates,
        newly_overruled: 0,
        newly_dormant,
        reactivated,
        newly_distinguished,
        whisper_text,
    })
}

/// Format up to 2 somatic whispers strictly within `budget_chars`.
pub fn format_somatic_whispers(
    hits: &[Engram],
    rel_path: &str,
    budget_chars: usize,
) -> Option<String> {
    if hits.is_empty() {
        return None;
    }
    let cap = budget_chars.clamp(120, 600);
    let mut lines = Vec::new();
    for hit in hits.iter().take(MAX_WHISPERS_PER_TURN) {
        let tag = match hit.status {
            LawStatus::GoodLaw => hit.kind.label().to_string(),
            LawStatus::Distinguished => format!("{}:shifted", hit.kind.label()),
            LawStatus::Dormant | LawStatus::Overruled => continue,
        };
        let verified = if hit.dream_verified { " verified" } else { "" };
        let ptr = hit
            .provenance
            .as_ref()
            .filter(|p| p.chapter > 0)
            .map(|p| format!(" ({}:ch{:02}:T{})", p.handle, p.chapter, p.turn))
            .unwrap_or_default();
        let dissent = hit
            .dissent_reason
            .as_deref()
            .map(|d| format!(" | {}", clip_clean(d, 78)))
            .unwrap_or_default();
        let line = format!(
            "[constant:{tag}{verified} {rel_path}] {}{dissent}{ptr}",
            clip_clean(&hit.summary, 210)
        );
        lines.push(line);
    }
    if lines.is_empty() {
        return None;
    }
    let joined = lines.join("\n");
    if joined.chars().count() <= cap {
        Some(joined)
    } else {
        let mut clipped: String = joined.chars().take(cap.saturating_sub(1)).collect();
        clipped.push('\u{2026}');
        Some(clipped)
    }
}

/// Collect the FULL transitive fixed-point closure of EVERY normalized portable/local/legacy
/// identity reachable from any overruled or vetoed engram in `all` (`P1-30`).
pub(crate) fn canonical_vetoed_identities(all: &[Engram]) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for e in all {
        if e.status == LawStatus::Overruled
            || e.overruled_by.is_some()
            || !e.veto_events.is_empty()
        {
            for id in engram_all_identities(e) {
                out.insert(id);
            }
        }
    }
    loop {
        let mut grew = false;
        for e in all {
            let ids = engram_all_identities(e);
            if ids.iter().any(|id| out.contains(id)) {
                for id in ids {
                    if out.insert(id) {
                        grew = true;
                    }
                }
            }
        }
        if !grew {
            break;
        }
    }
    out
}

fn compute_canonical_stable_id_readonly(e: &Engram) -> Option<String> {
    let rk = e.repo_key.as_deref().filter(|s| !s.trim().is_empty())?;
    Some(mint_portable_engram_id(rk, e.kind, &e.summary, &e.deps))
}

pub(crate) fn is_vetoed_in_group(
    e: &Engram,
    vetoed_ids: &std::collections::HashSet<String>,
) -> bool {
    if e.status == LawStatus::Overruled
        || e.overruled_by.is_some()
        || !e.veto_events.is_empty()
    {
        return true;
    }
    if vetoed_ids.contains(&e.id) || e.legacy_ids.iter().any(|l| vetoed_ids.contains(l)) {
        return true;
    }
    if let Some(ref sid) = e.stable_id
        && vetoed_ids.contains(sid)
    {
        return true;
    }
    if let Some(computed) = compute_canonical_stable_id_readonly(e)
        && vetoed_ids.contains(&computed)
    {
        return true;
    }
    false
}

/// Return top `GOOD_LAW` / `DISTINGUISHED` engrams for a repository (used by
/// compaction shield & chip export), strictly enforcing tombstones, live checkout
/// identity, & normalized group permanent vetoes (P1-10/P1-16/P1-17/P1-30).
pub fn active_engrams_for_repo(repo_root: &Path, limit: usize) -> Vec<Engram> {
    let canon = canonical_repo_root(repo_root);
    let config = std::cell::OnceCell::new();
    let live_identity = std::cell::OnceCell::<Option<LiveCheckoutIdentity>>::new();
    let canon_str = canon.to_string_lossy().to_string();
    // Fail CLOSED if the tombstone ledger is corrupt/unreadable (P1-16).
    let Ok(tomb) = crate::brain::tombstone::TombstoneIndex::load() else {
        return Vec::new();
    };
    let Ok(all) = load_engrams() else {
        return Vec::new();
    };
    let vetoed_ids = canonical_vetoed_identities(&all);
    let mut hits: Vec<Engram> = all
        .into_iter()
        .filter(|e| e.repo_root == canon_str)
        .filter(|e| !is_vetoed_in_group(e, &vetoed_ids))
        .filter(|e| match e.repo_key.as_deref() {
            Some(rk) => live_identity
                .get_or_init(|| LiveCheckoutIdentity::compute(&canon))
                .as_ref()
                .is_some_and(|ctx| ctx.matches_repo_key(rk)),
            None => true,
        })
        .filter(|e| {
            e.provenance.as_ref().is_none_or(|prov| {
                !tomb.is_volume_suppressed(
                    None,
                    prov.source_sha256.as_deref(),
                    None,
                    Some(&prov.handle),
                )
            })
        })
        .filter_map(|mut e| {
            e.status = evaluate_in_context(&e, &canon, &config);
            e.status.is_active().then_some(e)
        })
        .collect();
    hits.sort_by(|a, b| {
        b.dream_verified
            .cmp(&a.dream_verified)
            .then_with(|| b.kind.whisper_priority().cmp(&a.kind.whisper_priority()))
            .then_with(|| b.updated_at_unix.cmp(&a.updated_at_unix))
    });
    hits.truncate(limit);
    hits
}

// ---------------------------------------------------------------------------
// Zero-LLM Mechanical Scar Harvester (Gate-0 validated 3-pattern extractor)
// ---------------------------------------------------------------------------

/// Deterministically extract True-Name `Scar` and `Dissent` engrams from a
/// sealed Dry Master with **zero LLM calls** (`<15ms`).
///
/// Captures three high-precision patterns while emitting **0 engrams** on clean
/// zero-error happy-path sessions (negative control invariant):
/// 1. **Observed association:** tool failure referencing or following edited
///    file `F` -> subsequent edit to `F` -> passing verifier run (`Scar` + `Dissent`).
/// 2. **Repeated failure trap:** >= 2 failures referencing/following file `F` in
///    the same task with the same check and failure signature (`Scar`).
/// 3. **User-corrected rejection:** explicit negative constraint turn (`don't`,
///    `never`, `revert`, `stop touching`, `wrong`) right after an edit to `F` (`Dissent`).
pub fn harvest_engrams_from_session(
    session: &UniversalSession,
    handle: &str,
    chapter: u32,
    source_sha256: Option<&str>,
    cwd_override: Option<&Path>,
) -> Result<HarvestReport> {
    let cwd = cwd_override
        .map(Path::to_path_buf)
        .or_else(|| session.metadata.cwd.clone())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let repo_root = canonical_repo_root(&cwd);
    let repo_str = repo_root.to_string_lossy().to_string();

    let mut report = HarvestReport {
        sessions_scanned: 1,
        ..Default::default()
    };

    use crate::experience::episode::{analyze, Status};
    let analysis = analyze(session, &cwd, &repo_root);
    let mut harvested = Vec::new();
    let ts = now_unix();
    let config = std::cell::OnceCell::new();
    for (turn, text, files) in analysis.rejections {
        let deps: Vec<_> = files
            .iter()
            .take(3)
            .filter_map(|f| build_true_name_dep(&repo_root, f, None))
            .collect();
        if deps.is_empty() {
            continue;
        }
        let summary = format!("User rejected edit: {}", clip_clean(&text, 170));
        harvested.push(Engram {
            schema: ENGRAM_SCHEMA.into(),
            id: String::new(),
            kind: EngramKind::Dissent,
            repo_root: repo_str.clone(),
            scope_glob: None,
            summary,
            dissent_reason: Some("User correction following a recorded edit".into()),
            valence: -0.65,
            wins: 0,
            losses: 1,
            deps,
            provenance: Some(EngramProvenance {
                handle: handle.to_owned(),
                chapter,
                turn,
                source_sha256: source_sha256.map(str::to_owned),
                evidence: None,
            }),
            status: LawStatus::GoodLaw,
            overruled_by: None,
            dream_verified: false,
            dream_run_id: None,
            created_at_unix: ts,
            updated_at_unix: ts,
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: None,
            evidence_ids: Vec::new(),
            veto_events: Vec::new(),
            last_mutation_id: None,
        });
    }
    for ep in analysis.episodes {
        let mut ev = ep.evidence;
        let reason = match ev.status {
            Status::Matched => "The same check passed after a reported edit. Causation is unknown.",
            Status::Overlapping => "Edit and check overlapped. Recheck the original failure.",
            Status::Unresolved if ev.attempts >= 2 => {
                "Repeated failure. Check the original selector and environment."
            }
            _ => continue,
        };
        let deps: Vec<_> = ep
            .artifacts
            .iter()
            .take(3)
            .filter_map(|f| build_true_name_dep(&repo_root, f, ep.symbol.clone()))
            .collect();
        if deps.is_empty() {
            continue;
        }
        if let Some(expected) = ev.edit.as_ref().and_then(|e| e.after_sha256.as_ref())
            && !deps.iter().any(|d| &d.blob_sha256 == expected)
        {
            continue;
        }
        // This fingerprint is a present-day context guard, not a reconstruction
        // of the filesystem when the transcript was written.
        ev.config_sha256 = config
            .get_or_init(|| crate::experience::episode::config_digest(&repo_root))
            .clone();
        let summary = match (&ev.status, ep.fix_summary.as_deref()) {
            (Status::Matched, Some(fix)) if !fix.is_empty() => format!(
                "{} [{} / {:?}] failed ({}); passed after edit ({})",
                ep.check.family,
                &ev.check_sha256[..12],
                ev.task,
                clip_clean(&ep.summary, 90),
                clip_clean(fix, 80)
            ),
            _ => format!(
                "{} [{} / {:?}] failed ({})",
                ep.check.family,
                &ev.check_sha256[..12],
                ev.task,
                clip_clean(&ep.summary, 120)
            ),
        };
        let losses = ev.attempts.min(u32::MAX as usize) as u32;
        let wins = u32::from(ev.status == Status::Matched);
        harvested.push(Engram {
            schema: ENGRAM_SCHEMA.into(),
            id: String::new(),
            kind: EngramKind::Scar,
            repo_root: repo_str.clone(),
            scope_glob: None,
            summary,
            dissent_reason: Some(reason.into()),
            valence: calibrated_valence(EngramKind::Scar, wins, losses),
            wins,
            losses,
            deps,
            provenance: Some(EngramProvenance {
                handle: handle.to_owned(),
                chapter,
                turn: ev.failure.turn,
                source_sha256: source_sha256.map(str::to_owned),
                evidence: Some(ev),
            }),
            status: LawStatus::GoodLaw,
            overruled_by: None,
            dream_verified: false,
            dream_run_id: None,
            created_at_unix: ts,
            updated_at_unix: ts,
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: None,
            evidence_ids: Vec::new(),
            veto_events: Vec::new(),
            last_mutation_id: None,
        });
    }

    for eng in harvested {
        let (saved, created) = upsert_engram(eng)?;
        if created {
            report.engrams_minted += 1;
            report.minted_ids.push(saved.id);
        } else {
            report.engrams_reinforced += 1;
        }
    }

    Ok(report)
}

/// Harvest mechanical scars across archived Dry Master snapshots in
/// `~/.constant/snapshots/` (up to `limit` newest volumes).
pub fn harvest_archived_snapshots(
    repo_filter: Option<&Path>,
    limit: usize,
) -> Result<HarvestReport> {
    let snapshots_dir = constant_home()?.join("snapshots");
    if !snapshots_dir.is_dir() {
        return Ok(HarvestReport::default());
    }
    let filter_canon = repo_filter.map(canonical_repo_root);
    let mut files = Vec::new();
    collect_json_files(&snapshots_dir, &mut files);
    files.sort_by_key(|p| {
        std::cmp::Reverse(
            fs::metadata(p)
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH),
        )
    });
    if limit > 0 {
        files.truncate(limit);
    }

    let tomb = crate::brain::tombstone::TombstoneIndex::load()?;
    let handles: BTreeMap<_, _> = crate::trail::conversations(None)
        .into_iter()
        .map(|c| (c.conversation, c.handle))
        .collect();
    let mut total = HarvestReport::default();
    for path in files {
        let vol_sha = crate::alembic::sha256::hex_file(&path).ok();
        let conv_dir = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("snapshot")
            .to_string();
        let resolved_handle = handles.get(&conv_dir).unwrap_or(&conv_dir);
        if tomb.is_volume_suppressed(
            vol_sha.as_deref(),
            None,
            Some(&conv_dir),
            Some(resolved_handle),
        ) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(session) = serde_json::from_str::<UniversalSession>(&raw) else {
            continue;
        };
        if let Some(ref want) = filter_canon {
            let Some(scwd) = session.metadata.cwd.as_deref() else {
                continue;
            };
            if canonical_repo_root(scwd) != *want {
                continue;
            }
        }
        let meta = alembic::dry_record_meta(&session);
        let sha = meta.as_ref().and_then(|m| m.source_sha256.clone());
        let logical_sha = meta.as_ref().and_then(|m| m.logical_source_sha256.clone());
        if tomb.is_volume_suppressed(
            vol_sha.as_deref(),
            sha.as_deref(),
            Some(&conv_dir),
            Some(resolved_handle),
        ) || tomb.is_volume_suppressed(
            None,
            logical_sha.as_deref(),
            Some(&conv_dir),
            Some(resolved_handle),
        ) {
            continue;
        }
        let chapter = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|f| f.strip_prefix("ch"))
            .and_then(|rest| rest.split('-').next())
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(1);

        let r = harvest_engrams_from_session(&session, resolved_handle, chapter, sha.as_deref(), None)?;
        total.sessions_scanned += r.sessions_scanned;
        total.engrams_minted += r.engrams_minted;
        total.engrams_reinforced += r.engrams_reinforced;
        total.minted_ids.extend(r.minted_ids);
    }
    Ok(total)
}

fn collect_json_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_json_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("json") {
            out.push(p);
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers (parsing, valence calibration, glob matching)
// ---------------------------------------------------------------------------

pub fn calibrated_valence(kind: EngramKind, wins: u32, losses: u32) -> f32 {
    let total = (wins + losses).max(1) as f32;
    let raw = match kind {
        EngramKind::Scar => -((0.5 + (losses as f32) / (total + 1.0)).min(1.0)),
        EngramKind::Dissent => -((0.45 + (losses as f32) / (total + 2.0)).min(0.95)),
        EngramKind::Prior | EngramKind::Reflex => (0.5 + (wins as f32) / (total + 1.0)).min(1.0),
    };
    (raw * 100.0).round() / 100.0
}

pub fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let pat = pattern.trim().replace('\\', "/");
    let pat = pat.trim_start_matches("./");
    let target = text.trim().replace('\\', "/");
    let target = target.trim_start_matches("./");
    if pat.is_empty() {
        return false;
    }
    if pat == "**" {
        return true;
    }
    if pat == "*" {
        return !target.contains('/');
    }
    let pat_lower;
    let target_lower;
    let (p_str, t_str) = if cfg!(target_os = "macos") {
        pat_lower = pat.to_ascii_lowercase();
        target_lower = target.to_ascii_lowercase();
        (pat_lower.as_str(), target_lower.as_str())
    } else {
        (pat, target)
    };
    if let Some(prefix) = p_str.strip_suffix("/**") {
        return t_str == prefix || t_str.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = p_str.strip_suffix("/*") {
        return t_str
            .strip_prefix(&format!("{prefix}/"))
            .is_some_and(|rest| !rest.contains('/'));
    }
    if !p_str.contains('*') {
        return t_str == p_str || t_str.starts_with(&format!("{p_str}/"));
    }
    let p_segs: Vec<&str> = p_str.split('/').collect();
    let t_segs: Vec<&str> = t_str.split('/').collect();
    glob_match_segments(&p_segs, &t_segs)
}

fn glob_match_segments(pat: &[&str], target: &[&str]) -> bool {
    match (pat.first(), target.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            glob_match_segments(&pat[1..], target)
                || (!target.is_empty() && glob_match_segments(pat, &target[1..]))
        }
        (Some(p), Some(t)) => {
            glob_match_single_segment(p, t) && glob_match_segments(&pat[1..], &target[1..])
        }
        _ => false,
    }
}

fn glob_match_single_segment(pat: &str, text: &str) -> bool {
    if pat == "*" {
        return true;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == text;
    }
    let mut cursor = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(rest) = cursor.strip_prefix(part) else {
                return false;
            };
            cursor = rest;
        } else if idx == parts.len() - 1 {
            return cursor.ends_with(part);
        } else if let Some(pos) = cursor.find(part) {
            cursor = &cursor[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

pub(crate) fn is_mutating_tool_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "edit"
            | "write"
            | "multiedit"
            | "notebookedit"
            | "apply_patch"
            | "patch"
            | "edit_file"
            | "write_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "create_file"
            | "delete_file"
    )
}

pub(crate) fn extract_paths_from_tool(
    name: &str,
    args: &Value,
    cwd: &Path,
    repo_root: &Path,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        if let Some(rel) = normalize_rel_path(raw, cwd, repo_root)
            && !out.contains(&rel)
        {
            out.push(rel);
        }
    };
    if let Some(obj) = args.as_object() {
        for key in [
            "file_path",
            "notebook_path",
            "path",
            "Path",
            "target_file",
            "TargetFile",
            "AbsolutePath",
            "filePath",
            "file",
        ] {
            if let Some(s) = obj.get(key).and_then(Value::as_str) {
                push(s);
            }
        }
        if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
            for e in edits {
                if let Some(s) = e
                    .get("file_path")
                    .or_else(|| e.get("path"))
                    .and_then(Value::as_str)
                {
                    push(s);
                }
            }
        }
        if name.eq_ignore_ascii_case("apply_patch") || name.eq_ignore_ascii_case("patch") {
            for key in ["input", "patch", "raw", "diff"] {
                if let Some(s) = obj.get(key).and_then(Value::as_str) {
                    for line in s.lines() {
                        let t = line.trim();
                        for prefix in [
                            "*** Update File:",
                            "*** Add File:",
                            "*** Delete File:",
                            "+++ b/",
                        ] {
                            if let Some(rest) = t.strip_prefix(prefix) {
                                push(rest.trim());
                            }
                        }
                    }
                }
            }
        }
    } else if let Some(raw) = args.as_str() {
        for line in raw.lines() {
            let t = line.trim();
            for prefix in ["*** Update File:", "*** Add File:", "*** Delete File:"] {
                if let Some(rest) = t.strip_prefix(prefix) {
                    push(rest.trim());
                }
            }
        }
    }
    out
}

pub(crate) fn extract_paths_from_error(text: &str, cwd: &Path, repo_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | ',' | ';' | ':'
            )
        });
        let candidate = cleaned.split(':').next().unwrap_or(cleaned);
        if candidate.contains('.')
            && !candidate.starts_with("http")
            && let Some(rel) = normalize_rel_path(candidate, cwd, repo_root)
            && repo_root.join(&rel).is_file()
            && !out.contains(&rel)
        {
            out.push(rel);
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

pub(crate) fn extract_symbol_hint(text: &str) -> Option<String> {
    for line in text.lines().take(30) {
        let trimmed = line.trim();
        for marker in ["fn ", "def ", "function ", "struct ", "class "] {
            if let Some(pos) = trimmed.find(marker) {
                let rest = &trimmed[pos + marker.len()..];
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if ident.len() >= 3 {
                    return Some(ident);
                }
            }
        }
    }
    None
}

fn scrub_local_paths(text: &str, repo_root: &Path) -> String {
    let mut out = text.to_string();
    let repo_s = repo_root.to_string_lossy();
    if !repo_s.is_empty() && repo_s != "/" {
        out = out.replace(&format!("{repo_s}/"), "");
        out = out.replace(repo_s.as_ref(), "<repo>");
    }
    if let Ok(canon) = fs::canonicalize(repo_root) {
        let cs = canon.to_string_lossy();
        if !cs.is_empty() && cs != "/" && cs != repo_s {
            out = out.replace(&format!("{cs}/"), "");
            out = out.replace(cs.as_ref(), "<repo>");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let hs = home.to_string_lossy();
        if !hs.is_empty() && hs != "/" {
            out = out.replace(&format!("{hs}/"), "~/");
            out = out.replace(hs.as_ref(), "~");
        }
        if let Ok(ch) = fs::canonicalize(&home) {
            let chs = ch.to_string_lossy();
            if !chs.is_empty() && chs != "/" && chs != hs {
                out = out.replace(&format!("{chs}/"), "~/");
                out = out.replace(chs.as_ref(), "~");
            }
        }
    }
    out
}

pub(crate) fn first_meaningful_error_line(text: &str, repo_root: &Path) -> String {
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let low = t.to_ascii_lowercase();
        if low.contains("error")
            || low.contains("fail")
            || low.contains("panic")
            || low.contains("assert")
            || low.contains("exception")
        {
            return clip_clean(&scrub_local_paths(t, repo_root), 160);
        }
    }
    let first = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("tool error");
    clip_clean(&scrub_local_paths(first, repo_root), 160)
}

pub(crate) fn is_user_rejection(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    if !render::is_constraint_turn(2, "user", text) {
        return false;
    }
    [
        "don't ",
        "do not ",
        "never ",
        "revert",
        "stop touching",
        "undo that",
        "wrong approach",
        "don't touch",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn clip_clean(s: &str, max: usize) -> String {
    let stripped: String = s
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let single = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= max {
        single
    } else {
        let mut out: String = single.chars().take(max.saturating_sub(1)).collect();
        out.push('\u{2026}');
        out
    }
}

// ---------------------------------------------------------------------------
// CLI: `constant engrams [list|add|overrule|shepardize|harvest]`
// ---------------------------------------------------------------------------

pub fn run_engrams(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_engrams_help();
        return Ok(());
    }

    let (sub, args) = match rest.first().map(String::as_str) {
        Some(
            "list" | "add" | "overrule" | "shepardize" | "harvest" | "episodes" | "diagnostics"
            | "observations",
        ) => (rest[0].as_str(), &rest[1..]),
        _ => ("list", rest),
    };

    match sub {
        "list" => cli_list(args),
        "add" => cli_add(args),
        "overrule" => cli_overrule(args),
        "shepardize" => cli_shepardize(args),
        "harvest" => cli_harvest(args),
        "observations" => {
            let mut evidence = None;
            let mut args = args.iter();
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--json" => {}
                    "--outcomes" => {
                        let file = args.next().context("--outcomes needs a local JSON file")?;
                        evidence = Some(serde_json::from_slice(&fs::read(file)?)?);
                    }
                    _ => bail!("unexpected observation flag"),
                }
            }
            let root = canonical_repo_root(&std::env::current_dir()?);
            let payload = crate::hook::observe::report(&root, 256, evidence.as_ref())?;
            println!("{}", serde_json::to_string_pretty(&payload)?);
            Ok(())
        }
        "episodes" | "diagnostics" => crate::experience::inspect_cli(sub, args),
        other => bail!("unknown engrams subcommand `{other}`"),
    }
}

fn cli_list(args: &[String]) -> Result<()> {
    let mut repo: Option<PathBuf> = None;
    let mut status_filter: Option<LawStatus> = None;
    let mut all_repos = false;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--status" => {
                let raw = req_val(args, i, "--status")?;
                if !raw.eq_ignore_ascii_case("all") {
                    status_filter = Some(LawStatus::parse(&raw)?);
                }
                i += 2;
            }
            "--all-repos" => {
                all_repos = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant engrams list`"),
        }
    }

    let target_repo = if all_repos {
        None
    } else {
        let base = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        Some(canonical_repo_root(&base).to_string_lossy().to_string())
    };

    let engrams: Vec<Engram> = load_engrams()?
        .into_iter()
        .filter(|e| target_repo.as_ref().is_none_or(|r| &e.repo_root == r))
        .filter(|e| status_filter.is_none_or(|st| e.status == st))
        .collect();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "count": engrams.len(),
                "engrams": engrams,
            }))?
        );
    } else if engrams.is_empty() {
        println!("no engrams recorded for this scope.");
    } else {
        for e in &engrams {
            let deps = e
                .deps
                .iter()
                .map(|d| d.file_path.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let verified = if e.dream_verified { " [verified]" } else { "" };
            println!(
                "{}  {:<8}  {:<13}{}  {:+.2}  {}  {}",
                e.id,
                e.kind.label(),
                e.status.label(),
                verified,
                e.valence,
                if deps.is_empty() { "-" } else { &deps },
                e.summary
            );
        }
    }
    Ok(())
}

fn cli_add(args: &[String]) -> Result<()> {
    let mut kind = EngramKind::Scar;
    let mut summary: Option<String> = None;
    let mut dissent: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut symbol: Option<String> = None;
    let mut scope_glob: Option<String> = None;
    let mut repo: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--kind" => {
                kind = EngramKind::parse(&req_val(args, i, "--kind")?)?;
                i += 2;
            }
            "--summary" => {
                summary = Some(req_val(args, i, "--summary")?);
                i += 2;
            }
            "--dissent" => {
                dissent = Some(req_val(args, i, "--dissent")?);
                i += 2;
            }
            "--file" => {
                for p in req_val(args, i, "--file")?.split(',') {
                    let t = p.trim();
                    if !t.is_empty() {
                        files.push(t.to_string());
                    }
                }
                i += 2;
            }
            "--symbol" => {
                symbol = Some(req_val(args, i, "--symbol")?);
                i += 2;
            }
            "--scope" => {
                scope_glob = Some(req_val(args, i, "--scope")?);
                i += 2;
            }
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant engrams add`"),
        }
    }

    let summary = summary
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .context("`constant engrams add` requires --summary TEXT")?;
    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = canonical_repo_root(&cwd);
    let repo_str = repo_root.to_string_lossy().to_string();

    let mut deps = Vec::new();
    for raw_f in &files {
        let rel = normalize_rel_path(raw_f, &cwd, &repo_root)
            .with_context(|| format!("file `{raw_f}` escapes repository root"))?;
        let dep = build_true_name_dep(&repo_root, &rel, symbol.clone())
            .with_context(|| format!("could not hash True-Name dependency `{rel}` on disk"))?;
        deps.push(dep);
    }

    let ts = now_unix();
    let (wins, losses) = match kind {
        EngramKind::Scar | EngramKind::Dissent => (0, 1),
        EngramKind::Prior | EngramKind::Reflex => (1, 0),
    };
    let id = mint_engram_id(&repo_str, kind, &summary, &deps);
    let (saved, created) = upsert_engram(Engram {
        schema: ENGRAM_SCHEMA.to_string(),
        id,
        kind,
        repo_root: repo_str,
        scope_glob,
        summary,
        dissent_reason: dissent,
        valence: calibrated_valence(kind, wins, losses),
        wins,
        losses,
        deps,
        provenance: None,
        status: LawStatus::GoodLaw,
        overruled_by: None,
        dream_verified: false,
        dream_run_id: None,
        created_at_unix: ts,
        updated_at_unix: ts,
        stable_id: None,
        legacy_ids: Vec::new(),
        repo_key: None,
        evidence_ids: Vec::new(),
        veto_events: Vec::new(),
        last_mutation_id: None,
    })?;
    let _ = crate::index::sync_index(false);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "created": created,
                "engram": saved,
            }))?
        );
    } else {
        println!(
            "{} {} ({}) [{}]",
            if created { "recorded" } else { "reinforced" },
            saved.id,
            saved.kind.label(),
            saved.status.label()
        );
    }
    Ok(())
}

fn cli_overrule(args: &[String]) -> Result<()> {
    let mut id: Option<String> = None;
    let mut reason = "manual".to_string();
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--reason" => {
                reason = req_val(args, i, "--reason")?;
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other if !other.starts_with('-') && id.is_none() => {
                id = Some(other.to_string());
                i += 1;
            }
            other => bail!("unknown argument `{other}` for `constant engrams overrule`"),
        }
    }
    let id = id.context("`constant engrams overrule` requires <ENGRAM_ID>")?;
    let updated = overrule_engram(&id, &reason)?;
    let _ = crate::index::sync_index(false);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "engram": updated,
            }))?
        );
    } else {
        println!(
            "overruled {} ({})",
            updated.id,
            updated.overruled_by.as_deref().unwrap_or("manual")
        );
    }
    Ok(())
}

fn cli_shepardize(args: &[String]) -> Result<()> {
    let mut repo: Option<PathBuf> = None;
    let mut path_arg: Option<String> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--path" => {
                path_arg = Some(req_val(args, i, "--path")?);
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant engrams shepardize`"),
        }
    }
    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let repo_root = canonical_repo_root(&cwd);

    if let Some(raw_p) = path_arg {
        let rel = normalize_rel_path(&raw_p, &cwd, &repo_root).unwrap_or(raw_p);
        let batch = shepardize_for_path(&repo_root, &rel, &[], DEFAULT_WHISPER_BUDGET_CHARS)?;
        let _ = crate::index::sync_index(false);
        if json_out {
            println!("{}", serde_json::to_string_pretty(&batch)?);
        } else if let Some(w) = &batch.whisper_text {
            println!("{w}");
        } else {
            println!(
                "no active engrams for {} (newly dormant: {})",
                batch.path, batch.newly_dormant
            );
        }
    } else {
        let summary = shepardize_repo(&repo_root)?;
        let _ = crate::index::sync_index(false);
        if json_out {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            println!(
                "shepardized {} engrams: {} good_law · {} distinguished · {} dormant · {} overruled ({} changed)",
                summary.checked,
                summary.good_law,
                summary.distinguished,
                summary.dormant,
                summary.overruled,
                summary.changed
            );
        }
    }
    Ok(())
}

fn cli_harvest(args: &[String]) -> Result<()> {
    let mut repo: Option<PathBuf> = None;
    let mut limit = 50usize;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                repo = Some(PathBuf::from(req_val(args, i, "--repo")?));
                i += 2;
            }
            "--limit" => {
                limit = req_val(args, i, "--limit")?.parse()?;
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag `{other}` for `constant engrams harvest`"),
        }
    }
    let report = harvest_archived_snapshots(repo.as_deref(), limit)?;
    let _ = crate::index::sync_index(false);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "scanned {} snapshots -> minted {} engrams ({} reinforced)",
            report.sessions_scanned, report.engrams_minted, report.engrams_reinforced
        );
    }
    Ok(())
}

fn req_val(args: &[String], i: usize, flag: &str) -> Result<String> {
    args.get(i + 1)
        .cloned()
        .with_context(|| format!("{flag} requires a value"))
}

fn print_engrams_help() {
    println!(
        "constant engrams — True-Name Shepardized scars, dissents, priors, and reflexes

USAGE
    constant engrams [list] [--repo PATH] [--status good_law|distinguished|dormant|overruled|all] [--all-repos] [--json]
    constant engrams add --kind scar|dissent|prior|reflex --summary TEXT [--dissent TEXT] [--file PATH[,...]] [--symbol NAME] [--scope GLOB] [--json]
    constant engrams overrule <ENGRAM_ID> [--reason TEXT] [--json]
    constant engrams shepardize [--repo PATH] [--path REL_PATH] [--json]
    constant engrams observations [--outcomes FILE] [--json]
    constant engrams episodes HANDLE [chNN] [--json]
    constant engrams diagnostics [ID [--facts JSON]] [--json]
    constant engrams harvest [--repo PATH] [--limit N] [--json]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alembic::ir::{ContentBlock, MessageEvent, ToolCallEvent, ToolResultEvent};

    fn with_isolated_home<F: FnOnce(&Path, &Path)>(f: F) {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!(
            "constant-engram-test-{}-{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let home = root.join("home");
        let repo = root.join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        let prev = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home);
        }
        f(&home, &repo);
        unsafe {
            match prev {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    fn msg(role: &str, text: &str) -> SessionEvent {
        SessionEvent::Message(MessageEvent {
            id: None,
            parent_id: None,
            role: role.to_string(),
            timestamp: None,
            blocks: vec![ContentBlock::text("text", text)],
            metadata: BTreeMap::new(),
        })
    }

    #[test]
    fn negative_control_clean_session_emits_zero_engrams() {
        with_isolated_home(|_, repo| {
            fs::write(repo.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
            let mut s = UniversalSession::new("clean".into());
            s.metadata.cwd = Some(repo.to_path_buf());
            s.events = vec![
                msg("user", "Add helper function ok()"),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c1".into(),
                    name: "Edit".into(),
                    timestamp: None,
                    arguments: json!({"file_path": "src/lib.rs"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c1".into(),
                    output: json!("ok"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c2".into(),
                    name: "Bash".into(),
                    timestamp: None,
                    arguments: json!({"command": "cargo test"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c2".into(),
                    output: json!("test result: ok. 5 passed"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
            ];
            let report = harvest_engrams_from_session(&s, "clean-01", 1, None, Some(repo)).unwrap();
            assert_eq!(report.engrams_minted, 0);
            assert!(load_engrams().unwrap().is_empty());
        });
    }

    #[test]
    fn wave_one_resolved_arc_shepardizing_and_overruling_cascade() {
        with_isolated_home(|_, repo| {
            let file = repo.join("src/retry.rs");
            fs::write(
                &file,
                "pub fn retry_post() {\n    // original implementation\n}\n",
            )
            .unwrap();

            let mut s = UniversalSession::new("scar-arc".into());
            s.metadata.cwd = Some(repo.to_path_buf());
            s.events = vec![
                msg("user", "Fix POST retry idempotency"),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c1".into(),
                    name: "Edit".into(),
                    timestamp: None,
                    arguments: json!({"file_path": "src/retry.rs"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c1".into(),
                    output: json!("updated"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c2".into(),
                    name: "Bash".into(),
                    timestamp: None,
                    arguments: json!({"command": "cargo test"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c2".into(),
                    output: json!("error: fn retry_post panicked at src/retry.rs:2 with token sk-ant-api03-SECRET123456789012345678901234"),
                    is_error: true,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c3".into(),
                    name: "Edit".into(),
                    timestamp: None,
                    arguments: json!({"file_path": "src/retry.rs"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c3".into(),
                    output: json!("fixed"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolCall(ToolCallEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c4".into(),
                    name: "Bash".into(),
                    timestamp: None,
                    arguments: json!({"command": "cargo test"}),
                    metadata: BTreeMap::new(),
                }),
                SessionEvent::ToolResult(ToolResultEvent {
                    id: None,
                    parent_id: None,
                    call_id: "c4".into(),
                    output: json!("test result: ok. 12 passed"),
                    is_error: false,
                    timestamp: None,
                    metadata: BTreeMap::new(),
                }),
            ];

            let report = harvest_engrams_from_session(&s, "cobalt-37", 2, None, Some(repo)).unwrap();
            assert_eq!(report.engrams_minted, 1);

            // Secret redaction check (Invariant #4)
            let loaded = load_engrams().unwrap();
            assert!(!loaded[0].summary.contains("SECRET1234567890"));
            assert_eq!(loaded[0].deps[0].symbol_hint.as_deref(), Some("retry_post"));

            // 1. Exact hash -> GOOD_LAW whisper fires
            let hit1 = shepardize_for_path(repo, "src/retry.rs", &[], 320).unwrap();
            assert_eq!(hit1.active_hits.len(), 1);
            assert_eq!(hit1.active_hits[0].status, LawStatus::GoodLaw);
            assert!(hit1.whisper_text.as_deref().unwrap().contains("cobalt-37:ch02"));

            // 2. Session deduplication -> already whispered ID stays silent
            let dedup = shepardize_for_path(
                repo,
                "src/retry.rs",
                &[hit1.active_hits[0].id.clone()],
                320,
            )
            .unwrap();
            assert!(dedup.whisper_text.is_none());

            // 3. Minor edit preserving symbol -> DISTINGUISHED (still active)
            fs::write(
                &file,
                "pub fn retry_post() {\n    // updated comment\n}\n",
            )
            .unwrap();
            let hit2 = shepardize_for_path(repo, "src/retry.rs", &[], 320).unwrap();
            assert_eq!(hit2.active_hits.len(), 1);
            assert_eq!(hit2.active_hits[0].status, LawStatus::Distinguished);

            // 4. Complete rewrite removing symbol -> DORMANT (silenced, zero ghost-limbs!)
            fs::write(&file, "pub fn completely_new_handler() {}\n").unwrap();
            let hit3 = shepardize_for_path(repo, "src/retry.rs", &[], 320).unwrap();
            assert!(hit3.active_hits.is_empty());
            assert!(hit3.whisper_text.is_none());
            assert_eq!(hit3.newly_dormant, 1);
            assert_eq!(load_engrams().unwrap()[0].status, LawStatus::Dormant);
            fs::write(&file, "pub fn retry_post() { changed(); }").unwrap();
            assert!(
                shepardize_for_path(repo, "src/retry.rs", &[], 320)
                    .unwrap()
                    .active_hits
                    .is_empty()
            );

            // A temporary context change must not retire the original lesson.
            fs::write(
                &file,
                "pub fn retry_post() {\n    // original implementation\n}\n",
            )
            .unwrap();
            let back =
                shepardize_for_path(repo, "src/retry.rs", &[loaded[0].id.clone()], 320).unwrap();
            assert_eq!(back.reactivated, 1);
            assert_eq!(back.active_hits.len(), 1);
            overrule_engram(&back.active_hits[0].id, "withdrawn").unwrap();
            assert!(!commit_dream_verdict(&back.active_hits[0], "late", true).unwrap());
            assert!(
                shepardize_for_path(repo, "src/retry.rs", &[], 320)
                    .unwrap()
                    .active_hits
                    .is_empty()
            );

            // 5. Purge handle removes engram cleanly (Invariant #9)
            let mut handles = BTreeSet::new();
            handles.insert("cobalt-37".to_string());
            assert_eq!(prune_engrams_for_handles(&handles).unwrap(), 1);
            assert!(load_engrams().unwrap().is_empty());
        });
    }

    #[test]
    fn at_field_prevents_cross_repo_leakage() {
        with_isolated_home(|home, repo_a| {
            let repo_b = home.parent().unwrap().join("repo_b");
            fs::create_dir_all(repo_b.join("src")).unwrap();
            fs::write(repo_a.join("src/auth.rs"), "pub fn check() {}\n").unwrap();
            fs::write(repo_b.join("src/auth.rs"), "pub fn check() {}\n").unwrap();

            let canon_a = canonical_repo_root(repo_a);
            let dep = build_true_name_dep(&canon_a, "src/auth.rs", Some("check".into())).unwrap();
            upsert_engram(Engram {
                schema: ENGRAM_SCHEMA.to_string(),
                id: String::new(),
                kind: EngramKind::Scar,
                repo_root: canon_a.to_string_lossy().to_string(),
                scope_glob: None,
                summary: "Repo A secret auth trap".into(),
                dissent_reason: None,
                valence: -0.9,
                wins: 0,
                losses: 2,
                deps: vec![dep],
                provenance: None,
                status: LawStatus::GoodLaw,
                overruled_by: None,
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: 0,
                updated_at_unix: 0,
                stable_id: None,
                legacy_ids: Vec::new(),
                repo_key: None,
                evidence_ids: Vec::new(),
                veto_events: Vec::new(),
            last_mutation_id: None,
            })
            .unwrap();

            // Repo B touching identically named `src/auth.rs` sees ZERO whispers!
            let hit_b = shepardize_for_path(&repo_b, "src/auth.rs", &[], 320).unwrap();
            assert!(hit_b.active_hits.is_empty());
            assert!(hit_b.whisper_text.is_none());
        });
    }

    #[test]
    fn portable_engram_merge_preserves_ids_vetoes_rebinds_and_dedupes_evidence() {
        with_isolated_home(|home, linux_repo| {
            fs::create_dir_all(linux_repo.join("src")).unwrap();
            fs::write(linux_repo.join("src/pay.rs"), "pub fn charge() {}\n").unwrap();
            let run_git = |args: &[&str]| {
                let status = std::process::Command::new("git")
                    .arg("-C")
                    .arg(linux_repo)
                    .args(args)
                    .env("GIT_AUTHOR_NAME", "Test")
                    .env("GIT_AUTHOR_EMAIL", "test@constant.local")
                    .env("GIT_COMMITTER_NAME", "Test")
                    .env("GIT_COMMITTER_EMAIL", "test@constant.local")
                    .status()
                    .unwrap();
                assert!(status.success(), "git {args:?} failed");
            };
            run_git(&["init", "-q"]);
            run_git(&["add", "."]);
            run_git(&["commit", "-q", "-m", "init"]);
            run_git(&["remote", "add", "origin", "https://github.com/acme/pay.git"]);
            let canon_linux = canonical_repo_root(linux_repo);
            let fp = crate::brain::bindings::fingerprint_repo(
                &canon_linux,
                home,
                &BTreeMap::new(),
            )
            .unwrap();
            let dep = build_true_name_dep(&canon_linux, "src/pay.rs", Some("charge".into())).unwrap();
            let rk = fp.repo_key.clone();
            let stable = mint_portable_engram_id(&rk, EngramKind::Scar, "Never double-charge", std::slice::from_ref(&dep));

            // Build approved binding from `rk` -> `linux_repo` with live-verifiable fingerprint!
            let mut bindings = crate::brain::bindings::BindingsStore::default();
            bindings.upsert_binding(crate::brain::bindings::RepoBinding {
                repo_key: rk.clone(),
                checkout: canon_linux.display().to_string(),
                git_common_dir: None,
                workspace_subdir: String::new(),
                fingerprint_sha256: fp.fingerprint_sha256.clone(),
                approval: "explicit".to_string(),
                claude_memory_destination: None,
                binding_revision: 1,
            });

            // 1. Incoming Mac engram (origin path `/Users/alice/dev/pay`) + 1 overruled engram
            let mac_good = Engram {
                schema: ENGRAM_SCHEMA.to_string(),
                id: "eng-mac000000001".to_string(),
                kind: EngramKind::Scar,
                repo_root: "/Users/alice/dev/pay".to_string(),
                scope_glob: None,
                summary: "Never double-charge".to_string(),
                dissent_reason: None,
                valence: -0.8,
                wins: 0,
                losses: 1,
                deps: vec![dep.clone()],
                provenance: Some(EngramProvenance {
                    handle: "amber-01".to_string(),
                    chapter: 1,
                    turn: 3,
                    source_sha256: Some("srcsha1".to_string()),
                    evidence: None,
                }),
                status: LawStatus::GoodLaw,
                overruled_by: None,
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: 100,
                updated_at_unix: 100,
                stable_id: Some(stable.clone()),
                legacy_ids: Vec::new(),
                repo_key: Some(rk.clone()),
                evidence_ids: vec!["ev-001".to_string()],
                veto_events: Vec::new(),
            last_mutation_id: None,
            };
            let mac_vetoed = Engram {
                id: "eng-mac000000002".to_string(),
                summary: "Old obsolete lint rule".to_string(),
                status: LawStatus::Overruled,
                overruled_by: Some("user-veto-2026".to_string()),
                stable_id: Some("peng-vetoed0000000002".to_string()),
                veto_events: vec!["veto-1".to_string()],
            last_mutation_id: None,
                ..mac_good.clone()
            };

            let r1 = merge_portable_engrams(&[mac_good.clone(), mac_vetoed.clone()], &bindings).unwrap();
            assert_eq!(r1.inserted, 2);
            assert_eq!(r1.rebound, 2);
            assert_eq!(r1.vetoes_preserved, 1);

            let loaded1 = load_engrams().unwrap();
            let g1 = loaded1.iter().find(|e| e.id == "eng-mac000000001").unwrap();
            assert_eq!(g1.repo_root, canon_linux.display().to_string());
            assert_eq!(g1.stable_id.as_deref(), Some(stable.as_str()));
            assert_eq!(g1.status, LawStatus::GoodLaw);
            assert_eq!(g1.losses, 1);

            let v1 = loaded1.iter().find(|e| e.id == "eng-mac000000002").unwrap();
            assert_eq!(v1.status, LawStatus::Overruled);
            assert_eq!(v1.overruled_by.as_deref(), Some("user-veto-2026"));

            // 2. Re-importing the exact same archive MUST NOT double-count wins/losses!
            let r2 = merge_portable_engrams(std::slice::from_ref(&mac_good), &bindings).unwrap();
            assert_eq!(r2.unchanged, 1);
            let loaded2 = load_engrams().unwrap();
            let g2 = loaded2.iter().find(|e| e.id == "eng-mac000000001").unwrap();
            assert_eq!(g2.losses, 1, "re-importing identical evidence must not reinforce");

            // 3. Stale incoming `good_law` for a vetoed engram MUST NEVER resurrect it!
            let mut stale_resurrect = mac_vetoed.clone();
            stale_resurrect.status = LawStatus::GoodLaw;
            stale_resurrect.overruled_by = None;
            stale_resurrect.veto_events.clear();
            let r3 = merge_portable_engrams(&[stale_resurrect], &bindings).unwrap();
            assert_eq!(r3.vetoes_preserved, 1);
            let loaded3 = load_engrams().unwrap();
            let v3 = loaded3.iter().find(|e| e.id == "eng-mac000000002").unwrap();
            assert_eq!(v3.status, LawStatus::Overruled);
            assert_eq!(v3.overruled_by.as_deref(), Some("user-veto-2026"));

            // 4. P1-17: Local Linux harvest producing the SAME portable identity under a
            //    DIFFERENT local path-derived ID MUST NOT bypass the imported permanent veto!
            let mut linux_local_harvest = mac_vetoed.clone();
            linux_local_harvest.id = "eng-linux-different-local-id".to_string();
            linux_local_harvest.repo_root = canon_linux.display().to_string();
            linux_local_harvest.status = LawStatus::GoodLaw;
            linux_local_harvest.overruled_by = None;
            linux_local_harvest.veto_events.clear();
            let (saved, _) = upsert_engram(linux_local_harvest).unwrap();
            assert_eq!(
                saved.status,
                LawStatus::Overruled,
                "local upsert_engram under different local ID MUST NOT resurrect a vetoed engram (P1-17)"
            );
            let loaded4 = load_engrams().unwrap();
            assert!(
                loaded4
                    .iter()
                    .filter(|e| e.stable_id == mac_vetoed.stable_id)
                    .all(|e| e.status == LawStatus::Overruled),
                "no active duplicate engram may exist for a permanently vetoed stable_id (P1-17)"
            );

            // 5. P1-10: Stale binding whose live Git fingerprint no longer matches MUST NOT
            //    activate/rebind incoming engrams!
            let mut stale_bindings = crate::brain::bindings::BindingsStore::default();
            stale_bindings.upsert_binding(crate::brain::bindings::RepoBinding {
                repo_key: rk.clone(),
                checkout: canon_linux.display().to_string(),
                git_common_dir: None,
                workspace_subdir: String::new(),
                fingerprint_sha256: "stale-wrong-fingerprint".to_string(),
                approval: "explicit".to_string(),
                claude_memory_destination: None,
                binding_revision: 1,
            });
            let mut mac_stale = mac_good.clone();
            mac_stale.id = "eng-mac000000099".to_string();
            mac_stale.summary = "Never touch stale checkout".to_string();
            mac_stale.stable_id = Some(mint_portable_engram_id(
                &rk,
                EngramKind::Scar,
                &mac_stale.summary,
                std::slice::from_ref(&dep),
            ));
            let r_stale = merge_portable_engrams(&[mac_stale], &stale_bindings).unwrap();
            assert_eq!(
                r_stale.rebound, 0,
                "stale binding with mismatched live fingerprint must NOT rebind (P1-10)"
            );
            let loaded5 = load_engrams().unwrap();
            let s5 = loaded5.iter().find(|e| e.id == "eng-mac000000099").unwrap();
            assert_eq!(
                s5.status,
                LawStatus::Dormant,
                "engram under stale binding must stay Dormant instead of activating (P1-10)"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn normalize_rel_path_blocks_escaping_symlinks() {
        with_isolated_home(|home, repo| {
            let outside = home.parent().unwrap().join("outside_secret.txt");
            fs::write(&outside, "secret\n").unwrap();
            let link = repo.join("escape_link");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(
                normalize_rel_path("escape_link", repo, repo).is_none(),
                "escaping symlink must be rejected"
            );
        });
    }

    #[test]
    fn r6_provenance_sealing_strict_jsonl_and_transitive_veto_closure() {
        with_isolated_home(|home, repo| {
            let const_home = home.join(".constant");
            fs::create_dir_all(&const_home).unwrap();
            fs::create_dir_all(repo.join("src")).unwrap();
            fs::write(repo.join("src/auth.rs"), "pub fn verify() {}\n").unwrap();
            let canon = canonical_repo_root(repo);
            let dep = build_true_name_dep(&canon, "src/auth.rs", Some("verify".into())).unwrap();

            // 1. P0-07 REAL provenance-sealing branch (`old.chapter == 0 && new.chapter > 0`):
            //    Seed an engram with `chapter: 0` via a portable merge (`tx_mut_id = "tx-prov-1"`),
            //    then invoke REAL `upsert_engram` with `chapter: 2` + matching `evidence` -> must
            //    stamp a fresh independent `last_mutation_id` so rolling back `"tx-prov-1"`
            //    PRESERVES the sealed `chapter == 2` engram!
            let ev: crate::experience::Evidence = serde_json::from_value(serde_json::json!({
                "failure": { "turn": 1, "call_event": 2, "result_event": 3, "started": 2, "completed_after": 3 },
                "edit": null,
                "recheck": null,
                "check_sha256": "chk111",
                "failure_sha256": "fail111",
                "objective_turn": 1,
                "task": "change",
                "constraint_turns": [],
                "attempts": 1,
                "status": "matched"
            }))
            .unwrap();
            let unsealed = Engram {
                schema: ENGRAM_SCHEMA.to_string(),
                id: "eng-prov-seal-01".to_string(),
                kind: EngramKind::Scar,
                repo_root: canon.display().to_string(),
                scope_glob: None,
                summary: "Verify token expiry before refresh".to_string(),
                dissent_reason: None,
                valence: -0.7,
                wins: 0,
                losses: 1,
                deps: vec![dep.clone()],
                provenance: Some(EngramProvenance {
                    handle: "amber-77".to_string(),
                    chapter: 0,
                    turn: 1,
                    source_sha256: Some("src-prov-0".to_string()),
                    evidence: Some(ev.clone()),
                }),
                status: LawStatus::GoodLaw,
                overruled_by: None,
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: 100,
                updated_at_unix: 100,
                stable_id: None,
                legacy_ids: Vec::new(),
                repo_key: None,
                evidence_ids: Vec::new(),
                veto_events: Vec::new(),
                last_mutation_id: None,
            };
            let empty_bindings = crate::brain::bindings::BindingsStore::default();
            let rep = merge_portable_engrams_with_wal(
                std::slice::from_ref(&unsealed),
                &empty_bindings,
                "tx-prov-1",
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(rep.inserted, 1);
            // Force GoodLaw so `upsert_engram` runs the active provenance-sealing branch.
            {
                let mut rows = load_engrams_strict().unwrap();
                rows[0].status = LawStatus::GoodLaw;
                rows[0].last_mutation_id = Some("tx-prov-1".to_string());
                let _lock = EngramLock::acquire().unwrap();
                save_engrams_locked(&rows).unwrap();
            }
            let mut sealed_incoming = unsealed.clone();
            sealed_incoming.provenance.as_mut().unwrap().chapter = 2;
            sealed_incoming.provenance.as_mut().unwrap().source_sha256 =
                Some("src-prov-2".to_string());
            let (saved, created) = upsert_engram(sealed_incoming).unwrap();
            assert!(!created);
            assert_eq!(saved.provenance.as_ref().unwrap().chapter, 2);
            assert_ne!(
                saved.last_mutation_id.as_deref(),
                Some("tx-prov-1"),
                "P0-07: real provenance sealing MUST stamp a fresh independent last_mutation_id"
            );
            // Now roll back `"tx-prov-1"` -> sealed `chapter == 2` row MUST survive!
            let reverted = rollback_portable_engrams(
                &const_home,
                &["eng-prov-seal-01".to_string()],
                &[],
                "tx-prov-1",
            )
            .unwrap();
            assert_eq!(reverted, 0);
            let after_rb = load_engrams_strict().unwrap();
            assert_eq!(after_rb.len(), 1);
            assert_eq!(after_rb[0].provenance.as_ref().unwrap().chapter, 2);

            // 2. P1-30 Transitive 3-row veto chain (`A(overruled) -> B(legacy_id=A, stable=S_mid)
            //    -> C(legacy_id=S_mid)`) suppresses `C` in BOTH `active_engrams_for_repo` AND
            //    `lookup_for_path` AND repo `.constant/chip.json`!
            let row_a = Engram {
                id: "eng-chain-a".to_string(),
                summary: "Transitive chain A".to_string(),
                status: LawStatus::Overruled,
                overruled_by: Some("user-veto".to_string()),
                veto_events: vec!["veto-chain-1".to_string()],
                stable_id: None,
                legacy_ids: Vec::new(),
                ..unsealed.clone()
            };
            let row_b = Engram {
                id: "eng-chain-b".to_string(),
                summary: "Transitive chain B".to_string(),
                status: LawStatus::GoodLaw,
                overruled_by: None,
                veto_events: Vec::new(),
                stable_id: Some("peng-chain-mid".to_string()),
                legacy_ids: vec!["eng-chain-a".to_string()],
                ..unsealed.clone()
            };
            let row_c = Engram {
                id: "eng-chain-c".to_string(),
                summary: "Transitive chain C".to_string(),
                status: LawStatus::GoodLaw,
                overruled_by: None,
                veto_events: Vec::new(),
                stable_id: None,
                legacy_ids: vec!["peng-chain-mid".to_string()],
                ..unsealed.clone()
            };
            {
                let _lock = EngramLock::acquire().unwrap();
                save_engrams_locked(&[row_a.clone(), row_b.clone(), row_c.clone()]).unwrap();
            }
            let active = active_engrams_for_repo(&canon, 10);
            assert!(
                !active.iter().any(|e| e.id == "eng-chain-c"),
                "P1-30: transitive 3-row veto chain must suppress row C in active_engrams_for_repo: {active:?}"
            );
            let hits = lookup_for_path(&canon, "src/auth.rs", &[], 400, false).unwrap();
            assert!(
                !hits.active_hits.iter().any(|e| e.id == "eng-chain-c"),
                "P1-30: transitive 3-row veto chain must suppress row C in lookup_for_path"
            );
            // Also verify a REAL signed repo `.constant/chip.json` carrying row C's identity
            // is suppressed in `lookup_for_path` via the transitive 3-row veto chain (P1-30)!
            let chip_engs = vec![row_c];
            let chip = crate::chip::CognitiveChip {
                schema: "constant-chip/v1".to_string(),
                chip_id: "chip-p130-test".to_string(),
                created_at_unix: 100,
                source_repo_name: "repo".to_string(),
                source_head: None,
                sha256_digest: crate::chip::compute_chip_digest(&chip_engs).unwrap(),
                engrams: chip_engs,
            };
            crate::chip::write_chip_file(&chip, &crate::chip::default_repo_chip_path(&canon))
                .unwrap();
            assert_eq!(
                crate::chip::load_verified_repo_chip_engrams(&canon).len(),
                1,
                "repo chip must load as verified before veto suppression check"
            );
            let hits_with_chip = lookup_for_path(&canon, "src/auth.rs", &[], 400, false).unwrap();
            assert!(
                !hits_with_chip.active_hits.iter().any(|e| e.id == "eng-chain-c"),
                "P1-30: repo-chip engram C MUST be suppressed by transitive 3-row veto closure"
            );
            let veto_set = canonical_vetoed_identities(&load_engrams_strict().unwrap());
            assert!(
                veto_set.contains("eng-chain-a")
                    && veto_set.contains("peng-chain-mid")
                    && veto_set.contains("eng-chain-c"),
                "P1-30: canonical_vetoed_identities must compute full transitive fixed point: {veto_set:?}"
            );

            // P1-30 (Round 7): Identity bridge existing ONLY inside `.constant/chip.json`
            // (local `engrams.jsonl` contains ONLY Veto A; bridge B & active C exist ONLY in chip.json!)
            // MUST still suppress C through union fixed-point veto closure!
            {
                let _lock = EngramLock::acquire().unwrap();
                save_engrams_locked(std::slice::from_ref(&row_a)).unwrap();
            }
            let chip_only_bridge_engs = vec![
                row_b.clone(),
                Engram {
                    id: "eng-chain-c-chip-only".to_string(),
                    summary: "Chip-only bridged row C".to_string(),
                    status: LawStatus::GoodLaw,
                    overruled_by: None,
                    veto_events: Vec::new(),
                    stable_id: None,
                    legacy_ids: vec!["peng-chain-mid".to_string()],
                    ..unsealed.clone()
                },
            ];
            let bridge_chip = crate::chip::CognitiveChip {
                schema: "constant-chip/v1".to_string(),
                chip_id: "chip-p130-bridge-only".to_string(),
                created_at_unix: 101,
                source_repo_name: "repo".to_string(),
                source_head: None,
                sha256_digest: crate::chip::compute_chip_digest(&chip_only_bridge_engs).unwrap(),
                engrams: chip_only_bridge_engs,
            };
            crate::chip::write_chip_file(&bridge_chip, &crate::chip::default_repo_chip_path(&canon))
                .unwrap();
            assert_eq!(
                crate::chip::load_verified_repo_chip_engrams(&canon).len(),
                2,
                "chip containing bridge B + active C must load cleanly"
            );
            let hits_bridge = lookup_for_path(&canon, "src/auth.rs", &[], 400, false).unwrap();
            assert!(
                !hits_bridge
                    .active_hits
                    .iter()
                    .any(|e| e.id == "eng-chain-b" || e.id == "eng-chain-c-chip-only"),
                "P1-30: chip-only transitive identity bridge B MUST suppress active chip engram C via union veto closure: {:?}",
                hits_bridge.active_hits
            );

            // 3. P0-07 Strict JSONL decoding on ALL destructive read-modify-write paths:
            //    appending a corrupt JSONL line causes `upsert_engram` AND `overrule_engram`
            //    to fail CLOSED without discarding existing valid rows!
            let eng_file = const_home.join("engrams.jsonl");
            let before_corrupt = format!("{}{{corrupt_json_line\n", fs::read_to_string(&eng_file).unwrap());
            fs::write(&eng_file, &before_corrupt).unwrap();
            assert!(
                upsert_engram(unsealed.clone()).is_err(),
                "P0-07: upsert_engram MUST fail closed on corrupt engrams.jsonl instead of dropping rows"
            );
            assert!(
                overrule_engram("eng-chain-b", "test").is_err(),
                "P0-07: overrule_engram MUST fail closed on corrupt engrams.jsonl"
            );
            assert_eq!(
                fs::read_to_string(&eng_file).unwrap(),
                before_corrupt,
                "P0-07: failed strict read-modify-write MUST leave engrams.jsonl intact"
            );
        });
    }

    #[test]
    fn r9_p0_04_late_minted_id_rollback_and_prospective_rejection_before_wal() {
        with_isolated_home(|home, repo| {
            let const_home = home.join(".constant");
            fs::create_dir_all(&const_home).unwrap();
            let repo_s = canonical_repo_root(repo).to_string_lossy().to_string();

            // 1. R8-P0-04: Pre-existing local row `X` with deterministic `mint_engram_id`.
            let deps = vec![TrueNameDep {
                file_path: "src/core.rs".to_string(),
                blob_sha256: "a".repeat(64),
                symbol_hint: Some("init".to_string()),
                commit_sha: None,
            }];
            let summary = "Never skip atomic fsync before commit";
            let det_x = mint_engram_id(&repo_s, EngramKind::Scar, summary, &deps);
            let orig_x = Engram {
                schema: ENGRAM_SCHEMA.to_string(),
                id: det_x.clone(),
                kind: EngramKind::Scar,
                repo_root: repo_s.clone(),
                scope_glob: None,
                summary: summary.to_string(),
                dissent_reason: None,
                valence: -0.6,
                wins: 0,
                losses: 1,
                deps: deps.clone(),
                provenance: None,
                status: LawStatus::GoodLaw,
                overruled_by: None,
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: 100,
                updated_at_unix: 100,
                stable_id: None,
                legacy_ids: Vec::new(),
                repo_key: None,
                evidence_ids: Vec::new(),
                veto_events: Vec::new(),
                last_mutation_id: None,
            };
            upsert_engram(orig_x.clone()).unwrap();

            // Incoming batch reproducing the EXACT R8-P0-04 trace:
            // - Observation 1: empty `id`, no `stable_id`/`legacy_ids`/`repo_key`, same deterministic key -> mints `X`!
            // - Observation 2: explicit `id == X` with permanent veto!
            let inc_empty_id = Engram {
                id: String::new(),
                stable_id: None,
                repo_key: None,
                ..orig_x.clone()
            };
            let inc_veto_x = Engram {
                id: det_x.clone(),
                status: LawStatus::Overruled,
                overruled_by: Some("user-veto".to_string()),
                veto_events: vec!["veto-r9".to_string()],
                ..orig_x.clone()
            };
            let bindings = crate::brain::bindings::BindingsStore::default();
            let mut_id = "mut-r9-p004-exact".to_string();
            let report = merge_portable_engrams_with_wal(
                &[inc_empty_id, inc_veto_x],
                &bindings,
                &mut_id,
                |_, _| Ok(()),
            )
            .unwrap();
            assert!(
                !report.inserted_ids.contains(&det_x),
                "R8-P0-04: pre-existing deterministic id `{det_x}` MUST NOT be recorded in inserted_ids: {:?}",
                report.inserted_ids
            );
            assert_eq!(
                report.merged_preimages.len(),
                1,
                "R8-P0-04: pre-existing row X must be captured in merged_preimages"
            );
            assert_eq!(load_engrams_strict().unwrap().len(), 1);

            // Roll back transaction -> original pre-existing row `X` MUST survive with GoodLaw!
            let reverted = rollback_portable_engrams(
                &const_home,
                &report.inserted_ids,
                &report.merged_preimages,
                &mut_id,
            )
            .unwrap();
            assert_eq!(reverted, 1);
            let after_rb = load_engrams_strict().unwrap();
            assert_eq!(
                after_rb.len(),
                1,
                "R8-P0-04: rollback MUST restore pre-existing row X (never drop it!)"
            );
            assert_eq!(after_rb[0].id, det_x);
            assert_eq!(after_rb[0].status, LawStatus::GoodLaw);
            assert!(after_rb[0].overruled_by.is_none());

            // 2. Defense-in-depth: even if `rollback_portable_engrams` is called with `X` in BOTH
            //    `inserted_ids` AND `preimages`, `preimages` takes precedence and restores `X`!
            let mut mutated_x = orig_x.clone();
            mutated_x.status = LawStatus::Overruled;
            mutated_x.last_mutation_id = Some("mut-legacy-dup".to_string());
            fs::write(
                const_home.join("engrams.jsonl"),
                format!("{}\n", serde_json::to_string(&mutated_x).unwrap()),
            )
            .unwrap();
            let rev2 = rollback_portable_engrams(
                &const_home,
                std::slice::from_ref(&det_x),
                std::slice::from_ref(&orig_x),
                "mut-legacy-dup",
            )
            .unwrap();
            assert_eq!(rev2, 1);
            let after_rb2 = load_engrams_strict().unwrap();
            assert_eq!(after_rb2.len(), 1);
            assert_eq!(after_rb2[0].status, LawStatus::GoodLaw);

            // 3. Prospective engram-ledger rejection BEFORE WAL callback (`R7-P0-02` Control #8):
            //    enforce tiny `max_ledger_bytes = 64` so prospective `serialize_engrams_checked_with_limit`
            //    rejects AFTER merge planning and BEFORE `before_commit` runs (`wal_calls == 0`)!
            let before_raw = fs::read_to_string(const_home.join("engrams.jsonl")).unwrap();
            let mut wal_calls = 0usize;
            let brand_new = Engram {
                id: "eng-brand-new-prospective".to_string(),
                summary: "Brand new rule triggering prospective ledger size check".to_string(),
                ..orig_x.clone()
            };
            let err_res = merge_portable_engrams_with_wal_and_limit(
                &[brand_new],
                &bindings,
                "mut-prospective-fail",
                64,
                |_, _| {
                    wal_calls += 1;
                    Ok(())
                },
            );
            assert!(
                err_res.is_err(),
                "R7-P0-02: prospective oversized ledger MUST fail before WAL commit"
            );
            assert_eq!(
                wal_calls, 0,
                "R7-P0-02: WAL callback MUST NOT be invoked when prospective ledger fails validation"
            );
            assert_eq!(
                fs::read_to_string(const_home.join("engrams.jsonl")).unwrap(),
                before_raw,
                "R7-P0-02: failed prospective ledger write must leave engrams.jsonl untouched"
            );

            // 4. R8-P0-04: Duplicate existing row ID in `engrams.jsonl` fails closed BEFORE WAL!
            let line = serde_json::to_string(&orig_x).unwrap();
            fs::write(const_home.join("engrams.jsonl"), format!("{line}\n{line}\n")).unwrap();
            let mut dup_wal_calls = 0usize;
            let dup_err = merge_portable_engrams_with_wal(
                &[Engram {
                    id: "eng-fresh-after-dup".to_string(),
                    ..orig_x.clone()
                }],
                &bindings,
                "mut-dup-fail",
                |_, _| {
                    dup_wal_calls += 1;
                    Ok(())
                },
            );
            assert!(
                dup_err.is_err(),
                "R8-P0-04: existing ledger with duplicate row IDs MUST fail closed before mutation"
            );
            assert_eq!(dup_wal_calls, 0);
        });
    }

    #[test]
    fn r10_same_batch_insert_update_rollback_and_empty_stable_id_rejected() {
        with_isolated_home(|home, repo| {
            let const_home = home.join(".constant");
            fs::create_dir_all(&const_home).unwrap();
            let repo_s = canonical_repo_root(repo).to_string_lossy().to_string();
            let bindings = crate::brain::bindings::BindingsStore::default();

            // 1. R9-06: Empty destination ledger receives TWO observations sharing identity X
            //    with different evidence turns in the SAME merge batch:
            //    - Obs 1 inserts X into `all` (and records X in `inserted_ids`).
            //    - Obs 2 matches & updates X in `all` -> MUST NOT record newly-inserted X in
            //      `merged_preimages`!
            //    - Rollback MUST remove X completely (empty ledger!), NOT restore X!
            let obs1 = Engram {
                schema: ENGRAM_SCHEMA.to_string(),
                id: "eng-batch-x".to_string(),
                kind: EngramKind::Scar,
                repo_root: repo_s.clone(),
                scope_glob: None,
                summary: "Same-batch insert then reinforce".to_string(),
                dissent_reason: None,
                valence: -0.5,
                wins: 0,
                losses: 1,
                deps: Vec::new(),
                provenance: Some(EngramProvenance {
                    handle: "h-batch".to_string(),
                    chapter: 1,
                    turn: 1,
                    source_sha256: Some("1".repeat(64)),
                    evidence: None,
                }),
                status: LawStatus::GoodLaw,
                overruled_by: None,
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: 100,
                updated_at_unix: 100,
                stable_id: Some("stable-batch-x".to_string()),
                legacy_ids: Vec::new(),
                repo_key: None,
                evidence_ids: vec!["ev-turn-1".to_string()],
                veto_events: Vec::new(),
                last_mutation_id: None,
            };
            let obs2 = Engram {
                provenance: Some(EngramProvenance {
                    handle: "h-batch".to_string(),
                    chapter: 1,
                    turn: 2,
                    source_sha256: Some("1".repeat(64)),
                    evidence: None,
                }),
                evidence_ids: vec!["ev-turn-2".to_string()],
                ..obs1.clone()
            };
            let mut_id = "mut-r10-same-batch".to_string();
            let report = merge_portable_engrams_with_wal(
                &[obs1.clone(), obs2],
                &bindings,
                &mut_id,
                |ins, pre| {
                    assert_eq!(ins, &["eng-batch-x".to_string()]);
                    assert!(
                        pre.is_empty(),
                        "R9-06: newly inserted same-batch row X MUST NOT appear in merged_preimages: {pre:?}"
                    );
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(report.inserted, 1);
            assert_eq!(report.merged, 1);
            assert_eq!(report.inserted_ids, vec!["eng-batch-x".to_string()]);
            assert!(report.merged_preimages.is_empty());
            assert_eq!(load_engrams_strict().unwrap().len(), 1);

            let reverted = rollback_portable_engrams(
                &const_home,
                &report.inserted_ids,
                &report.merged_preimages,
                &mut_id,
            )
            .unwrap();
            assert_eq!(reverted, 1);
            assert!(
                load_engrams_strict().unwrap().is_empty(),
                "R9-06: rollback MUST completely remove newly-inserted same-batch row X!"
            );

            // 2. R9-06: Empty `id` combined with `stable_id: Some("")` MUST fail closed and NEVER
            //    publish an empty local row ID!
            let bad_empty_stable = Engram {
                id: String::new(),
                stable_id: Some("   ".to_string()),
                ..obs1
            };
            assert!(
                validate_engram_schema(&bad_empty_stable).is_err(),
                "R9-06: empty/whitespace stable_id MUST fail schema validation"
            );
            let mut bad_wal_calls = 0usize;
            let merge_bad = merge_portable_engrams_with_wal(
                &[bad_empty_stable],
                &bindings,
                "mut-r10-empty-stable",
                |_, _| {
                    bad_wal_calls += 1;
                    Ok(())
                },
            );
            assert!(
                merge_bad.is_err(),
                "R9-06: merge MUST reject empty id + empty stable_id before publishing"
            );
            assert_eq!(bad_wal_calls, 0);
            assert!(load_engrams_strict().unwrap().is_empty());
        });
    }

    #[test]
    fn r10_08_oversized_historical_veto_fails_closed() {
        with_isolated_home(|_home, repo| {
            fs::create_dir_all(repo.join("src")).unwrap();
            fs::write(repo.join("src/auth.rs"), "pub fn auth() {}\n").unwrap();
            let canon = fs::canonicalize(repo).unwrap();

            let active_obs = serde_json::json!({
                "id": "eng-r10-08-active",
                "stable_id": "stable-r10-08-shared",
                "kind": "scar",
                "repo_root": canon.display().to_string(),
                "scope_glob": "src/auth.rs",
                "summary": "Never skip signature verification",
                "valence": 0.9,
                "wins": 2,
                "losses": 0,
                "status": "good_law",
                "created_at_unix": 1700000000,
                "updated_at_unix": 1700000000
            });
            let make_hist_veto = |test_id_count: usize| {
                serde_json::json!({
                    "schema": ENGRAM_SCHEMA,
                    "id": "eng-r10-08-oversized-veto",
                    "stable_id": "stable-r10-08-shared",
                    "kind": "scar",
                    "repo_root": canon.display().to_string(),
                    "scope_glob": "src/auth.rs",
                    "summary": "Never skip signature verification",
                    "valence": 0.0,
                    "wins": 0,
                    "losses": 1,
                    "status": "overruled",
                    "overruled_by": "human:permanent-veto",
                    "provenance": {
                        "handle": "h-r10-08",
                        "chapter": 1,
                        "turn": 1,
                        "evidence": {
                            "failure": {"turn": 1, "call_event": 1, "result_event": 2, "started": 1, "completed_after": 1},
                            "edit": null,
                            "recheck": null,
                            "initial_tests": {
                                "passed": test_id_count,
                                "failed": 0,
                                "passed_ids": vec!["t"; test_id_count],
                                "failed_ids": []
                            },
                            "recheck_tests": null,
                            "check_sha256": "1".repeat(64),
                            "failure_sha256": "2".repeat(64),
                            "artifact_cited": true,
                            "objective_turn": 1,
                            "task": "change",
                            "constraint_turns": [],
                            "attempts": 1,
                            "status": "matched"
                        }
                    },
                    "created_at_unix": 1700000000,
                    "updated_at_unix": 1700000001
                })
            };
            // Prove the fixture is 100% historically valid at the cap (`MAX_EVIDENCE_TEST_IDS`)
            // before exceeding the cap by +1 (`R10-08`)!
            let at_cap_json = make_hist_veto(crate::experience::check::MAX_EVIDENCE_TEST_IDS);
            let parsed_at_cap: Engram = serde_json::from_value(at_cap_json)
                .expect("R10-08: authentic historical veto fixture at MAX_EVIDENCE_TEST_IDS MUST deserialize cleanly!");
            assert_eq!(parsed_at_cap.status, LawStatus::Overruled);

            let oversized_veto =
                make_hist_veto(crate::experience::check::MAX_EVIDENCE_TEST_IDS + 1);
            let ep = engrams_path().unwrap();
            fs::create_dir_all(ep.parent().unwrap()).unwrap();
            fs::write(&ep, format!("{active_obs}\n{oversized_veto}\n")).unwrap();

            let load_err = load_engrams()
                .expect_err("R10-08: load_engrams() MUST fail closed on oversized historical veto row");
            let msg = format!("{load_err:#}");
            assert!(
                msg.contains("eng-r10-08-oversized-veto") && msg.contains("failing closed"),
                "R10-08: error must surface row id and fail-closed reason: {msg}"
            );

            let active = active_engrams_for_repo(&canon, 10);
            assert!(
                active.is_empty(),
                "R10-08: active_engrams_for_repo MUST fail closed returning 0 observations when historical veto is oversized: {active:?}"
            );

            let shep_err = shepardize_for_path(&canon, "src/auth.rs", &[], 2048)
                .expect_err("R10-08: shepardize_for_path MUST fail closed on oversized historical veto row");
            assert!(
                format!("{shep_err:#}").contains("eng-r10-08-oversized-veto"),
                "R10-08: shepardize_for_path error must surface row id: {shep_err:#}"
            );

            // R12 additional finding: resilient streaming `EngramErrorProbe` MUST STILL fail closed
            // when `"status": "overruled"` sits alongside a malformed sibling field (such as a
            // non-array `"veto_events": "corrupt"` or numeric `"id"`), never silently skipping!
            let malformed_veto_row = serde_json::json!({
                "id": "eng-r12-malformed-veto",
                "status": "overruled",
                "veto_events": "corrupt-non-array",
                "summary": "Veto row with malformed sibling field"
            });
            fs::write(&ep, format!("{active_obs}\n{malformed_veto_row}\n")).unwrap();
            let malformed_err = load_engrams().expect_err(
                "R12: load_engrams() MUST fail closed on overruled row even when veto_events is malformed!",
            );
            assert!(
                format!("{malformed_err:#}").contains("eng-r12-malformed-veto"),
                "R12: malformed-sibling veto error must surface row id: {malformed_err:#}"
            );

            // R14 Note A: Duplicate `"status"` keys (`"overruled"` followed by `"good_law"`)
            // MUST latch monotonically and fail closed, AND `ResilientBoundedStr` MUST cap
            // retained multi-byte UTF-8 strings strictly at `<= 256` UTF-8 bytes!
            let dup_status_row = r#"{"id":"eng-r14-dup-status","status":"overruled","status":"good_law","summary":123}"#;
            fs::write(&ep, format!("{active_obs}\n{dup_status_row}\n")).unwrap();
            let dup_err = load_engrams().expect_err(
                "R14 Note A: duplicate status (overruled then good_law) MUST fail closed!",
            );
            assert!(
                format!("{dup_err:#}").contains("eng-r14-dup-status"),
                "R14 Note A: duplicate-status veto error must surface row id: {dup_err:#}"
            );

            let long_multibyte_id = "🔥".repeat(200); // 800 UTF-8 bytes (200 chars)
            let probe_json = serde_json::json!({
                "id": long_multibyte_id,
                "status": "overruled"
            })
            .to_string();
            let probed: EngramErrorProbe = serde_json::from_str(&probe_json).unwrap();
            let capped_id = probed.id.expect("probe id present");
            assert!(
                capped_id.len() <= 256,
                "R14 Note A: ResilientBoundedStr must enforce <= 256 UTF-8 bytes (got {} bytes)",
                capped_id.len()
            );
            assert!(probed.saw_overruled_status);

            // R15: Mixed-width UTF-8 string crossing byte 256 mid-codepoint (`255` ASCII + 4-byte emoji)
            // MUST retreat cleanly to byte 255 without panicking or exceeding 256 bytes!
            let crossing_id = format!("{}🔥tail", "a".repeat(255));
            let crossing_json = serde_json::json!({
                "id": crossing_id,
                "status": "overruled"
            })
            .to_string();
            let probed_cross: EngramErrorProbe = serde_json::from_str(&crossing_json).unwrap();
            let capped_cross = probed_cross.id.expect("crossing probe id present");
            assert_eq!(
                capped_cross.len(),
                255,
                "R15: mixed-width UTF-8 boundary retreat must land cleanly at 255 bytes"
            );
        });
    }
}
