//! Shared CLI/MCP discovery. Page the scoped inventory, not a truncated
//! list of hits. Cursors contain a sort key and counters, never body text.
use super::{SessionSummary, formats::rollout, inventory, redact_text, render, scout_body, sha256};
use crate::{runtime::Runtime, trail};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;
use std::time::{Duration, Instant, UNIX_EPOCH};

#[derive(Default, Serialize)]
pub(super) struct Inventory {
    pub plain: usize,
    pub zstd: usize,
    pub archived: usize,
    pub unsupported: usize,
    pub unreadable_headers: usize,
    pub missing_cwd: usize,
    pub duplicates: usize,
    pub walk_errors: usize,
}

pub(crate) struct Request<'a> {
    pub runtimes: &'a [Runtime],
    pub cwd: Option<&'a Path>,
    pub query: Option<&'a str>,
    pub contains: Option<&'a str>,
    pub titles: bool,
    pub include_archived: bool,
    pub cursor: Option<&'a str>,
    pub limit: usize,
    pub scan_limit: usize,
    pub budget_ms: u64,
    pub max_chars: usize,
}

type SortKey = (std::cmp::Reverse<u128>, String);

fn sort_key(s: &SessionSummary) -> SortKey {
    let time = s
        .mtime
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut identity = sha256::Sha256Hasher::new();
    identity.update(format!("{}\0{}\0", s.runtime, s.id).as_bytes());
    identity.update(s.path.as_os_str().as_encoded_bytes());
    let key = identity.finalize();
    (std::cmp::Reverse(time), key[..24].to_owned())
}

// Active threads often swap positions while an agent is reading older
// history. Only membership on each side of the cursor matters. A new,
// removed, renamed or crossing source invalidates the coverage claim even
// if the number of files on each side happens to remain the same.
fn inventory_fingerprint(
    stats: &Inventory,
    candidates: &[(SortKey, SessionSummary)],
    boundary: usize,
) -> Result<String> {
    let mut digest = sha256::Sha256Hasher::new();
    digest.update(&serde_json::to_vec(stats)?);
    let (visited, pending) = candidates.split_at(boundary);
    for group in [visited, pending] {
        digest.update(&(group.len() as u64).to_le_bytes());
        let mut identities = group
            .iter()
            .map(|((_, id), _)| id.as_str())
            .collect::<Vec<_>>();
        identities.sort_unstable();
        for id in identities {
            digest.update(id.as_bytes());
        }
    }
    Ok(digest.finalize()[..24].to_owned())
}

#[derive(Default)]
struct Progress {
    after: Option<SortKey>,
    inventory: Option<String>,
    examined: usize,
    matches: usize,
    errors: usize,
}

impl Progress {
    fn decode(raw: Option<&str>, scope: &str) -> Result<Self> {
        let Some(raw) = raw else {
            return Ok(Self::default());
        };
        let mut parts = raw.split('.');
        let mut read = || parts.next().context("invalid discovery cursor");
        ensure!(
            read()? == "v1" && read()? == scope,
            "invalid cursor or changed search filters; restart discovery"
        );
        let time = read()?.parse::<u128>().context("invalid cursor time")?;
        let key = read()?;
        ensure!(
            key.len() == 24 && key.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid cursor key"
        );
        let inventory = read()?;
        ensure!(
            inventory == "changed"
                || (inventory.len() == 24 && inventory.bytes().all(|b| b.is_ascii_hexdigit())),
            "invalid cursor inventory"
        );
        let examined = read()?.parse::<usize>()?;
        let matches = read()?.parse::<usize>()?;
        let errors = read()?.parse::<usize>()?;
        ensure!(
            parts.next().is_none() && matches.saturating_add(errors) <= examined,
            "invalid cursor counters"
        );
        Ok(Self {
            after: Some((std::cmp::Reverse(time), key.to_string())),
            inventory: Some(inventory.to_owned()),
            examined,
            matches,
            errors,
        })
    }

    fn encode(&self, scope: &str) -> Option<String> {
        let (std::cmp::Reverse(time), key) = self.after.as_ref()?;
        Some(format!(
            "v1.{scope}.{time}.{key}.{}.{}.{}.{}",
            self.inventory.as_deref()?,
            self.examined,
            self.matches,
            self.errors
        ))
    }
}

fn enrich(s: &mut SessionSummary, titles: bool) {
    match s.runtime {
        "claude" => {
            let fast = super::claude_fast_meta(&s.path);
            s.cwd = fast.cwd;
            s.title = fast.title;
            if titles {
                s.has_conversation = Some(
                    fast.has_conversation
                        || super::has_conversation(&s.path, super::SessionFormat::Claude),
                );
            }
        }
        "codex" if titles => {
            let (has, title) = super::formats::codex::preview(&s.path);
            s.has_conversation = has;
            s.title = s.title.take().or(title);
        }
        "gemini" | "antigravity" if titles => {
            let rt = if s.runtime == "gemini" {
                Runtime::Gemini
            } else {
                Runtime::Antigravity
            };
            let has = super::has_conversation(&s.path, super::session_format(rt));
            s.has_conversation = Some(has);
            if has && s.title.is_none() {
                s.title = super::root_name(&s.path, rt);
            }
        }
        _ => {}
    }
}

impl Request<'_> {
    pub fn run(&self) -> Result<Value> {
        let labels = self
            .runtimes
            .iter()
            .map(|rt| rt.label())
            .collect::<Vec<_>>();
        let scope = sha256::hex_bytes(&serde_json::to_vec(&(
            &labels,
            self.cwd,
            self.query,
            self.contains,
            self.titles,
            self.include_archived,
        ))?);
        let scope = &scope[..24];
        let mut progress = Progress::decode(self.cursor, scope)?;
        let branches = self.contains.map(render::parse_search_query);
        if let Some(branches) = &branches {
            ensure!(
                !branches.is_empty() && branches.iter().flatten().all(|s| s.len() <= 4096),
                "use nonempty search terms of at most 4096 bytes"
            );
        }

        let mut stats = Inventory::default();
        let mut sessions = Vec::new();
        for rt in self.runtimes {
            // Titles and expensive enrichments are deferred until the row is
            // visited unless the user actually filters on metadata.
            let filter = self.query.is_some();
            let (rows, _) = inventory(
                *rt,
                self.cwd,
                self.titles && filter,
                filter,
                None,
                self.include_archived,
                &mut stats,
            );
            sessions.extend(rows);
        }
        let naming = trail::naming_index();
        let mut counts = std::collections::HashMap::new();
        for s in &sessions {
            if s.runtime == "codex" {
                let count = counts.entry(s.id.clone()).or_insert(0usize);
                stats.duplicates += usize::from(*count > 0);
                *count += 1;
            }
        }
        let in_scope = sessions.len();
        if let Some(q) = self.query {
            sessions.retain(|s| {
                s.id.to_lowercase().contains(q)
                    || s.title
                        .as_deref()
                        .is_some_and(|v| v.to_lowercase().contains(q))
                    || s.cwd
                        .as_deref()
                        .is_some_and(|v| v.to_lowercase().contains(q))
                    || naming.get(&s.id).is_some_and(|(name, handle, _)| {
                        name.to_lowercase().contains(q) || handle.to_lowercase().contains(q)
                    })
            });
        }
        let eligible = sessions.len();
        let mut candidates = sessions
            .into_iter()
            .map(|s| (sort_key(&s), s))
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let skip = progress
            .after
            .as_ref()
            .map_or(0, |anchor| candidates.partition_point(|(k, _)| k <= anchor));
        let changed = skip != progress.examined
            || match &progress.inventory {
                Some(previous) => previous != &inventory_fingerprint(&stats, &candidates, skip)?,
                None => false,
            };
        let start = Instant::now();
        let mut examined = 0;
        let mut rows = Vec::new();
        let mut chars = 0;
        let mut stop = "exhausted";
        let mut page_errors = 0;
        for (key, s) in candidates.iter_mut().skip(skip) {
            if rows.len() >= self.limit {
                stop = "result_limit";
                break;
            }
            if branches.is_some() {
                if examined >= self.scan_limit {
                    stop = "scan_limit";
                    break;
                }
                // Yield between files. Always make progress even if a single
                // large file consumes this page's entire time allowance.
                if examined > 0 && start.elapsed() >= Duration::from_millis(self.budget_ms) {
                    stop = "time_limit";
                    break;
                }
            }
            if self.query.is_none() {
                enrich(s, self.titles);
            }
            let (matched, terms) = if let Some(branches) = &branches {
                match scout_body(s, branches) {
                    Ok(hit) => (hit.is_some(), hit),
                    Err(_) => {
                        page_errors += 1;
                        (false, None)
                    }
                }
            } else {
                (true, None)
            };
            if matched {
                let info = naming.get(&s.id);
                let mut row = json!({
                    "runtime": s.runtime,
                    "id": s.id,
                    "path": s.path.display().to_string(),
                    "cwd": s.cwd,
                    "mtime": s.mtime.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                    "has_conversation": s.has_conversation,
                    "title": s.title.as_deref().map(|v| redact_text(v).0),
                    "name": info.map(|(n, _, _)| redact_text(n).0),
                    "handle": info.map(|(_, h, _)| h),
                });
                if s.runtime == "codex" {
                    if counts.get(&s.id).is_some_and(|&n| n > 1) {
                        row["duplicate_id"] = json!(true);
                    }
                    row["format"] = json!(if rollout::compressed(&s.path) {
                        "jsonl.zst"
                    } else {
                        "jsonl"
                    });
                    row["archived"] = json!(
                        s.path
                            .components()
                            .any(|c| c.as_os_str() == "archived_sessions")
                    );
                }
                if let Some(terms) = terms {
                    row["matched_terms"] =
                        json!(terms.iter().map(|t| redact_text(t).0).collect::<Vec<_>>());
                }
                if self.max_chars > 0 {
                    let pretty = serde_json::to_string_pretty(&row)?;
                    chars += pretty.chars().count() + pretty.lines().count() * 4 + 2;
                    // Reserve room for the pretty-printed coverage and cursor.
                    // The MCP server checks the exact final length as well.
                    const ENVELOPE_CHARS: usize = 1350;
                    if !rows.is_empty() && chars + ENVELOPE_CHARS > self.max_chars {
                        // Resume before this hit. MCP's generic reply clipping
                        // must never silently consume an undisplayed session.
                        stop = "response_budget";
                        break;
                    }
                }
                rows.push(row);
            }
            progress.after = Some(key.clone());
            examined += 1;
        }
        let remaining = eligible - skip - examined;
        let more = remaining > 0;
        if more {
            progress.inventory = Some(if changed {
                "changed".to_owned()
            } else {
                inventory_fingerprint(&stats, &candidates, skip + examined)?
            });
        }
        progress.examined = progress.examined.saturating_add(examined);
        progress.matches = progress.matches.saturating_add(rows.len());
        progress.errors = progress.errors.saturating_add(page_errors);
        let inaccessible = stats
            .unreadable_headers
            .saturating_add(stats.unsupported)
            .saturating_add(progress.errors);
        let complete = !more
            && !changed
            && inaccessible == 0
            && stats.missing_cwd == 0
            && stats.walk_errors == 0;
        let mut response = json!({
            "sessions": rows,
            "shown": rows.len(),
            "total": if branches.is_some() { progress.matches } else { eligible },
            "scanned": if branches.is_some() { examined } else { 0 },
            "budget_hit": matches!(stop, "scan_limit" | "time_limit" | "response_budget"),
            "next_cursor": if more { progress.encode(scope) } else { None },
            "coverage": {
                "runtimes": labels,
                "include_archived": self.include_archived,
                "inventory": stats,
                "codex_files": stats.plain + stats.zstd + stats.unsupported,
                "unique_codex_ids": counts.len(),
                "inaccessible": inaccessible,
                "in_scope": in_scope,
                "eligible": eligible,
                "examined": examined,
                "examined_total": progress.examined,
                "matches_total": progress.matches,
                "read_errors": page_errors,
                "read_errors_total": progress.errors,
                "remaining": remaining,
                "inventory_changed": changed,
                "inspection": if branches.is_some() { "native_body" } else { "metadata_only" },
                "stop_reason": stop,
                "complete": complete,
            }
        });
        response["next_step"] = json!(if more {
            "Resume with next_cursor as cursor and the same filters. Results so far are partial."
        } else if changed {
            "Inventory changed between pages. Restart discovery to check coverage against the current inventory."
        } else if !complete {
            "Incomplete coverage. Inspect inventory and read errors before inferring absence."
        } else if branches.is_none() {
            "Metadata only. Use contains to search unrecorded session bodies, including tool output."
        } else if progress.matches == 0 {
            "No match for these filters in the inspected sources. Check the directory, runtime, archive scope and phrasing."
        } else {
            "Record the matching path (especially for duplicate IDs), then search or recall with tools to include tool output."
        });
        Ok(response)
    }
}
