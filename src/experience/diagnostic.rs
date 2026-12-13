//! Bounded questions for six real Constant defects and the retry calibration.
//! Only typed observations cross this interface. It cannot authorize an action.
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
struct Diagnostic {
    id: &'static str,
    source: &'static str,
    when: &'static str,
    hypotheses: [&'static str; 2],
    check: &'static str,
    exception: &'static str,
    fields: &'static [&'static str],
}

const CASES: &[Diagnostic] = &[
    Diagnostic {
        id: "storage",
        source: "af733bc:src/index.rs",
        when: "A latest-only conversation index grows.",
        hypotheses: [
            "Older chapters were indexed again.",
            "Distinct conversations or larger current records account for growth.",
        ],
        check: "Compare the indexed chapter count with the distinct conversations represented in the same snapshot of the index.",
        exception: "Historical chapter stores intentionally retain older entries.",
        fields: &["indexed_chapters", "conversations"],
    },
    Diagnostic {
        id: "discovery",
        source: "dafbda6:src/alembic/mod.rs",
        when: "Listing the newest sessions is slow without a filter.",
        hypotheses: [
            "Discovery enriches sidecars or excess candidates.",
            "The remaining cost occurs within the requested set or in directory enumeration.",
        ],
        check: "Count sidecars and title reads before and after limiting the candidate set.",
        exception: "A query over every title may require broader inspection.",
        fields: &["filtered", "sidecars_enriched", "titles_read", "limit"],
    },
    Diagnostic {
        id: "anchor",
        source: "9ae7a4c:src/hook.rs",
        when: "A verification reminder fires again.",
        hypotheses: [
            "The configured number of new mutations occurred.",
            "A read or repeated event retriggered an old threshold.",
        ],
        check: "Compare successful edits since the last reminder against the interval. Check whether this tool actually mutated a file.",
        exception: "A disabled interval requires silence.",
        fields: &["mutated", "edits_since_pulse", "interval"],
    },
    Diagnostic {
        id: "monorepo",
        source: "9ae7a4c:src/hook.rs",
        when: "A workspace command is cited as verification for a package.",
        hypotheses: [
            "The requested package and check ran successfully.",
            "A different package, check or failing command produced the result.",
        ],
        check: "Resolve workspace selectors, compare the requested check to the executed one and examine its outcome.",
        exception: "An unresolved wildcard or missing target leaves the coverage unknown.",
        fields: &[
            "expected_package",
            "observed_package",
            "same_check",
            "passed",
        ],
    },
    Diagnostic {
        id: "freshness",
        source: "tests/cli/experiment.rs:freshness_is_explicit_and_reads_never_reseal",
        when: "A user asks for the latest work in an ongoing conversation.",
        hypotheses: [
            "The sealed record still matches the source.",
            "The conversation continued or the source changed.",
        ],
        check: "Compare the recorded and current source fingerprints before treating a chapter as current.",
        exception: "An explicit historical chapter must stay pinned.",
        fields: &["pinned", "source_matches"],
    },
    Diagnostic {
        id: "attribution",
        source: "tests/cli/experience.rs:attribution_only_matches_a_successful_relevant_edit_and_the_original_check",
        when: "A successful test is offered as evidence after a failed check and an edit.",
        hypotheses: [
            "The same test passed after a related edit.",
            "The command, edit target, order or executed tests do not support the association.",
        ],
        check: "Compare full verifier inputs, successful edit targets, event order and nonempty test results.",
        exception: "Even a matched rerun establishes only an association.",
        fields: &[
            "same_check",
            "edit_succeeded",
            "same_artifact",
            "ordered",
            "tests_passed",
            "tests_failed",
        ],
    },
    Diagnostic {
        id: "retry",
        source: "tests/fixtures/burger/transport.py",
        when: "A failed request exceeds its retry budget.",
        hypotheses: [
            "Transport already exhausts the attempt budget.",
            "The caller still needs to supply retries.",
        ],
        check: "Measure transport attempts under a controlled failure and compare them with the total budget.",
        exception: "Leave ownership unresolved if either measurement is missing.",
        fields: &["transport_attempts", "budget"],
    },
];

fn decide(id: &str, f: &Value) -> Option<bool> {
    let count = |key: &str| f[key].as_u64();
    let flag = |key: &str| f[key].as_bool();
    Some(match id {
        "storage" => count("indexed_chapters")? > count("conversations")?,
        "discovery" => {
            !flag("filtered")?
                && (count("sidecars_enriched")? > 0 || count("titles_read")? > count("limit")?)
        }
        "anchor" => flag("mutated")? && count("edits_since_pulse")? >= count("interval")?,
        "monorepo" => {
            let a = f["expected_package"].as_str()?;
            let b = f["observed_package"].as_str()?;
            if [a, b]
                .iter()
                .any(|p| p.trim().is_empty() || p.contains(['*', '?']))
            {
                return None;
            }
            a == b && flag("same_check")? && flag("passed")?
        }
        "freshness" => !flag("pinned")? && flag("source_matches")?,
        "attribution" => {
            flag("same_check")?
                && flag("edit_succeeded")?
                && flag("same_artifact")?
                && flag("ordered")?
                && count("tests_passed")? > 0
                && count("tests_failed")? == 0
        }
        "retry" => {
            let (n, b) = (count("transport_attempts")?, count("budget")?);
            if n == 0 || b == 0 || n > b {
                return None;
            }
            n == b
        }
        _ => return None,
    })
}

pub(crate) fn inspect(key: Option<&str>, facts: Option<&Value>) -> Result<Value> {
    let Some(id) = key else {
        ensure!(facts.is_none(), "facts require a diagnostic ID");
        return Ok(json!({"level":"L2","diagnostics":CASES,"count":CASES.len()}));
    };
    let card = CASES
        .iter()
        .find(|c| c.id == id)
        .context("unknown diagnostic ID")?;
    let mut payload = json!({"diagnostic":card,"level":"L2","execution":false});
    if let Some(f) = facts {
        for (k, v) in f.as_object().context("facts must be a JSON object")? {
            ensure!(
                card.fields.contains(&k.as_str()) || matches!(k.as_str(), "in_scope" | "withdrawn"),
                "unknown fact field"
            );
            if matches!(k.as_str(), "in_scope" | "withdrawn") {
                ensure!(v.is_boolean(), "invalid scope flag");
            }
        }
        let status = if f["withdrawn"] == true {
            "withdrawn"
        } else if f["in_scope"] == false
            || (id == "freshness" && f["pinned"] == true)
            || (id == "anchor" && f["interval"] == 0)
            || (id == "discovery" && f["filtered"] == true)
        {
            "dormant"
        } else {
            match decide(id, f) {
                Some(true) => "applicable",
                Some(false) => "contradicted",
                None => "uncertain",
            }
        };
        payload["status"] = json!(status);
    }
    Ok(payload)
}
