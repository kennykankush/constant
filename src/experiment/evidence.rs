use crate::ask::TargetOutcome;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Observation {
    pub target: String,
    pub model: Option<String>,
    pub status: &'static str,
    pub tokens: Option<u64>,
    pub exit_code: Option<i32>,
    pub protected_digest: Option<String>,
    pub elapsed_ms: u128,
}

impl Observation {
    pub fn from_target(result: &TargetOutcome, command: Option<&str>, protected: bool) -> Self {
        let status = match &result.verify {
            _ if !result.ok => "runtime_failed",
            None => "unverified",
            Some(v) if v.tampered => "tampered",
            Some(v) if v.timed_out => "timeout",
            Some(v)
                if command.is_none()
                    || v.command == "(tamper-guard)"
                    || v.exit_code.is_none()
                    || matches!(v.exit_code, Some(126 | 127))
                    || (protected && v.protected_digest.is_empty()) =>
            {
                "unverified"
            }
            Some(v) if v.passed && v.exit_code == Some(0) => "passed",
            Some(_) => "failed",
        };
        Self {
            target: result.to.clone(),
            model: result.model.clone(),
            status,
            exit_code: result.verify.as_ref().and_then(|v| v.exit_code),
            protected_digest: result
                .verify
                .as_ref()
                .filter(|v| !v.protected_digest.is_empty())
                .map(|v| v.protected_digest.clone()),
            tokens: result
                .usage
                .as_ref()
                .map(|u| u.total_tokens())
                .filter(|&n| n > 0),
            elapsed_ms: result.elapsed_ms,
        }
    }

    pub fn passed(&self) -> bool {
        self.status == "passed"
    }
    pub fn tampered(&self) -> bool {
        self.status == "tampered"
    }
    pub fn scored(&self) -> bool {
        matches!(self.status, "passed" | "failed" | "tampered")
    }
}

/// Created from a single scheduling block, never by zipping aggregate counts.
#[derive(Debug, Serialize)]
pub(crate) struct Pair {
    pub case_sha256: String,
    pub trial: usize,
    pub stratum: String,
    pub control: Observation,
    pub treatment: Observation,
}

impl Pair {
    pub fn complete(&self) -> bool {
        self.control.target == self.treatment.target
            && self.control.model == self.treatment.model
            && self.control.protected_digest == self.treatment.protected_digest
            && self.control.scored()
            && !self.control.tampered()
            && self.treatment.scored()
    }
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct Summary {
    pub matched: usize,
    pub invalid: usize,
    pub wins: usize,
    pub losses: usize,
    pub ties: usize,
    pub improved_cases: usize,
    pub regressed_cases: usize,
    pub tied_cases: usize,
    pub discordant_repeats: usize,
    pub sign_test_p: Option<f64>,
    pub pass_delta_pp: Option<f64>,
}

impl Summary {
    pub fn from_pairs(pairs: &[Pair]) -> Self {
        Self::collect(pairs.iter())
    }

    pub fn by_target(pairs: &[Pair]) -> BTreeMap<&str, Self> {
        let mut groups = BTreeMap::<&str, Vec<&Pair>>::new();
        for pair in pairs {
            groups.entry(&pair.control.target).or_default().push(pair);
        }
        groups
            .into_iter()
            .map(|(k, v)| (k, Self::collect(v)))
            .collect()
    }

    fn collect<'a>(pairs: impl IntoIterator<Item = &'a Pair>) -> Self {
        let mut summary = Self::default();
        let mut cases = BTreeMap::<&str, i64>::new();
        let mut first = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        for p in pairs {
            let cell = (&p.case_sha256, &p.stratum, &p.control.target);
            if !p.complete() || !seen.insert((cell, p.trial)) {
                summary.invalid += 1;
                continue;
            }
            let outcomes = (p.control.passed(), p.treatment.passed());
            if *first.entry(cell).or_insert(outcomes) != outcomes {
                summary.discordant_repeats += 1;
            }
            summary.matched += 1;
            let vote = cases.entry(&p.case_sha256).or_default();
            match outcomes {
                (false, true) => {
                    summary.wins += 1;
                    *vote += 1;
                }
                (true, false) => {
                    summary.losses += 1;
                    *vote -= 1;
                }
                _ => summary.ties += 1,
            }
        }
        for vote in cases.values() {
            match vote.cmp(&0) {
                std::cmp::Ordering::Greater => summary.improved_cases += 1,
                std::cmp::Ordering::Less => summary.regressed_cases += 1,
                _ => summary.tied_cases += 1,
            }
        }
        if summary.invalid == 0 && summary.matched > 0 {
            summary.pass_delta_pp = Some(
                (summary.wins as f64 - summary.losses as f64) * 100.0 / summary.matched as f64,
            );
            summary.sign_test_p = Some(sign_test(summary.improved_cases, summary.regressed_cases));
        }
        summary
    }
}

// Two-sided exact binomial sign test, one vote per distinct case. Repeated
// runs, render modes and targets do not multiply the independent sample size.
// Assumes independent cases and equiprobable signs under the null.
fn sign_test(wins: usize, losses: usize) -> f64 {
    let n = wins + losses;
    let mut log_p = -(n as f64) * std::f64::consts::LN_2;
    let mut tail = log_p.exp();
    for k in 1..=wins.min(losses) {
        log_p += ((n - k + 1) as f64 / k as f64).ln();
        tail += log_p.exp();
    }
    (2.0 * tail).min(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_case_is_one_vote_even_after_repeating() {
        let obs = |status| Observation {
            target: "local".into(),
            model: None,
            status,
            tokens: None,
            exit_code: None,
            protected_digest: None,
            elapsed_ms: 1,
        };
        let mut data: Vec<_> = (1..=12)
            .map(|trial| Pair {
                case_sha256: "one".into(),
                trial,
                stratum: "triage".into(),
                control: obs("failed"),
                treatment: obs("passed"),
            })
            .collect();
        let s = Summary::from_pairs(&data);
        assert_eq!(
            (s.wins, s.improved_cases, s.sign_test_p),
            (12, 1, Some(1.0))
        );
        data[2].control.status = "unverified";
        assert_eq!(Summary::from_pairs(&data).sign_test_p, None);
        data[2].control.status = "passed";
        assert_eq!(Summary::from_pairs(&data).discordant_repeats, 1);
        data[4].trial = 1;
        assert_eq!(Summary::from_pairs(&data).invalid, 1);
        assert!((sign_test(6, 0) - 0.03125).abs() < 1e-8);
        assert!((sign_test(1, 5) - 0.21875).abs() < 1e-8);
    }
}
