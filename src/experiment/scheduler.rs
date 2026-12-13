use crate::alembic::sha256;
use anyhow::{Result, ensure};

/// One block fixes case and repetition, then runs every arm on every
/// target. Randomize arm order within each block and record the seed.
pub(crate) struct Schedule {
    pub seed: String,
    pub runs: usize,
    pub trials: usize,
    arms: usize,
}

impl Schedule {
    pub fn new(cases: usize, targets: usize, trials: usize, arms: usize) -> Result<Self> {
        ensure!(
            cases > 0 && targets > 0 && arms > 0 && (1..=20).contains(&trials),
            "expected a nonempty experiment and 1–20 trials"
        );
        let runs = cases
            .checked_mul(targets)
            .and_then(|n| n.checked_mul(trials))
            .and_then(|n| n.checked_mul(arms))
            .ok_or_else(|| anyhow::anyhow!("experiment size overflow"))?;
        Ok(Self {
            seed: uuid::Uuid::new_v4().to_string(),
            runs,
            trials,
            arms,
        })
    }

    pub fn order(&self, case: usize, trial: usize) -> Vec<usize> {
        let mut arms: Vec<_> = (0..self.arms).collect();
        arms.sort_by_cached_key(|arm| sha256::hex(&format!("{}:{case}:{trial}:{arm}", self.seed)));
        arms
    }
}
