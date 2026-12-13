//! Common controls for replay and Dream. No persistent state, model calls
//! or implicit source refresh. The callers own all dispatch and writes.
pub(crate) mod case;
mod evidence;
mod scheduler;

pub(crate) use case::{FrozenCase, TurnSelection};
pub(crate) use evidence::{Observation, Pair, Summary};
pub(crate) use scheduler::Schedule;
