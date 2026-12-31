//! Judges a candidate's times against the preceding release's, from runs made
//! in turn on one machine.
//!
//! Each round is one vote: did the candidate take over 25% longer than the
//! preceding release did in the same round? A busy machine holds up either
//! program, so its votes tend to cancel out, while a slow program's add up.
//! Rounds go on until one answer is well ahead. Noise then costs more rounds
//! and seldom a wrong answer.

use std::fmt;

/// How many rounds one answer must lead by.
const LEAD: usize = 8;
/// A comparison with no answer after this many rounds is given up.
const MOST_ROUNDS: usize = 100;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Within,
    Slower,
    /// Neither answer led by enough. This is not a pass.
    Unsettled,
}

/// Both programs' times in microseconds, in the order the rounds were run.
#[derive(Default)]
pub(super) struct Comparison {
    pub(super) previous: Vec<u128>,
    pub(super) candidate: Vec<u128>,
}

impl Comparison {
    pub(super) fn add(&mut self, previous: u128, candidate: u128) {
        self.previous.push(previous);
        self.candidate.push(candidate);
    }

    /// The answer, or `None` while another round is needed.
    pub(super) fn verdict(&self) -> Option<Verdict> {
        let rounds = self.previous.len();
        let slower = self.slower_rounds();
        let within = rounds - slower;
        if slower >= within + LEAD {
            return Some(Verdict::Slower);
        }
        // Noise only adds time, so each program's fastest run is its least
        // disturbed. A pass needs those to agree with the votes.
        if within >= slower + LEAD && !is_slower(fastest(&self.previous), fastest(&self.candidate))
        {
            return Some(Verdict::Within);
        }
        (rounds >= MOST_ROUNDS).then_some(Verdict::Unsettled)
    }

    fn slower_rounds(&self) -> usize {
        self.previous
            .iter()
            .zip(&self.candidate)
            .filter(|(previous, candidate)| is_slower(**previous, **candidate))
            .count()
    }
}

impl fmt::Display for Comparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the candidate took over 25% longer in {} of {} rounds (preceding release {}, candidate {})",
            self.slower_rounds(),
            self.previous.len(),
            spread(&self.previous),
            spread(&self.candidate)
        )
    }
}

fn is_slower(previous: u128, candidate: u128) -> bool {
    candidate * 100 > previous * 125
}

fn fastest(times: &[u128]) -> u128 {
    times.iter().copied().min().unwrap_or(0)
}

fn spread(times: &[u128]) -> String {
    let mut times = times.to_vec();
    times.sort_unstable();
    let (median, last) = (times.len() / 2, times.len() - 1);
    format!(
        "{} us at its fastest, {} at the median, {} at its slowest",
        times[0], times[median], times[last]
    )
}

/// The verdict on these rounds and how many it took, if they settle it.
fn settle(rounds: impl IntoIterator<Item = (u128, u128)>) -> Option<(Verdict, usize)> {
    let mut comparison = Comparison::default();
    rounds.into_iter().find_map(|(previous, candidate)| {
        comparison.add(previous, candidate);
        let verdict = comparison.verdict()?;
        Some((verdict, comparison.previous.len()))
    })
}

#[test]
fn a_steady_machine_settles_it_in_the_fewest_rounds() {
    let steady = |candidate| settle(std::iter::repeat((100, candidate)));
    assert_eq!(steady(100), Some((Verdict::Within, LEAD)));
    assert_eq!(steady(125), Some((Verdict::Within, LEAD)));
    assert_eq!(steady(126), Some((Verdict::Slower, LEAD)));
}

/// These rounds, in milliseconds, are from a release check that failed on a
/// busy GitHub machine. The two programs did the same work, but the medians
/// were 162 and 331.
#[test]
fn noise_does_not_change_the_answer() {
    let noisy = [(162, 487), (115, 123), (1501, 452), (305, 146), (153, 331)];
    let same = noisy.into_iter().cycle();
    assert_eq!(settle(same.clone()), Some((Verdict::Within, 34)));
    let half_as_long_again = same.map(|(previous, candidate)| (previous, candidate * 3 / 2));
    assert_eq!(settle(half_as_long_again), Some((Verdict::Slower, 32)));
}

#[test]
fn a_pass_needs_the_fastest_runs_to_agree() {
    let votes_only = std::iter::once((60, 100)).chain(std::iter::repeat_n((100, 100), 20));
    assert_eq!(settle(votes_only.clone()), None);
    assert_eq!(
        settle(votes_only.chain([(100, 70)])),
        Some((Verdict::Within, 22))
    );
}

#[test]
fn no_answer_is_not_a_pass() {
    let undecided = [(100, 100), (100, 200)].into_iter().cycle();
    assert_eq!(settle(undecided), Some((Verdict::Unsettled, MOST_ROUNDS)));
}
