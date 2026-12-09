//! Counting skipped references by reason, for the note a rule prints when it declines to resolve one.
//!
//! Both the build-path and the compose-reference rules summarise why they left something alone, and
//! the summary is the same arithmetic: how many of each reason, and how many in total.

/// How many references each reason accounts for, rendered as `2 × reason, 1 × other`, plus the total.
pub fn tally(labels: impl IntoIterator<Item = &'static str>) -> (usize, String) {
    let mut counts: Vec<(&'static str, usize)> = Vec::new();
    for label in labels {
        match counts.iter_mut().find(|(name, _)| *name == label) {
            Some((_, count)) => *count += 1,
            None => counts.push((label, 1)),
        }
    }
    let total: usize = counts.iter().map(|(_, count)| *count).sum();
    let detail: Vec<String> = counts
        .into_iter()
        .map(|(label, count)| format!("{count} × {label}"))
        .collect();
    (total, detail.join(", "))
}

#[cfg(test)]
mod tests {
    #[test]
    fn it_counts_each_reason_once_and_reports_the_total() {
        let (total, detail) = super::tally(["a", "b", "a", "a"]);
        assert_eq!(total, 4);
        assert_eq!(detail, "3 × a, 1 × b");
    }

    #[test]
    fn an_empty_list_says_nothing_and_counts_zero() {
        let (total, detail) = super::tally(std::iter::empty());
        assert_eq!(total, 0);
        assert!(detail.is_empty());
    }
}
