use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

use crate::RedactionError;

pub(super) const PEM: u32 = 1;
pub(super) const AGE: u32 = 1 << 1;
pub(super) const JWT: u32 = 1 << 2;
pub(super) const ANTHROPIC: u32 = 1 << 3;
pub(super) const OPENAI: u32 = 1 << 4;
pub(super) const GITHUB: u32 = 1 << 5;
pub(super) const AWS_KEY: u32 = 1 << 6;
pub(super) const AWS_SECRET: u32 = 1 << 7;
pub(super) const GOOGLE_API: u32 = 1 << 8;
pub(super) const GOOGLE_OAUTH: u32 = 1 << 9;
pub(super) const SLACK: u32 = 1 << 10;
pub(super) const AUTH: u32 = 1 << 11;
pub(super) const URL: u32 = 1 << 12;
pub(super) const ASSIGNMENT: u32 = 1 << 13;
pub(super) const HEADER: u32 = 1 << 14;
pub(super) const OPTION: u32 = 1 << 15;
pub(super) const CURL: u32 = 1 << 16;
pub(super) const USER: u32 = 1 << 17;

const TRIGGERS: &[(&str, u32)] = &[
    ("PRIVATE KEY", PEM),
    ("AGE-SECRET-KEY-", AGE),
    ("eyJ", JWT),
    ("sk-ant-", ANTHROPIC),
    ("sk-", OPENAI),
    ("ghp_", GITHUB),
    ("gho_", GITHUB),
    ("ghu_", GITHUB),
    ("ghs_", GITHUB),
    ("ghr_", GITHUB),
    ("github_pat_", GITHUB),
    ("AKIA", AWS_KEY),
    ("ASIA", AWS_KEY),
    ("aws_secret_access_key", AWS_SECRET),
    ("AIza", GOOGLE_API),
    ("ya29.", GOOGLE_OAUTH),
    ("1//", GOOGLE_OAUTH),
    ("xox", SLACK),
    ("://", URL),
    ("bearer", AUTH),
    ("basic", AUTH),
    ("auth", AUTH),
    ("secret", ASSIGNMENT),
    ("token", ASSIGNMENT),
    ("pass", ASSIGNMENT),
    ("key", ASSIGNMENT),
    ("api-key", HEADER),
    ("auth-token", HEADER),
    ("access-token", HEADER),
    ("client-secret", HEADER),
    ("--", OPTION),
    ("curl", CURL),
    ("-u", USER),
    ("--user", USER),
];

pub(super) struct Prefilter(AhoCorasick);

impl Prefilter {
    pub(super) fn new() -> Result<Self, RedactionError> {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(TRIGGERS.iter().map(|(keyword, _)| keyword))
            .map(Self)
            .map_err(|e| RedactionError::InvalidPattern(e.to_string()))
    }

    pub(super) fn groups(&self, input: &str) -> u32 {
        self.0
            .find_overlapping_iter(input)
            .fold(0, |groups, m| groups | TRIGGERS[m.pattern().as_usize()].1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_only_matching_groups_including_overlaps() -> Result<(), RedactionError> {
        let filter = Prefilter::new()?;
        assert_eq!(filter.groups("ordinary text"), 0);
        assert_eq!(filter.groups("https://github.com/org/repo"), URL);
        assert_eq!(filter.groups(concat!("sk-", "ant-")), OPENAI | ANTHROPIC);
        assert_eq!(
            filter.groups("AWs_SeCrEt_access_key"),
            AWS_SECRET | ASSIGNMENT
        );
        assert_eq!(filter.groups("--api-KEY"), OPTION | HEADER | ASSIGNMENT);
        assert_eq!(filter.groups("curl --user"), CURL | USER | OPTION);
        Ok(())
    }
}
