//! Unified argv redaction policy v1 (architecture section 5.2).
//!
//! The policy runs at the Normalizer boundary; raw argv never leaves collector
//! memory. Known sensitive flags have their values replaced with `***`, and
//! `KEY=VALUE` items whose key contains a sensitive keyword become `KEY=***`.
//! File contents, environment variables and input payloads are never recorded.

use crate::schema::REDACTION_POLICY_V1;

/// Known sensitive long flags (lowercase, with leading dashes).
const SENSITIVE_FLAGS: &[&str] = &[
    "--password",
    "--passwd",
    "--token",
    "--secret",
    "--api-key",
    "--apikey",
    "--access-key",
    "--access-token",
    "--auth-token",
    "--credential",
    "--credentials",
    "--private-key",
];

/// Case-insensitive substrings that mark a `KEY=VALUE` key as sensitive.
const SENSITIVE_KEY_PATTERNS: &[&str] =
    &["TOKEN", "SECRET", "PASSWORD", "PASSWD", "KEY", "CREDENTIAL"];

/// Policy identifier recorded in `redaction.policy`.
pub const POLICY_V1: &str = REDACTION_POLICY_V1;

fn is_sensitive_flag(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    SENSITIVE_FLAGS.contains(&lower.as_str())
}

fn is_sensitive_key(raw_key: &str) -> bool {
    let key = raw_key.trim_start_matches('-').to_ascii_uppercase();
    SENSITIVE_KEY_PATTERNS
        .iter()
        .any(|pattern| key.contains(pattern))
}

/// Returns a redacted copy of `argv` according to policy v1.
pub fn redact_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let mut index = 0;
    while index < argv.len() {
        let arg = &argv[index];

        if let Some(eq_pos) = arg.find('=') {
            let key = &arg[..eq_pos];
            if is_sensitive_key(key) {
                out.push(format!("{key}=***"));
                index += 1;
                continue;
            }
        }

        if is_sensitive_flag(arg) {
            out.push(arg.clone());
            match argv.get(index + 1) {
                Some(next) if !next.starts_with('-') => {
                    out.push("***".to_string());
                    index += 2;
                    continue;
                }
                _ => {
                    index += 1;
                    continue;
                }
            }
        }

        out.push(arg.clone());
        index += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn policy_constant_is_v1() {
        assert_eq!(POLICY_V1, "v1");
    }

    #[test]
    fn sensitive_flag_value_is_replaced() {
        let input = args(&["app", "--token", "s3cr3t", "--mode", "fast"]);
        assert_eq!(
            redact_argv(&input),
            args(&["app", "--token", "***", "--mode", "fast"])
        );
    }

    #[test]
    fn sensitive_flag_with_equals_is_redacted() {
        let input = args(&["app", "--password=p@ss", "--api-key=abc123", "--mode=fast"]);
        assert_eq!(
            redact_argv(&input),
            args(&["app", "--password=***", "--api-key=***", "--mode=fast"])
        );
    }

    #[test]
    fn key_value_items_are_redacted_by_key_name() {
        let input = args(&[
            "worker",
            "GITHUB_TOKEN=ghp_abc",
            "AWS_SECRET_ACCESS_KEY=xyz",
            "DB_PASSWORD=hunter2",
            "HOME=/home/u",
            "PWD=/home/u",
        ]);
        assert_eq!(
            redact_argv(&input),
            args(&[
                "worker",
                "GITHUB_TOKEN=***",
                "AWS_SECRET_ACCESS_KEY=***",
                "DB_PASSWORD=***",
                "HOME=/home/u",
                "PWD=/home/u",
            ])
        );
    }

    #[test]
    fn redaction_is_idempotent_and_leaves_clean_args_untouched() {
        let input = args(&["/usr/bin/curl", "-s", "https://example.invalid/health"]);
        assert_eq!(redact_argv(&input), input);
        let sensitive = args(&["app", "--secret", "value", "TOKEN=abc"]);
        let once = redact_argv(&sensitive);
        assert_eq!(redact_argv(&once), once);
        assert_eq!(once, args(&["app", "--secret", "***", "TOKEN=***"]));
    }

    #[test]
    fn dangling_sensitive_flag_does_not_swallow_next_flag() {
        let input = args(&["app", "--token", "--verbose"]);
        assert_eq!(redact_argv(&input), args(&["app", "--token", "--verbose"]));
    }
}
