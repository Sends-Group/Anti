use std::process::Command;

fn antibody() -> Command {
    Command::new(env!("CARGO_BIN_EXE_antibody"))
}

#[test]
fn help_exits_zero_and_lists_subcommand_skeleton() {
    let output = antibody()
        .arg("--help")
        .output()
        .expect("run antibody --help");
    assert!(
        output.status.success(),
        "antibody --help failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Usage: antibody"),
        "unexpected help:\n{stdout}"
    );
    for subcommand in [
        "replay",
        "agent",
        "status",
        "doctor",
        "events",
        "alerts",
        "rules",
        "baseline",
        "feedback",
        "suppressions",
        "mode",
        "response-mode",
    ] {
        assert!(
            stdout.contains(subcommand),
            "`{subcommand}` missing from `antibody --help`:\n{stdout}"
        );
    }
}

#[test]
fn version_exits_zero() {
    let output = antibody()
        .arg("--version")
        .output()
        .expect("run antibody --version");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("antibody"),
        "unexpected version output: {stdout}"
    );
    assert!(
        stdout.contains("0.1.0"),
        "expected workspace version: {stdout}"
    );
}

#[test]
fn replay_help_documents_contract_flags() {
    let output = antibody()
        .args(["replay", "--help"])
        .output()
        .expect("run antibody replay --help");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for flag in [
        "--ephemeral",
        "--mode",
        "--response-mode",
        "--replay-actions",
        "--rules-dir",
        "--baseline",
        "--out",
        "--data-dir",
    ] {
        assert!(
            stdout.contains(flag),
            "`{flag}` missing from `antibody replay --help`:\n{stdout}"
        );
    }
}

#[test]
fn scaffold_commands_fail_honestly_instead_of_pretending_to_work() {
    let output = antibody()
        .args(["status", "--json"])
        .output()
        .expect("run antibody status --json");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not implemented"),
        "expected honest scaffold error, got: {stderr}"
    );
}
