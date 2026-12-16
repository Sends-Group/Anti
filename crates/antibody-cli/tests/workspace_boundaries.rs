use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Reads direct `antibody-*` dependencies declared under `[dependencies]`.
fn internal_dependencies(crate_dir: &Path) -> Vec<String> {
    let manifest_path = crate_dir.join("Cargo.toml");
    let text = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|err| panic!("read {}: {err}", manifest_path.display()));
    let mut in_dependencies = false;
    let mut deps = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_dependencies = line == "[dependencies]";
            continue;
        }
        if !in_dependencies || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name = line
            .split(|ch: char| ch == '=' || ch == '.' || ch.is_whitespace())
            .next()
            .unwrap_or_default()
            .trim()
            .trim_matches('"');
        if name.starts_with("antibody-") {
            deps.push(name.to_string());
        }
    }
    deps.sort();
    deps
}

fn allowed_dependencies() -> BTreeMap<&'static str, Vec<&'static str>> {
    BTreeMap::from([
        ("antibody-types", vec![]),
        ("antibody-store", vec!["antibody-types"]),
        ("antibody-source", vec!["antibody-types"]),
        (
            "antibody-collector-linux",
            vec!["antibody-source", "antibody-types"],
        ),
        ("antibody-engine", vec!["antibody-store", "antibody-types"]),
        (
            "antibody-response",
            vec!["antibody-store", "antibody-types"],
        ),
        (
            "antibody-agent",
            vec![
                "antibody-collector-linux",
                "antibody-engine",
                "antibody-response",
                "antibody-source",
                "antibody-store",
                "antibody-types",
            ],
        ),
        (
            "antibody-cli",
            vec!["antibody-agent", "antibody-store", "antibody-types"],
        ),
    ])
}

fn visit(
    node: &str,
    graph: &BTreeMap<String, Vec<String>>,
    visiting: &mut Vec<String>,
    visited: &mut Vec<String>,
) {
    if visited.iter().any(|item| item == node) {
        return;
    }
    if visiting.iter().any(|item| item == node) {
        panic!("dependency cycle detected: {visiting:?} -> {node}");
    }
    visiting.push(node.to_string());
    if let Some(deps) = graph.get(node) {
        for dep in deps {
            visit(dep, graph, visiting, visited);
        }
    }
    visiting.pop();
    visited.push(node.to_string());
}

#[test]
fn crate_dependency_directions_match_architecture_and_are_acyclic() {
    let root = workspace_root();
    let allowed = allowed_dependencies();
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (crate_name, allowed_internal) in &allowed {
        let crate_dir = root.join("crates").join(crate_name);
        assert!(
            crate_dir.join("Cargo.toml").is_file(),
            "missing crate directory for {crate_name}"
        );
        let actual = internal_dependencies(&crate_dir);
        let mut allowed_sorted: Vec<String> = allowed_internal
            .iter()
            .map(|name| name.to_string())
            .collect();
        allowed_sorted.sort();
        assert_eq!(
            actual, allowed_sorted,
            "{crate_name} internal dependencies diverge from architecture section 4.1"
        );
        for dep in &actual {
            assert!(
                allowed.contains_key(dep.as_str()),
                "{crate_name} depends on unknown crate {dep}"
            );
        }
        graph.insert(crate_name.to_string(), actual);
    }

    let mut visiting = Vec::new();
    let mut visited = Vec::new();
    for node in graph.keys() {
        visit(node, &graph, &mut visiting, &mut visited);
    }
    assert_eq!(visited.len(), graph.len());
}

#[test]
fn workspace_manifest_lists_all_architecture_crates() {
    let manifest =
        fs::read_to_string(workspace_root().join("Cargo.toml")).expect("read Cargo.toml");
    for crate_name in allowed_dependencies().keys() {
        let member = format!("crates/{crate_name}");
        assert!(
            manifest.contains(&member),
            "workspace members missing {member}"
        );
    }
}
