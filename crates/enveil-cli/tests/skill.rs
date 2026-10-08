//! `enveil skill`: the built-in SKILL.md is what gets printed and installed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SKILL: &str = include_str!("../../../skills/enveil/SKILL.md");

fn enveil(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_enveil"))
        .args(args)
        .env("HOME", home)
        .current_dir(cwd)
        .output()
        .unwrap()
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enveil-skill-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn show_prints_the_built_in_skill() {
    let dir = temp("show");
    let out = enveil(&dir, &dir, &["skill", "show"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), SKILL);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn install_writes_where_each_agent_looks_and_keeps_an_existing_file() {
    let home = temp("home");
    let cwd = temp("cwd");
    for (args, path) in [
        (
            &["--claude"][..],
            cwd.join(".claude/skills/enveil/SKILL.md"),
        ),
        (
            &["--claude", "--global"],
            home.join(".claude/skills/enveil/SKILL.md"),
        ),
        (&["--codex"], cwd.join(".agents/skills/enveil/SKILL.md")),
        (
            &["--codex", "--global"],
            home.join(".agents/skills/enveil/SKILL.md"),
        ),
        (&["--hermes"], home.join(".hermes/skills/enveil/SKILL.md")),
    ] {
        let install = [&["skill", "install"][..], args].concat();
        let out = enveil(&home, &cwd, &install);
        assert!(out.status.success(), "{args:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SKILL, "{args:?}");

        std::fs::write(&path, "edited").unwrap();
        assert!(!enveil(&home, &cwd, &install).status.success(), "{args:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "edited");

        let forced = [&install[..], &["--force"]].concat();
        assert!(enveil(&home, &cwd, &forced).status.success(), "{args:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SKILL, "{args:?}");
    }

    // Exactly one agent.
    assert!(!enveil(&home, &cwd, &["skill", "install"]).status.success());
    let both = ["skill", "install", "--claude", "--codex"];
    assert!(!enveil(&home, &cwd, &both).status.success());

    std::fs::remove_dir_all(&home).unwrap();
    std::fs::remove_dir_all(&cwd).unwrap();
}
