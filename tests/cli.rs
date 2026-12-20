#[test]
#[cfg(target_os = "linux")]
fn vault_workflows_on_a_terminal() {
    let status = std::process::Command::new("python3")
        .args(["tests/cli.py", env!("CARGO_BIN_EXE_sejf")])
        .status()
        .expect("start the Python pseudoterminal test");
    assert!(status.success());
}
