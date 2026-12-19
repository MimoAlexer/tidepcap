use std::{
    io::Write,
    process::{Command, Output, Stdio},
};
const MIX: &[u8] = include_bytes!("../fixtures/mixed.pcap");
fn cli(data: &[u8], args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tidepcap"))
        .arg("-")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(data).unwrap();
    child.wait_with_output().unwrap()
}
fn ok(data: &[u8], args: &[&str]) -> String {
    let r = cli(data, args);
    assert!(r.status.success(), "{:?}", r.stderr);
    String::from_utf8(r.stdout).unwrap()
}
fn bad(data: &[u8], args: &[&str]) {
    let r = cli(data, args);
    assert_eq!(r.status.code(), Some(2));
    assert!(r.stdout.is_empty());
    assert!(!r.stderr.is_empty())
}
#[test]
fn file_and_stdin() {
    let r = Command::new(env!("CARGO_BIN_EXE_tidepcap"))
        .arg("fixtures/big-nano.pcap")
        .output()
        .unwrap();
    assert!(r.status.success());
    assert_eq!(r.stdout, ok(MIX, &[]).as_bytes());
    assert_eq!(r.stdout, include_bytes!("../examples/summary.txt"))
}
#[test]
fn every_partial_record() {
    for i in 0..MIX.len() {
        if ![24, 100, 176, 282, 358].contains(&i) {
            bad(&MIX[..i], &["--proto", "tcp"])
        }
    }
}
#[test]
fn filters_and_direction() {
    let s = ok(
        MIX,
        &[
            "--json",
            "--port",
            "53",
            "--host",
            "192.0.2.1",
            "--vlan",
            "42",
            "--proto",
            "ipv4",
        ],
    );
    assert!(s.contains(r#""matched":2,"bytes":120"#));
    assert!(s.contains(r#""flows_count":1"#));
    assert!(s.contains("udp [42] 192.0.2.1:53000 <-> 198.51.100.9:53"));
    for v in ["7", "42"] {
        assert!(ok(MIX, &["--vlan", v, "--proto", "ipv6"]).contains("[2001:db8::2]:443"))
    }
    assert!(ok(MIX, &["--top", "1"]).contains("flows (3)"));
    assert!(!ok(MIX, &["--top", "1"]).contains(":443"));
    assert!(ok(MIX, &["--proto", "tcp", "--port", "53"]).starts_with("0 of 5"))
}
#[test]
fn malformed_fields() {
    for (i, x) in [
        (0, 1),
        (4, 1),
        (20, 0),
        (31, 1),
        (32, 59),
        (36, 61),
        (58, 0x44),
        (61, 100),
        (83, 99),
        (214, 0x40),
        (255, 255),
        (274, 0),
    ] {
        let mut d = MIX.to_vec();
        d[i] = x;
        bad(&d, &[]);
    }
}
#[test]
fn invalid_options() {
    for pair in [
        ["--port", "70000"],
        ["--vlan", "4095"],
        ["--top", "0"],
        ["--host", "bad"],
        ["--proto", "bad"],
    ] {
        bad(&[], &pair)
    }
}
#[test]
fn fragment_has_no_ports() {
    let mut d = MIX[..100].to_vec();
    d[64] = 0x20;
    assert!(ok(&d, &[]).contains("fragment"));
    assert!(ok(&d, &["--port", "53"]).starts_with("0 of 1"))
}
