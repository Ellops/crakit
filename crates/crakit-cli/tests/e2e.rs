use std::fs;
use std::path::Path;
use std::process::Command;

fn crakit() -> Command {
    Command::new(env!("CARGO_BIN_EXE_crakit"))
}

fn setup_demo_project(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo-fw\"\nversion = \"1.2.3\"\nlicense = \"MIT\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "demo-fw"
version = "1.2.3"
dependencies = ["crc 3.4.0"]

[[package]]
name = "crc"
version = "3.4.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#,
    )
    .unwrap();
    fs::write(dir.join("SECURITY.md"), "# Security Policy\n").unwrap();
    let init = crakit()
        .args(["init", "--project"])
        .arg(dir)
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
}

fn synthetic_tgwpkg(version: u32, hw_rev: u16, image: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; 137];
    frame[0..2].copy_from_slice(b"TG");
    frame[2] = 0x01;
    frame[3] = 0x07;
    frame[21..23].copy_from_slice(&112u16.to_be_bytes());
    frame[23..27].copy_from_slice(&version.to_be_bytes());
    frame[27..31].copy_from_slice(&u32::try_from(image.len()).unwrap().to_be_bytes());
    frame[31..33].copy_from_slice(&256u16.to_be_bytes());
    frame[33..35].copy_from_slice(&hw_rev.to_be_bytes());
    frame[35..39].copy_from_slice(&1u32.to_be_bytes());
    frame[39..71].copy_from_slice(&[0xAB; 32]);
    let mut crc: u16 = 0xFFFF;
    for &b in &frame[2..135] {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if (crc & 0x8000) != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    frame[135..137].copy_from_slice(&crc.to_be_bytes());
    [b"TGWPKG01".as_slice(), &frame, image].concat()
}

#[test]
fn bundle_and_verify_catches_tampering_and_wrong_key() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("demo-fw");
    let keys = tmp.path().join("keys");
    let other_keys = tmp.path().join("other-keys");
    let bundle = tmp.path().join("bundle");
    setup_demo_project(&proj);

    let artifact = tmp.path().join("demo-fw.bin");
    fs::write(&artifact, b"\xE9\x01\x02\x03firmware-payload").unwrap();

    assert!(crakit()
        .args(["keygen", "--out"])
        .arg(&keys)
        .output()
        .unwrap()
        .status
        .success());
    assert!(crakit()
        .args(["keygen", "--out"])
        .arg(&other_keys)
        .output()
        .unwrap()
        .status
        .success());

    let out = crakit()
        .args(["bundle", "--project"])
        .arg(&proj)
        .args(["--artifact"])
        .arg(&artifact)
        .args(["--key"])
        .arg(keys.join("release.key"))
        .args(["--out"])
        .arg(&bundle)
        .args(["--hw-rev", "1"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(crakit()
        .args(["verify", "--bundle"])
        .arg(&bundle)
        .args(["--pubkey"])
        .arg(keys.join("release.pub"))
        .output()
        .unwrap()
        .status
        .success());

    assert!(!crakit()
        .args(["verify", "--bundle"])
        .arg(&bundle)
        .args(["--pubkey"])
        .arg(other_keys.join("release.pub"))
        .output()
        .unwrap()
        .status
        .success());

    let bundled_fw = bundle.join("demo-fw.bin");
    let mut bytes = fs::read(&bundled_fw).unwrap();
    bytes[4] ^= 0x01;
    fs::write(&bundled_fw, bytes).unwrap();
    assert!(!crakit()
        .args(["verify", "--bundle"])
        .arg(&bundle)
        .args(["--pubkey"])
        .arg(keys.join("release.pub"))
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn check_fails_on_blocking_advisory_until_vex_mitigates() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("demo-fw");
    setup_demo_project(&proj);

    let baseline = crakit()
        .args(["check", "--project"])
        .arg(&proj)
        .args(["--json"])
        .output()
        .unwrap();
    assert!(
        baseline.status.success(),
        "{}",
        String::from_utf8_lossy(&baseline.stdout)
    );

    let adv_path = tmp.path().join("osv.json");
    fs::write(
        &adv_path,
        r#"{"id":"RUSTSEC-2026-9999","modified":"2026-12-01T00:00:00Z","aliases":["CVE-2026-1"],
"affected":[{"package":{"ecosystem":"crates.io","name":"crc"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.0.0"}]}]}]}"#,
    )
    .unwrap();
    let failed = crakit()
        .args(["check", "--project"])
        .arg(&proj)
        .args(["--advisories"])
        .arg(&adv_path)
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(2));

    let vex_path = tmp.path().join("vex.json");
    fs::write(
        &vex_path,
        r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex-1",
"author":"Example","timestamp":"2026-12-02T00:00:00Z","version":1,
"statements":[{"vulnerability":{"name":"CVE-2026-1"},
"products":[{"@id":"pkg:cargo/demo-fw@1.2.3","subcomponents":[{"@id":"pkg:cargo/crc@3.4.0"}]}],
"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}"#,
    )
    .unwrap();
    let passed = crakit()
        .args(["check", "--project"])
        .arg(&proj)
        .args(["--advisories"])
        .arg(&adv_path)
        .args(["--vex"])
        .arg(&vex_path)
        .output()
        .unwrap();
    assert!(passed.status.success());
}

#[test]
fn bundle_records_tgwpkg_header_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("demo-fw");
    let keys = tmp.path().join("keys");
    let bundle = tmp.path().join("bundle");
    setup_demo_project(&proj);

    let pkg_path = tmp.path().join("fw-v5.tgwpkg");
    fs::write(&pkg_path, synthetic_tgwpkg(5, 2, b"\xE9image-data")).unwrap();
    assert!(crakit()
        .args(["keygen", "--out"])
        .arg(&keys)
        .output()
        .unwrap()
        .status
        .success());

    let out = crakit()
        .args(["bundle", "--project"])
        .arg(&proj)
        .args(["--artifact"])
        .arg(&pkg_path)
        .args(["--key"])
        .arg(keys.join("release.key"))
        .args(["--out"])
        .arg(&bundle)
        .output()
        .unwrap();
    assert!(out.status.success());

    let verify = crakit()
        .args(["verify", "--bundle"])
        .arg(&bundle)
        .args(["--pubkey"])
        .arg(keys.join("release.pub"))
        .output()
        .unwrap();
    assert!(verify.status.success());
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(
        stdout.contains("TGWPKG01: version_code=5 hw_rev=2 image_bytes=11 crc_ok=true"),
        "unexpected verify output: {stdout}"
    );
}
