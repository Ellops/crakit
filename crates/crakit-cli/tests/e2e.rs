use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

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

/// A project, a key pair and a firmware file in a temporary folder.
struct Setup {
    tmp: tempfile::TempDir,
}

impl Setup {
    fn new() -> Self {
        let setup = Self {
            tmp: tempfile::tempdir().unwrap(),
        };
        setup_demo_project(&setup.path("demo-fw"));
        fs::write(setup.path("fw.bin"), b"\xE9firmware").unwrap();
        assert_eq!(setup.keygen("keys").0, Some(0));
        setup
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    fn run(command: &mut Command) -> (Option<i32>, String) {
        let out = command.output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.code(), String::from_utf8_lossy(&text).into())
    }

    fn keygen(&self, dir: &str) -> (Option<i32>, String) {
        Self::run(crakit().args(["keygen", "--out"]).arg(self.path(dir)))
    }

    /// Signs `artifact` into the folder `bundle`.
    fn bundle(&self, artifact: &str, extra: &[&str]) -> (Option<i32>, String) {
        Self::run(
            crakit()
                .args(["bundle", "--project"])
                .arg(self.path("demo-fw"))
                .arg("--artifact")
                .arg(self.path(artifact))
                .arg("--key")
                .arg(self.path("keys/release.key"))
                .arg("--out")
                .arg(self.path("bundle"))
                .args(extra),
        )
    }

    fn verify(&self, keys: &str) -> (Option<i32>, String) {
        Self::run(
            crakit()
                .args(["verify", "--bundle"])
                .arg(self.path("bundle"))
                .arg("--pubkey")
                .arg(self.path(keys).join("release.pub")),
        )
    }
}

fn ota_package(hw_rev: u16, image: &[u8], hash: [u8; 32]) -> Vec<u8> {
    let mut frame = [0u8; 135];
    frame[..4].copy_from_slice(&[b'T', b'G', 0x01, 0x07]);
    frame[21..23].copy_from_slice(&112u16.to_be_bytes());
    frame[23..27].copy_from_slice(&5u32.to_be_bytes());
    frame[27..31].copy_from_slice(&u32::try_from(image.len()).unwrap().to_be_bytes());
    frame[33..35].copy_from_slice(&hw_rev.to_be_bytes());
    frame[39..71].copy_from_slice(&hash);
    let mut crc: u16 = 0xFFFF;
    for &b in &frame[2..] {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            let carry = crc & 0x8000 != 0;
            crc = (crc << 1) ^ if carry { 0x1021 } else { 0 };
        }
    }
    [b"TGWPKG01", &frame[..], &crc.to_be_bytes(), image].concat()
}

#[test]
fn verify_catches_a_wrong_key_a_changed_file_and_an_extra_file() {
    let s = Setup::new();
    let (code, text) = s.bundle("fw.bin", &["--hw-rev", "1"]);
    assert_eq!(code, Some(0), "{text}");
    let (code, text) = s.verify("keys");
    assert_eq!(code, Some(0), "{text}");
    assert!(!text.contains("WARNING"), "{text}");

    s.keygen("other");
    assert_eq!(s.verify("other").0, Some(1));

    fs::write(s.path("bundle/install.sh"), "echo").unwrap();
    let (code, text) = s.verify("keys");
    assert_eq!(code, Some(1));
    assert!(text.contains("install.sh is not in the signed"), "{text}");
    fs::remove_file(s.path("bundle/install.sh")).unwrap();

    fs::write(s.path("bundle/fw.bin"), b"\xE9firmwarf").unwrap();
    assert_eq!(s.verify("keys").0, Some(1));
}

#[test]
fn a_failing_release_is_signed_only_when_asked() {
    let s = Setup::new();
    fs::remove_file(s.path("demo-fw/SECURITY.md")).unwrap();
    let (code, text) = s.bundle("fw.bin", &[]);
    assert_eq!(code, Some(2));
    assert!(text.contains("not signed"), "{text}");
    assert!(!s.path("bundle").exists());

    assert_eq!(s.bundle("fw.bin", &["--allow-failing"]).0, Some(0));
    let (code, text) = s.verify("keys");
    assert_eq!(code, Some(0));
    assert!(text.contains("WARNING: signed although"), "{text}");
}

#[test]
fn only_the_pinned_key_can_sign() {
    let s = Setup::new();
    s.keygen("other");
    let pin = |keys: &str| {
        let key = fs::read_to_string(s.path(keys).join("release.pub")).unwrap();
        let toml = format!(
            "product = \"demo\"\nrelease_pubkey_hex = \"{}\"\n",
            key.trim()
        );
        fs::write(s.path("demo-fw/crakit.toml"), toml).unwrap();
    };
    pin("other");
    let (code, text) = s.bundle("fw.bin", &[]);
    assert_eq!(code, Some(1));
    assert!(text.contains("is not the release key"), "{text}");
    pin("keys");
    assert_eq!(s.bundle("fw.bin", &[]).0, Some(0));
}

#[test]
fn init_takes_the_name_of_the_package_or_the_folder() {
    let s = Setup::new();
    let init = |dir: &str| {
        fs::create_dir_all(s.path(dir)).unwrap();
        let mut command = crakit();
        command.args(["init", "--force"]).current_dir(s.path(dir));
        assert_eq!(Setup::run(&mut command).0, Some(0));
        fs::read_to_string(s.path(dir).join("crakit.toml")).unwrap()
    };
    fs::rename(s.path("demo-fw"), s.path("checkout-2")).unwrap();
    assert!(init("checkout-2").contains("product = \"demo-fw\""));
    assert!(init("empty-folder").contains("product = \"empty-folder\""));
}

#[test]
fn the_time_in_an_sbom_is_the_one_asked_for() {
    let s = Setup::new();
    let sbom = |epoch: Option<&str>, args: &[&str]| {
        let mut command = crakit();
        command.env_remove("SOURCE_DATE_EPOCH");
        if let Some(epoch) = epoch {
            command.env("SOURCE_DATE_EPOCH", epoch);
        }
        command.args(["sbom", "--format", "spdx", "--project"]);
        Setup::run(command.arg(s.path("demo-fw")).args(args))
    };
    let given = ["--timestamp", "2026-12-23T12:00:00.5+01:00"];
    for (epoch, args, want) in [
        (None, &[][..], "1970-01-01T00:00:00Z"),
        (Some("1700000000"), &[][..], "2023-11-14T22:13:20Z"),
        (Some("1700000000"), &given[..], "2026-12-23T11:00:00Z"),
    ] {
        let (code, text) = sbom(epoch, args);
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains(&format!("\"created\": \"{want}\"")), "{want}");
    }
    assert_eq!(sbom(Some("soon"), &[]).0, Some(1));
    // A wrong option is an error, not a failed check.
    assert_eq!(sbom(None, &["--timestamp", "yesterday"]).0, Some(1));
    assert_eq!(Setup::run(crakit().arg("--version")).0, Some(0));
}

#[test]
fn nothing_is_overwritten() {
    let s = Setup::new();
    let key = fs::read(s.path("keys/release.key")).unwrap();
    assert_eq!(s.keygen("keys").0, Some(1));
    fs::remove_file(s.path("keys/release.pub")).unwrap();
    assert_eq!(s.keygen("keys").0, Some(1));
    assert_eq!(fs::read(s.path("keys/release.key")).unwrap(), key);

    // The artifact is already in the output folder.
    fs::create_dir(s.path("bundle")).unwrap();
    fs::write(s.path("bundle/fw.bin"), b"\xE9firmware").unwrap();
    let (code, text) = s.bundle("bundle/fw.bin", &[]);
    assert_eq!(code, Some(1));
    assert!(text.contains("is not empty"), "{text}");
    assert_eq!(fs::read(s.path("bundle/fw.bin")).unwrap(), b"\xE9firmware");

    fs::write(s.path("SBOM.spdx.json"), "{}").unwrap();
    let (code, text) = s.bundle("SBOM.spdx.json", &[]);
    assert_eq!(code, Some(1));
    assert!(text.contains("rename the artifact"), "{text}");
}

#[test]
fn an_ota_package_must_match_its_offer() {
    let s = Setup::new();
    let image = b"\xE9image-data";
    let hash = Sha256::digest(image).into();
    fs::write(s.path("bad.tgwpkg"), ota_package(2, image, [0xAB; 32])).unwrap();
    fs::write(s.path("good.tgwpkg"), ota_package(2, image, hash)).unwrap();

    let (code, text) = s.bundle("bad.tgwpkg", &[]);
    assert_eq!(code, Some(1));
    assert!(text.contains("the OTA offer is for image abab"), "{text}");
    let (code, text) = s.bundle("good.tgwpkg", &["--hw-rev", "1"]);
    assert_eq!(code, Some(1));
    assert!(text.contains("hardware revision 2, not 1"), "{text}");

    let (code, text) = s.bundle("good.tgwpkg", &[]);
    assert_eq!(code, Some(0), "{text}");
    let (_, text) = s.verify("keys");
    assert!(
        text.contains("version code 5, hardware revision 2, 11 bytes"),
        "{text}"
    );
    let manifest = fs::read_to_string(s.path("bundle/cra-manifest.json")).unwrap();
    assert!(manifest.contains("\"hw_rev\": 2"), "{manifest}");
}

#[cfg(unix)]
#[test]
fn the_private_key_is_only_for_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let s = Setup::new();
    let mode = fs::metadata(s.path("keys/release.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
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
