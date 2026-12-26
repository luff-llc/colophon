//! Security keys through libfido2's tools, and Touch ID through its helper, with programs that
//! stand in for both: they take the tools' real input and give their real output, and sign with
//! openssl. No key is needed, so this runs everywhere the CLI does.
#![allow(clippy::unwrap_used)]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_cli::touch::{Kind, ThisComputer, Touch};
use p256::ecdsa::{signature::Verifier as _, Signature, VerifyingKey};
use sha2::{Digest as _, Sha256};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREDENTIAL: &[u8] = b"a security key's credential, which may be long";

fn folder(name: &str) -> PathBuf {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let dir = std::env::temp_dir().join(format!("colophon-touch-{name}-{tag}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn program(dir: &Path, name: &str, text: &str) {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A P-256 key in `dir/key.pem`, and its public point.
fn key(dir: &Path) -> Vec<u8> {
    let openssl = |args: &[&str]| {
        let out = Command::new("openssl").args(args).current_dir(dir).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    };
    openssl(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "key.pem"]);
    let der = openssl(&["ec", "-in", "key.pem", "-pubout", "-outform", "DER"]);
    der[der.len() - 65..].to_vec()
}

fn auth_data(flags: u8, more: &[u8]) -> Vec<u8> {
    let mut data = Sha256::digest(Kind::SecurityKey.rp()).to_vec();
    data.push(flags);
    data.extend([0, 0, 0, 7]);
    data.extend(more);
    data
}

fn cbor(bytes: &[u8]) -> String {
    let mut raw = if bytes.len() < 256 { vec![0x58, bytes.len() as u8] } else { panic!("longer than the test needs") };
    raw.extend(bytes);
    STANDARD.encode(raw)
}

/// The three tools for one key at `/dev/one` (another, which holds nothing, is at a path with a colon).
fn tools(dir: &Path) -> Vec<u8> {
    let point = key(dir);
    let mut made = vec![0; 16];
    made.extend((CREDENTIAL.len() as u16).to_be_bytes());
    made.extend(CREDENTIAL);
    made.extend([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
    made.extend(&point[1..33]);
    made.extend([0x22, 0x58, 32]);
    made.extend(&point[33..]);
    let d = dir.display();
    program(dir, "fido2-token", "#!/bin/sh\n[ \"$1\" = -L ] || exit 1\n\
        [ -e \"$(dirname \"$0\")/two\" ] && echo 'ioreg://42:7: vendor=0x1, product=0x2 (Other Key)'\n\
        echo '/dev/one: vendor=0x1050, product=0x0407 (Yubico YubiKey)'\n");
    program(dir, "fido2-cred", &format!("#!/bin/sh\n[ \"$1 $2 $3\" = '-M /dev/one es256' ] || exit 1\n\
        read cdh; read rp; read user; read id\n[ \"$rp\" = {rp} ] && [ -n \"$user\" ] && [ -n \"$id\" ] || exit 1\n\
        printf '%s\\n' \"$cdh\" \"$rp\" packed '{data}' '{cred}' c2ln\n",
        rp = Kind::SecurityKey.rp(), data = cbor(&auth_data(0x41, &made)), cred = STANDARD.encode(CREDENTIAL)));
    std::fs::write(dir.join("quiet.bin"), auth_data(0, &[])).unwrap();
    std::fs::write(dir.join("touched.bin"), auth_data(1, &[])).unwrap();
    program(dir, "fido2-assert", &format!("#!/bin/sh\ncd '{d}'\n[ \"$1 $2 $4\" = '-G -t /dev/one' ] || exit 1\n\
        read cdh; read rp; read cred\n[ \"$rp\" = {rp} ] && [ \"$cred\" = '{cred}' ] || exit 1\n\
        case $3 in up=false) f=quiet.bin; a='{quiet}';; up=true) [ -e away ] && exit 1; f=touched.bin; a='{touched}';; *) exit 1;; esac\n\
        echo \"$cdh\" | openssl base64 -d -A > \"cdh.$$\"\n\
        printf '%s\\n' \"$cdh\" \"$rp\" \"$a\"\n\
        cat $f \"cdh.$$\" | openssl dgst -sha256 -sign key.pem | openssl base64 -A\necho\n",
        rp = Kind::SecurityKey.rp(), cred = STANDARD.encode(CREDENTIAL),
        quiet = cbor(&auth_data(0, &[])), touched = cbor(&auth_data(1, &[]))));
    point
}

fn verifies(point: &[u8], data: &[u8], client_data: &[u8], signature: &[u8]) {
    let message = [data, Sha256::digest(client_data).as_slice()].concat();
    VerifyingKey::from_sec1_bytes(point).unwrap().verify(&message, &Signature::from_der(signature).unwrap()).unwrap();
}

#[test]
fn a_security_key_is_made_found_and_touched_through_libfido2() {
    let dir = folder("fido");
    let point = tools(&dir);
    let mut here = ThisComputer { fido: Some(dir.clone()), ..Default::default() };
    assert_eq!(here.create(Kind::SecurityKey).unwrap(), (CREDENTIAL.to_vec(), point.clone()));

    // Beside another key, the one that holds the credential is asked. A new one is not made by a guess.
    std::fs::write(dir.join("two"), "").unwrap();
    assert!(here.create(Kind::SecurityKey).unwrap_err().detail().contains("more than one"));
    assert_eq!(here.find(Kind::SecurityKey, &[b"another".to_vec(), CREDENTIAL.to_vec()]).unwrap(), Some(1));
    assert_eq!(here.find(Kind::SecurityKey, &[b"another".to_vec()]).unwrap(), None);
    let (data, signature) = here.assert(Kind::SecurityKey, CREDENTIAL, b"client data", "").unwrap();
    assert_eq!(data[32], 1, "it was touched");
    verifies(&point, &data, b"client data", &signature);

    std::fs::write(dir.join("away"), "").unwrap();
    assert_eq!(here.assert(Kind::SecurityKey, CREDENTIAL, b"client data", "").unwrap_err().reason(), "notTouched");
    assert_eq!(here.assert(Kind::SecurityKey, b"another", b"client data", "").unwrap_err().reason(), "noKeyHere");
    let mut without = ThisComputer { fido: Some(dir.join("nowhere")), ..Default::default() };
    assert!(without.create(Kind::SecurityKey).unwrap_err().detail().contains("libfido2"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn touch_id_signs_through_its_helper() {
    let dir = folder("helper");
    let point = key(&dir);
    program(&dir, "colophon-touch-id", &format!("#!/bin/sh\ncd '{}'\nread -r asked || true\n[ -n \"$asked\" ] || exit 1\ncase $1 in\n\
        create) echo '{{\"credential\":\"YmxvYg==\",\"signing\":\"{}\"}}';;\n\
        find) case $asked in *YmxvYg==*) echo '{{\"found\":1}}';; *) echo '{{\"found\":null}}';; esac;;\n\
        sign) [ -e away ] && exit 1; m=${{asked#*\\\"message\\\":\\\"}}; echo \"${{m%%\\\"*}}\" | openssl base64 -d -A > m\n\
        echo \"{{\\\"signature\\\":\\\"$(openssl dgst -sha256 -sign key.pem m | openssl base64 -A)\\\"}}\";;\nesac\n",
        dir.display(), STANDARD.encode(&point)));
    let mut here = ThisComputer { helper: dir.join("colophon-touch-id"), fido: None };
    assert_eq!(here.create(Kind::TouchId).unwrap(), (b"blob".to_vec(), point.clone()));
    assert_eq!(here.find(Kind::TouchId, &[b"x".to_vec(), b"blob".to_vec()]).unwrap(), Some(1));
    assert_eq!(here.find(Kind::TouchId, &[b"x".to_vec()]).unwrap(), None);
    let (data, signature) = here.assert(Kind::TouchId, b"blob", b"client data", "sign \"this\"").unwrap();
    assert_eq!(data[32], 5, "it was touched, by a finger this Mac knows");
    verifies(&point, &data, b"client data", &signature);
    std::fs::write(dir.join("away"), "").unwrap();
    assert_eq!(here.assert(Kind::TouchId, b"blob", b"client data", "x").unwrap_err().reason(), "notTouched");
    here.helper = dir.join("nowhere");
    assert!(here.create(Kind::TouchId).unwrap_err().detail().contains("security key"));
    std::fs::remove_dir_all(dir).unwrap();
}
