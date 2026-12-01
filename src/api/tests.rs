// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Roman Yerin

//! API tests without a token: a real GOST 2012-256 classic container is
//! created on disk (`container::create_container`) with a self-signed
//! certificate whose subject carries the Russian registry attributes.

use super::*;
use crate::{cms_der, gost3410};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

const CONTAINER_PIN: &str = "container-pin";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "jex-api-test-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn atv(oid: &str, value: Vec<u8>) -> Vec<u8> {
    cms_der::set(vec![cms_der::sequence(&[
        cms_der::oid(oid).unwrap(),
        value,
    ])])
}

fn subject_name(cn: &str) -> Vec<u8> {
    cms_der::sequence(&[
        atv("2.5.4.3", cms_der::utf8_string(cn)),
        atv("2.5.4.10", cms_der::utf8_string("ООО «Ромашка»")),
        atv("1.2.643.100.4", cms_der::tlv(0x12, b"7701234567")),
        atv("1.2.643.100.1", cms_der::tlv(0x12, b"1027700000000")),
        atv("1.2.643.100.3", cms_der::tlv(0x12, b"12345678901")),
        atv("1.2.643.3.131.1.1", cms_der::tlv(0x12, b"770123456789")),
    ])
}

/// Self-signed GOST 2012-256 certificate for the container key.
fn self_signed_cert(
    curve: &curves::Curve,
    private_le: &[u8],
    x: &[u8],
    y: &[u8],
    not_before: i64,
    not_after: i64,
) -> Vec<u8> {
    let mut xy = x.to_vec();
    xy.extend_from_slice(y);
    let spki = cms_der::sequence(&[
        cms_der::sequence(&[
            cms_der::oid("1.2.643.7.1.1.1.1").unwrap(),
            cms_der::sequence(&[
                cms_der::oid(curve.oid).unwrap(),
                cms_der::oid(cades::OID_DIGEST_256).unwrap(),
            ]),
        ]),
        cms_der::bit_string(&cms_der::octet_string(&xy)),
    ]);
    let name = subject_name("Иванов Иван");
    let sig_alg = cms_der::algorithm_identifier("1.2.643.7.1.1.3.2").unwrap();
    let tbs = cms_der::sequence(&[
        cms_der::explicit0(&cms_der::integer_u8(2)),
        cms_der::integer_unsigned(&[0x01, 0x23, 0x45, 0x67]),
        sig_alg.clone(),
        name.clone(),
        cms_der::sequence(&[
            cms_der::utc_time_yy(not_before).unwrap(),
            cms_der::utc_time_yy(not_after).unwrap(),
        ]),
        name,
        spki,
    ]);
    let digest = <Streebog256 as streebog::Digest>::digest(&tbs).to_vec();
    let signature = gost3410::sign_digest(curve, private_le, &digest).unwrap();
    cms_der::sequence(&[tbs, sig_alg, cms_der::bit_string(&signature)])
}

/// Container directory `<root>/<name>` with an installed certificate.
fn make_container(root: &Path, name: &str, not_before: i64, not_after: i64) -> (PathBuf, String) {
    let pin = CONTAINER_PIN.as_bytes();
    let mut created = container::create_container(&container::CreateContainerParams {
        pin,
        name: None,
        curve_oid: container::DEFAULT_CREATE_CURVE_OID,
        not_after_unix: None,
    })
    .unwrap();
    let c = ClassicContainer::from_files(created.files.clone()).unwrap();
    let key = c.unlock(pin).unwrap();
    let cert = self_signed_cert(
        &c.curve,
        &key.private_le,
        &key.public_x_le,
        &key.public_y_le,
        not_before,
        not_after,
    );
    container::install_certificate(&mut created.files, &cert, Some(pin)).unwrap();
    let dir = root.join(name);
    created.files.write_dir(&dir).unwrap();
    (dir, thumbprint(&cert))
}

fn disk_sources(dir: &Path) -> Sources {
    Sources {
        tokens: false,
        container_dirs: vec![dir.to_path_buf()],
        ..Sources::default()
    }
}

fn current_container(tag: &str) -> (TempDir, PathBuf, String) {
    let tmp = TempDir::new(tag);
    let now = unix_now();
    let (dir, id) = make_container(&tmp.0, "c1", now - 86_400, now + 365 * 86_400);
    (tmp, dir, id)
}

fn sign_opts(dir: &Path, detached: bool) -> SignOptions {
    SignOptions {
        detached,
        sources: disk_sources(dir),
        ..SignOptions::default()
    }
}

fn offline() -> VerifyOptions {
    VerifyOptions {
        online: false,
        ..VerifyOptions::default()
    }
}

#[test]
fn list_describes_disk_container() {
    let (_tmp, dir, id) = current_container("list");
    let list = list_certificates(&disk_sources(&dir), None).unwrap();
    assert!(list.skipped.is_empty(), "{:?}", list.skipped);
    assert!(list.readers.is_empty());
    let [cert] = list.certificates.as_slice() else {
        panic!("expected one certificate, got {:?}", list.certificates);
    };
    assert_eq!(cert.id, id);
    assert_eq!(cert.id, cert.thumbprint_sha1);
    assert_eq!(cert.id.len(), 40);
    assert_eq!(cert.thumbprint_streebog.len(), 64);
    assert_eq!(cert.serial, "01234567");
    assert_eq!(cert.subject.common_name.as_deref(), Some("Иванов Иван"));
    assert_eq!(cert.subject.organization.as_deref(), Some("ООО «Ромашка»"));
    assert_eq!(cert.subject.inn_le.as_deref(), Some("7701234567"));
    assert_eq!(cert.subject.inn.as_deref(), Some("770123456789"));
    assert_eq!(cert.subject.ogrn.as_deref(), Some("1027700000000"));
    assert_eq!(cert.subject.snils.as_deref(), Some("12345678901"));
    assert_eq!(cert.issuer.display.as_deref(), Some("Иванов Иван"));
    assert!(matches!(cert.algorithm, Algorithm::Gost2012_256 { .. }));
    assert_eq!(cert.source, Some(CertSource::Disk { path: dir.clone() }));
    assert!(cert.container_name.is_some());
    assert!(cert.is_valid_at(unix_now()));
}

#[test]
fn list_scans_container_roots_and_reports_broken_dirs() {
    let tmp = TempDir::new("roots");
    let now = unix_now();
    let (_, a) = make_container(&tmp.0, "a", now - 10, now + 1000);
    let (_, b) = make_container(&tmp.0, "b", now - 10, now + 1000);
    let broken = tmp.0.join("broken");
    std::fs::create_dir_all(&broken).unwrap();
    let sources = Sources {
        tokens: false,
        container_dirs: vec![broken.clone()],
        container_roots: vec![tmp.0.clone()],
        ..Sources::default()
    };
    let list = list_certificates(&sources, None).unwrap();
    let ids: Vec<_> = list.certificates.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&a.as_str()) && ids.contains(&b.as_str()));
    assert_eq!(list.skipped.len(), 1);
    assert_eq!(list.skipped[0].source, CertSource::Disk { path: broken });
}

#[test]
fn attached_bes_sign_verify_inspect() {
    let (_tmp, dir, id) = current_container("attached");
    let data = "документ".as_bytes();
    let before = unix_now();
    let cms = sign(&id, CONTAINER_PIN, data, &sign_opts(&dir, false)).unwrap();

    let info = inspect(&cms).unwrap();
    assert_eq!(info.profile, Profile::Bes);
    assert!(!info.detached);
    assert_eq!(info.content.as_deref(), Some(data));
    assert_eq!(info.signers.len(), 1);
    assert_eq!(info.signers[0].certificate.id, id);
    assert_eq!(info.signers[0].digest_algorithm, cades::OID_DIGEST_256);
    let t = info.signers[0].signing_time.expect("signingTime present");
    assert!(t >= before - 1 && t <= unix_now() + 1);
    assert_eq!(info.certificates.len(), 1);

    let report = verify(&cms, None, &offline()).unwrap();
    let s = &report.signers[0];
    assert!(s.signature_valid, "{:?}", report.errors);
    assert!(s.certificate_valid_now);
    assert!(s.chain_ok);
    assert_eq!(s.chain_depth, 0);
    assert_eq!(s.revocation, Revocation::NotChecked);
    assert_eq!(s.signing_time, Some(t));
    // Offline: revocation is unknown, so the full verdict is not "valid".
    assert!(!report.valid);
    assert_eq!(
        report.errors,
        vec!["signer certificate revocation status was not checked".to_string()]
    );
    // Same data passed explicitly is accepted for an attached signature.
    assert!(verify(&cms, Some(data), &offline()).unwrap().signers[0].signature_valid);
}

#[test]
fn detached_bes_requires_and_checks_content() {
    let (_tmp, dir, id) = current_container("detached");
    let data = b"payload";
    let cms = sign(
        &id.to_lowercase(),
        CONTAINER_PIN,
        data,
        &sign_opts(&dir, true),
    )
    .unwrap();
    let info = inspect(&cms).unwrap();
    assert!(info.detached);
    assert!(info.content.is_none());

    assert_eq!(
        verify(&cms, None, &offline()).unwrap_err(),
        Error::MissingContent
    );
    assert!(verify(&cms, Some(data), &offline()).unwrap().signers[0].signature_valid);
    let bad = verify(&cms, Some(b"tampered"), &offline()).unwrap();
    assert!(!bad.valid);
    assert!(!bad.signers[0].signature_valid);
    assert!(
        bad.errors.iter().any(|e| e.contains("messageDigest")),
        "{:?}",
        bad.errors
    );
}

#[test]
fn chestny_znak_auth_is_attached_bes_of_challenge() {
    // ГИС МТ: GET /auth/key → {uuid, data}; POST /auth/simpleSignIn with
    // {uuid, data: base64(attached CAdES-BES over `data`)}.
    let (_tmp, dir, id) = current_container("crpt");
    let challenge = "QWERTYUIOPASDFGHJKLZXCVBNMQWER";
    let opts = SignOptions {
        detached: false,
        level: SignatureLevel::Bes,
        ..sign_opts(&dir, false)
    };
    let cms = sign(&id, CONTAINER_PIN, challenge.as_bytes(), &opts).unwrap();
    let info = inspect(&cms).unwrap();
    assert_eq!(info.profile, Profile::Bes);
    assert_eq!(info.content.as_deref(), Some(challenge.as_bytes()));
    assert!(verify(&cms, None, &offline()).unwrap().signers[0].signature_valid);
}

#[test]
fn signing_time_can_be_omitted() {
    let (_tmp, dir, id) = current_container("nosigningtime");
    let opts = SignOptions {
        signing_time: false,
        ..sign_opts(&dir, true)
    };
    let cms = sign(&id, CONTAINER_PIN, b"x", &opts).unwrap();
    assert_eq!(inspect(&cms).unwrap().signers[0].signing_time, None);
}

#[test]
fn container_pin_option_overrides_pin() {
    let (_tmp, dir, id) = current_container("containerpin");
    let opts = SignOptions {
        container_pin: Some(CONTAINER_PIN.into()),
        ..sign_opts(&dir, true)
    };
    assert!(sign(&id, "ignored-for-disk", b"x", &opts).is_ok());
}

#[test]
fn wrong_container_pin_is_typed() {
    let (_tmp, dir, id) = current_container("wrongpin");
    let wrong = Error::WrongPin {
        kind: PinKind::Container,
        attempts_left: None,
    };
    assert_eq!(
        sign(&id, "nope", b"x", &sign_opts(&dir, true)).unwrap_err(),
        wrong
    );
    assert_eq!(
        sign(&id, "", b"x", &sign_opts(&dir, true)).unwrap_err(),
        Error::PinRequired {
            kind: PinKind::Container
        }
    );
}

#[test]
fn unknown_certificate_is_container_not_found() {
    let (_tmp, dir, _) = current_container("notfound");
    let err = sign(
        &"AB".repeat(20),
        CONTAINER_PIN,
        b"x",
        &sign_opts(&dir, true),
    )
    .unwrap_err();
    assert!(matches!(err, Error::ContainerNotFound { .. }), "{err:?}");
}

#[test]
fn expired_certificate_is_refused_unless_allowed() {
    let tmp = TempDir::new("expired");
    let now = unix_now();
    let (dir, id) = make_container(&tmp.0, "old", now - 2 * 86_400, now - 86_400);
    let err = sign(&id, CONTAINER_PIN, b"x", &sign_opts(&dir, true)).unwrap_err();
    assert!(matches!(err, Error::CertificateExpired { not_after } if not_after < now));

    let opts = SignOptions {
        allow_expired: true,
        ..sign_opts(&dir, true)
    };
    let cms = sign(&id, CONTAINER_PIN, b"x", &opts).unwrap();
    let report = verify(&cms, Some(b"x"), &offline()).unwrap();
    assert!(report.signers[0].signature_valid);
    assert!(!report.signers[0].certificate_valid_now);
    assert!(!report.valid);
}

#[test]
fn garbage_is_format_error() {
    assert!(matches!(inspect(b"not a cms"), Err(Error::Format(_))));
    assert!(matches!(
        verify(b"\x30\x03\x02\x01\x01", None, &offline()),
        Err(Error::Format(_))
    ));
}

#[test]
fn token_pin_errors_are_classified() {
    let rejected = anyhow::Error::new(rutoken::TokenPinError::Rejected {
        reference: 2,
        attempts_left: Some(7),
        sw: 0x63C7,
    })
    .context("read token container 0A00/EFA7");
    assert_eq!(
        classify(rejected, Error::Token),
        Error::WrongPin {
            kind: PinKind::Token,
            attempts_left: Some(7)
        }
    );
    let blocked = anyhow::Error::new(rutoken::TokenPinError::Blocked { reference: 2 });
    assert_eq!(
        classify(blocked, Error::Token),
        Error::PinBlocked {
            kind: PinKind::Token
        }
    );
    let required = anyhow::Error::new(rutoken::TokenPinError::Required {
        reference: 2,
        path: "0A00".into(),
    });
    assert_eq!(
        classify(required, Error::Token),
        Error::PinRequired {
            kind: PinKind::Token
        }
    );
    let no_readers =
        anyhow::Error::new(pcsc::Error::NoReadersAvailable).context("SCardListReaders");
    assert!(matches!(
        classify(no_readers, Error::Token),
        Error::NoReader { .. }
    ));
    let no_card = anyhow::Error::new(pcsc::Error::NoSmartcard).context("connect");
    assert_eq!(classify(no_card, Error::Token), Error::NoToken);
    assert_eq!(
        classify(anyhow::anyhow!("boom"), Error::Format),
        Error::Format("boom".into())
    );
}

#[test]
fn token_pin_error_messages_match_cli() {
    let e = rutoken::TokenPinError::Rejected {
        reference: 1,
        attempts_left: Some(3),
        sw: 0x63C3,
    };
    assert_eq!(
        e.to_string(),
        "Rutoken rejected CHV1 PIN; card reports 3 attempt(s) remaining (SW=63C3). No further VERIFY was sent."
    );
}

#[test]
fn id_normalization_accepts_separators() {
    assert_eq!(normalize_id("ab:cd 01-ef"), "ABCD01EF");
}

#[test]
fn include_chain_of_self_signed_adds_nothing_and_extra_certificates_embed() {
    let (_tmp, dir, id) = current_container("chain");
    // Self-signed: the AIA walk ends immediately, no network involved.
    let opts = SignOptions {
        include_chain: true,
        ..sign_opts(&dir, true)
    };
    let cms = sign(&id, CONTAINER_PIN, b"x", &opts).unwrap();
    assert_eq!(inspect(&cms).unwrap().certificates.len(), 1);

    // SignBesParams::extra_certificates: CA certificates ride along, and the
    // signer is still found by SignerInfo.sid.
    let tmp2 = TempDir::new("chain-extra");
    let now = unix_now();
    let (other_dir, other_id) = make_container(&tmp2.0, "ca", now - 10, now + 1000);
    let other = ClassicContainer::open(&other_dir).unwrap();
    let c = ClassicContainer::open(&dir).unwrap();
    let key = c.unlock(CONTAINER_PIN.as_bytes()).unwrap();
    let signed = cades::sign_bes_ex(&cades::SignBesParams {
        content: b"x",
        content_digest: None,
        cert_der: c.certificate.as_deref().unwrap(),
        curve: &c.curve,
        private_le: &key.private_le,
        expected_public_x_le: &key.public_x_le,
        expected_public_y_le: &key.public_y_le,
        detached: true,
        extra_signed_attrs: &[],
        extra_certificates: &[other.certificate.clone().unwrap()],
    })
    .unwrap();
    let info = inspect(&signed.der).unwrap();
    assert_eq!(info.signers[0].certificate.id, id);
    let ids: Vec<_> = info.certificates.iter().map(|c| c.id.clone()).collect();
    assert_eq!(ids, vec![id, other_id]);
    assert!(verify(&signed.der, Some(b"x"), &offline()).unwrap().signers[0].signature_valid);
}

/// Real signature from outside the repository (personal certificates are not
/// committed): `JEX_API_SAMPLE=sig [JEX_API_SAMPLE_CONTENT=file] cargo test
/// --lib api::tests::real_signature_sample -- --ignored`.
#[test]
#[ignore]
fn real_signature_sample() {
    let sig = std::fs::read(std::env::var("JEX_API_SAMPLE").expect("JEX_API_SAMPLE")).unwrap();
    let content = std::env::var("JEX_API_SAMPLE_CONTENT")
        .ok()
        .map(|p| std::fs::read(p).unwrap());
    let info = inspect(&sig).unwrap();
    assert!(!info.signers.is_empty());
    let report = verify(&sig, content.as_deref(), &offline()).unwrap();
    assert!(report.signers[0].signature_valid, "{:?}", report.errors);
}
