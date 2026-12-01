// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Roman Yerin

//! Stable embedding API: certificates, CAdES signing, verification, inspection.
//!
//! Everything here is synchronous, prints nothing and never prompts. PINs are
//! parameters: the host asks the user in its own dialog. Network access only
//! happens where an option asks for it (TSA for CAdES-T, AIA for
//! `include_chain`, AIA/OCSP for online verification).
//!
//! Two different secrets protect a CryptoPro classic container on a Rutoken:
//! the token's user PIN (CHV, guards reading the container files, has a retry
//! counter) and the container password (encrypts the private key, often
//! empty, no counter). See [`sign`] for how the single `pin` argument maps to
//! them, and `docs/library.md` for the whole picture.

use crate::{
    archive, cades, certcache, container, container::ClassicContainer, curves, der, rutoken,
    timestamp, validation, verification, x509, xlong,
};
use sha1::{Digest as _, Sha1};
use std::fmt;
use std::path::PathBuf;
use streebog::Streebog256;
use zeroize::{Zeroize as _, Zeroizing};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Which secret a PIN error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinKind {
    /// Token user PIN (Rutoken CHV): protects reading the container files.
    Token,
    /// CryptoPro container password: encrypts the private key.
    Container,
}

/// Remote service behind a [`Error::Network`] failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkService {
    /// RFC 3161 timestamp server (CAdES-T).
    Tsa,
    /// CA certificates over Authority Information Access (`include_chain`).
    Aia,
}

/// Typed errors of the embedding API.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// No PC/SC reader is connected, or the PC/SC service is unavailable.
    NoReader { detail: String },
    /// Readers are present, but none has a card inserted.
    NoToken,
    /// A PIN is needed and was not supplied (empty).
    PinRequired { kind: PinKind },
    /// The PIN was rejected. `attempts_left` is what the token reported
    /// (Rutoken SW=63Cx); `None` when it did not report a counter, and always
    /// `None` for the container password, which has no counter.
    WrongPin {
        kind: PinKind,
        attempts_left: Option<u8>,
    },
    /// The token PIN is blocked (Rutoken SW=6983).
    PinBlocked { kind: PinKind },
    /// No container with this certificate in the configured sources.
    ContainerNotFound { cert_id: String },
    /// The container exists but holds no parseable certificate.
    NoCertificate { cert_id: String },
    /// The signer certificate's notAfter is in the past (Unix seconds).
    CertificateExpired { not_after: i64 },
    /// The signer certificate's notBefore is in the future (Unix seconds).
    CertificateNotYetValid { not_before: i64 },
    /// A detached signature was given without the signed data.
    MissingContent,
    /// TSA / AIA request failed (transport error or unusable response).
    Network {
        service: NetworkService,
        message: String,
    },
    /// Malformed or unsupported input (CMS, certificate, container files).
    Format(String),
    /// Other token / PC/SC failure (APDU error, card removed mid-operation).
    Token(String),
    /// Anything else (I/O, internal invariant).
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReader { detail } => write!(f, "no PC/SC reader available: {detail}"),
            Self::NoToken => write!(f, "no token inserted in any PC/SC reader"),
            Self::PinRequired { kind } => write!(f, "{} is required", pin_label(*kind)),
            Self::WrongPin {
                kind,
                attempts_left: Some(n),
            } => write!(f, "wrong {}; {n} attempt(s) left", pin_label(*kind)),
            Self::WrongPin { kind, .. } => write!(f, "wrong {}", pin_label(*kind)),
            Self::PinBlocked { kind } => write!(f, "{} is blocked", pin_label(*kind)),
            Self::ContainerNotFound { cert_id } => {
                write!(f, "no container with certificate {cert_id}")
            }
            Self::NoCertificate { cert_id } => {
                write!(f, "container {cert_id} has no certificate")
            }
            Self::CertificateExpired { not_after } => {
                write!(f, "signer certificate expired (notAfter {not_after})")
            }
            Self::CertificateNotYetValid { not_before } => {
                write!(
                    f,
                    "signer certificate is not valid yet (notBefore {not_before})"
                )
            }
            Self::MissingContent => write!(f, "detached signature requires the signed data"),
            Self::Network { service, message } => {
                let s = match service {
                    NetworkService::Tsa => "TSA",
                    NetworkService::Aia => "AIA",
                };
                write!(f, "{s}: {message}")
            }
            Self::Format(m) | Self::Token(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

fn pin_label(kind: PinKind) -> &'static str {
    match kind {
        PinKind::Token => "token PIN",
        PinKind::Container => "container password",
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Map an internal `anyhow` chain to a typed error: token PIN and PC/SC
/// conditions are recognised by type, everything else goes to `fallback`.
fn classify(e: anyhow::Error, fallback: fn(String) -> Error) -> Error {
    for cause in e.chain() {
        if let Some(pin) = cause.downcast_ref::<rutoken::TokenPinError>() {
            return match pin {
                rutoken::TokenPinError::Required { .. } => Error::PinRequired {
                    kind: PinKind::Token,
                },
                rutoken::TokenPinError::Rejected { attempts_left, .. } => Error::WrongPin {
                    kind: PinKind::Token,
                    attempts_left: *attempts_left,
                },
                rutoken::TokenPinError::Blocked { .. } => Error::PinBlocked {
                    kind: PinKind::Token,
                },
            };
        }
        if let Some(p) = cause.downcast_ref::<pcsc::Error>() {
            return match p {
                pcsc::Error::NoReadersAvailable
                | pcsc::Error::NoService
                | pcsc::Error::ServiceStopped
                | pcsc::Error::UnknownReader => Error::NoReader {
                    detail: format!("{e:#}"),
                },
                pcsc::Error::NoSmartcard | pcsc::Error::RemovedCard => Error::NoToken,
                _ => Error::Token(format!("{e:#}")),
            };
        }
    }
    fallback(format!("{e:#}"))
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

/// Where to look for containers.
#[derive(Clone, Debug)]
pub struct Sources {
    /// Scan every PC/SC reader for Rutoken classic containers.
    pub tokens: bool,
    /// Six-file container directories (HDIMAGE-style dumps).
    pub container_dirs: Vec<PathBuf>,
    /// Directories scanned (recursively) for container directories.
    pub container_roots: Vec<PathBuf>,
    /// Maximum Rutoken directory depth to search.
    pub max_depth: usize,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            tokens: true,
            container_dirs: Vec::new(),
            container_roots: Vec::new(),
            max_depth: 3,
        }
    }
}

/// Where a certificate's container lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertSource {
    Token {
        /// PC/SC reader name, as reported by the system.
        reader: String,
        /// Container directory on the card, e.g. `0A00/EFA7`.
        path: String,
    },
    Disk {
        path: PathBuf,
    },
}

/// Public-key algorithm of a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Gost2012_256 { curve_oid: String },
    Gost2012_512 { curve_oid: String },
    Rsa { bits: usize },
    EcdsaP256,
}

/// One attribute of an X.500 name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameAttribute {
    pub oid: String,
    /// Short label (`CN`, `O`, `INN`, `OGRN`, `SNILS`, …) or the OID.
    pub label: String,
    pub value: String,
}

/// Subject or issuer name with the fields Russian qualified certificates use.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    /// CN, else "SN GN", else the first attribute.
    pub display: Option<String>,
    pub common_name: Option<String>,
    pub surname: Option<String>,
    pub given_name: Option<String>,
    pub organization: Option<String>,
    pub organizational_unit: Option<String>,
    pub title: Option<String>,
    /// ИНН физлица (1.2.643.3.131.1.1).
    pub inn: Option<String>,
    /// ИНН юрлица (1.2.643.100.4).
    pub inn_le: Option<String>,
    pub ogrn: Option<String>,
    pub ogrnip: Option<String>,
    pub snils: Option<String>,
    pub email: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub locality: Option<String>,
    /// Every attribute in certificate order.
    pub attributes: Vec<NameAttribute>,
}

impl Name {
    fn from_attrs(attrs: Vec<x509::NameAttr>) -> Self {
        let get = |oid: &str| attrs.iter().find(|a| a.oid == oid).map(|a| a.value.clone());
        Self {
            display: x509::display_name_from_attrs(&attrs),
            common_name: get("2.5.4.3"),
            surname: get("2.5.4.4"),
            given_name: get("2.5.4.42"),
            organization: get("2.5.4.10"),
            organizational_unit: get("2.5.4.11"),
            title: get("2.5.4.12"),
            inn: get("1.2.643.3.131.1.1"),
            inn_le: get("1.2.643.100.4"),
            ogrn: get("1.2.643.100.1"),
            ogrnip: get("1.2.643.100.5"),
            snils: get("1.2.643.100.3"),
            email: get("1.2.840.113549.1.9.1"),
            country: get("2.5.4.6"),
            region: get("2.5.4.8"),
            locality: get("2.5.4.7"),
            attributes: attrs
                .into_iter()
                .map(|a| NameAttribute {
                    oid: a.oid,
                    label: a.label,
                    value: a.value,
                })
                .collect(),
        }
    }
}

/// A certificate, either from a container (`source` is set) or from a
/// signature (`source` is `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    /// Stable identifier: upper-case hex SHA-1 thumbprint (the CryptoPro /
    /// Windows "thumbprint"), equal to `thumbprint_sha1`. Pass it to [`sign`].
    pub id: String,
    pub subject: Name,
    pub issuer: Name,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    /// Serial number, upper-case hex without leading sign byte.
    pub serial: String,
    pub thumbprint_sha1: String,
    /// Upper-case hex Streebog-256 of the certificate DER.
    pub thumbprint_streebog: String,
    pub algorithm: Algorithm,
    pub source: Option<CertSource>,
    /// Container name (name.key / UUID) when known.
    pub container_name: Option<String>,
    /// The certificate itself, DER.
    pub der: Vec<u8>,
}

impl CertInfo {
    /// True when `now` (Unix seconds) is inside the validity interval.
    pub fn is_valid_at(&self, now: i64) -> bool {
        now >= self.not_before && now <= self.not_after
    }
}

/// Describe a DER certificate (no source).
pub fn certificate_info(der_cert: &[u8]) -> Result<CertInfo> {
    let fmt_err = |e: anyhow::Error| Error::Format(format!("{e:#}"));
    let names = x509::names(der_cert).map_err(fmt_err)?;
    let validity = x509::validity(der_cert).map_err(fmt_err)?;
    let serial = der::parse_tlv(&names.serial_der).map_err(fmt_err)?.value;
    let serial = match serial {
        [0, rest @ ..] if !rest.is_empty() => rest,
        s => s,
    };
    let algorithm = match x509::subject_public_key(der_cert).map_err(fmt_err)? {
        x509::SubjectPublicKey::Gost { curve_oid, .. } => {
            match curves::by_oid(&curve_oid).map(|c| c.bytes) {
                Some(64) => Algorithm::Gost2012_512 { curve_oid },
                _ => Algorithm::Gost2012_256 { curve_oid },
            }
        }
        x509::SubjectPublicKey::Rsa { modulus, .. } => Algorithm::Rsa {
            bits: rsa_modulus_bits(&modulus),
        },
        x509::SubjectPublicKey::EcP256 { .. } => Algorithm::EcdsaP256,
    };
    let sha1 = hex::encode_upper(Sha1::digest(der_cert));
    Ok(CertInfo {
        id: sha1.clone(),
        subject: Name::from_attrs(x509::subject_name_attributes(der_cert).unwrap_or_default()),
        issuer: Name::from_attrs(x509::issuer_name_attributes(der_cert).unwrap_or_default()),
        not_before: validity.not_before_unix,
        not_after: validity.not_after_unix,
        serial: hex::encode_upper(serial),
        thumbprint_sha1: sha1,
        thumbprint_streebog: hex::encode_upper(<Streebog256 as streebog::Digest>::digest(der_cert)),
        algorithm,
        source: None,
        container_name: None,
        der: der_cert.to_vec(),
    })
}

fn rsa_modulus_bits(modulus: &[u8]) -> usize {
    match modulus.iter().position(|&b| b != 0) {
        Some(i) => (modulus.len() - i) * 8 - modulus[i].leading_zeros() as usize,
        None => 0,
    }
}

fn thumbprint(der_cert: &[u8]) -> String {
    hex::encode_upper(Sha1::digest(der_cert))
}

/// Accept the id with any case and the usual separators (spaces, colons).
fn normalize_id(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// State of one PC/SC reader seen while listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderStatus {
    pub name: String,
    pub card_present: bool,
    /// Classic containers found on the card.
    pub containers: usize,
    /// Why the card could not be scanned, if it could not.
    pub error: Option<String>,
}

/// A container that was found but could not be described.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedContainer {
    pub source: CertSource,
    pub reason: String,
    /// The certificate is unreadable without the token PIN: retry
    /// [`list_certificates`] with it.
    pub needs_token_pin: bool,
}

/// Result of [`list_certificates`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertList {
    /// Unique by `id`; disk containers first, then tokens in reader order.
    pub certificates: Vec<CertInfo>,
    pub readers: Vec<ReaderStatus>,
    pub skipped: Vec<SkippedContainer>,
    /// PC/SC itself is unavailable (no service / no readers), if tokens
    /// were requested.
    pub pcsc_error: Option<String>,
}

/// List the certificates of all containers in `sources`.
///
/// Token containers are described from header.key, which Rutoken usually
/// lets anyone read; when the card protects it, the container goes to
/// `skipped` with `needs_token_pin`, unless `token_pin` is given, in which
/// case it is used to read the container. A rejected token PIN is an error
/// (the card's retry counter has just been decremented, so listing stops).
pub fn list_certificates(sources: &Sources, token_pin: Option<&str>) -> Result<CertList> {
    let mut out = CertList::default();
    let pin = token_pin.filter(|p| !p.is_empty()).map(|p| p.as_bytes());

    for dir in disk_dirs(sources, &mut out.skipped) {
        let source = CertSource::Disk { path: dir.clone() };
        match ClassicContainer::open(&dir) {
            Ok(c) => match c.certificate.as_deref().map(certificate_info) {
                Some(Ok(mut info)) => {
                    info.source = Some(source);
                    info.container_name = container_display_name(&c);
                    push_unique(&mut out.certificates, info);
                }
                Some(Err(e)) => out.skipped.push(skipped(source, e.to_string(), false)),
                None => out.skipped.push(skipped(
                    source,
                    "container has no certificate".into(),
                    false,
                )),
            },
            Err(e) => out.skipped.push(skipped(source, format!("{e:#}"), false)),
        }
    }

    if !sources.tokens {
        return Ok(out);
    }
    let readers = match rutoken::list_readers() {
        Ok(r) => r,
        Err(e) => {
            out.pcsc_error = Some(format!("{e:#}"));
            return Ok(out);
        }
    };
    for reader in readers {
        let mut status = ReaderStatus {
            name: reader.clone(),
            card_present: false,
            containers: 0,
            error: None,
        };
        let card = match rutoken::RutokenCard::connect(Some(&reader)) {
            Ok(card) => card,
            Err(e) => {
                if classify(e, Error::Token) != Error::NoToken {
                    status.card_present = true;
                    status.error = Some("could not connect to the card".into());
                }
                out.readers.push(status);
                continue;
            }
        };
        status.card_present = true;
        let locations = match card.discover_classic_containers(sources.max_depth) {
            Ok(l) => l,
            Err(e) => {
                status.error = Some(format!("{e:#}"));
                out.readers.push(status);
                continue;
            }
        };
        status.containers = locations.len();
        for location in &locations {
            let source = CertSource::Token {
                reader: reader.clone(),
                path: location.display_path(),
            };
            match read_token_header(&card, &location.path, pin) {
                Ok(TokenHeader::Read { header, name }) => {
                    let name = container::resolve_uuid(name.as_deref(), &header).or(name);
                    match x509::find_certificate(&header)
                        .as_deref()
                        .map(certificate_info)
                    {
                        Some(Ok(mut info)) => {
                            info.source = Some(source);
                            info.container_name = name;
                            push_unique(&mut out.certificates, info);
                        }
                        Some(Err(e)) => out.skipped.push(skipped(source, e.to_string(), false)),
                        None => out.skipped.push(skipped(
                            source,
                            "container has no certificate".into(),
                            false,
                        )),
                    }
                }
                Ok(TokenHeader::NeedsPin) => {
                    out.skipped
                        .push(skipped(source, "header.key is PIN-protected".into(), true))
                }
                Err(e) => {
                    let err = classify(e, Error::Token);
                    if matches!(err, Error::WrongPin { .. } | Error::PinBlocked { .. }) {
                        return Err(err);
                    }
                    out.skipped.push(skipped(source, err.to_string(), false));
                }
            }
        }
        out.readers.push(status);
    }
    Ok(out)
}

fn skipped(source: CertSource, reason: String, needs_token_pin: bool) -> SkippedContainer {
    SkippedContainer {
        source,
        reason,
        needs_token_pin,
    }
}

fn push_unique(list: &mut Vec<CertInfo>, info: CertInfo) {
    if !list.iter().any(|c| c.id == info.id) {
        list.push(info);
    }
}

fn container_display_name(c: &ClassicContainer) -> Option<String> {
    c.uuid.clone().or_else(|| c.name.clone())
}

fn disk_dirs(sources: &Sources, skipped_out: &mut Vec<SkippedContainer>) -> Vec<PathBuf> {
    let mut dirs = sources.container_dirs.clone();
    for root in &sources.container_roots {
        match container::discover_dump_dirs(root) {
            Ok(found) => {
                for d in found {
                    if !dirs.contains(&d) {
                        dirs.push(d);
                    }
                }
            }
            Err(e) => skipped_out.push(skipped(
                CertSource::Disk { path: root.clone() },
                format!("{e:#}"),
                false,
            )),
        }
    }
    dirs
}

enum TokenHeader {
    Read {
        header: Vec<u8>,
        name: Option<String>,
    },
    NeedsPin,
}

/// header.key (and name.key) of a token container: without PIN when the ACL
/// allows it, otherwise through a full read with `pin`.
fn read_token_header(
    card: &rutoken::RutokenCard,
    path: &[u16],
    pin: Option<&[u8]>,
) -> anyhow::Result<TokenHeader> {
    if let Some(header) = card.try_read_container_header_best_effort(path)? {
        let name = card
            .try_read_container_name_best_effort(path)
            .ok()
            .flatten()
            .and_then(|b| container::parse_name(&b));
        return Ok(TokenHeader::Read { header, name });
    }
    let Some(pin) = pin else {
        return Ok(TokenHeader::NeedsPin);
    };
    let files = card.read_classic_container(path, Some(pin))?;
    let name = files.name.as_deref().and_then(container::parse_name);
    Ok(TokenHeader::Read {
        header: files.header.clone(),
        name,
    })
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// CAdES level produced by [`sign`]. XLT1 / A upgrades exist in jex
/// (`jex cades enhance` / `archive`) but are not part of this API yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureLevel {
    Bes,
    /// CAdES-T: signature timestamp from an RFC 3161 TSA.
    T {
        tsa_url: String,
        /// TSA policy OID, if the TSA needs one.
        policy: Option<String>,
    },
}

#[derive(Clone, Debug)]
pub struct SignOptions {
    /// Detached (no eContent) or attached (data embedded in the CMS).
    pub detached: bool,
    pub level: SignatureLevel,
    /// Add the CA certificates (fetched over AIA) to SignedData.certificates.
    pub include_chain: bool,
    /// Add the signingTime signed attribute (current system time).
    pub signing_time: bool,
    /// Container password for token containers when it differs from the
    /// token PIN; see [`sign`].
    pub container_pin: Option<String>,
    /// Sign even when the certificate is outside its validity interval.
    pub allow_expired: bool,
    /// Where the container is looked up.
    pub sources: Sources,
    /// Timeout for TSA / AIA requests, seconds.
    pub network_timeout_secs: u64,
}

impl Default for SignOptions {
    fn default() -> Self {
        Self {
            detached: true,
            level: SignatureLevel::Bes,
            include_chain: false,
            signing_time: true,
            container_pin: None,
            allow_expired: false,
            sources: Sources::default(),
            network_timeout_secs: 20,
        }
    }
}

/// Sign `data` with the container holding certificate `cert_id`; returns the
/// DER CMS (CAdES-BES or CAdES-T).
///
/// PIN mapping:
/// - disk container: `pin` is the container password
///   (`opts.container_pin`, when set, takes precedence);
/// - token container: `pin` is the token user PIN (CHV). It is sent to the
///   card only if the container's ACL requires it. The container password is
///   then `opts.container_pin` when set; otherwise the empty password (the
///   usual case on Rutoken) and then `pin` itself are tried. Unlocking is a
///   local computation with no retry counter, so trying both is harmless.
///
/// Authentication to the Честный знак (ГИС МТ) API is this call with
/// `detached: false`, `level: Bes` over the challenge string bytes; the
/// result is sent base64-encoded. See `docs/library.md`.
pub fn sign(cert_id: &str, pin: &str, data: &[u8], opts: &SignOptions) -> Result<Vec<u8>> {
    let wanted = normalize_id(cert_id);
    if wanted.is_empty() {
        return Err(Error::ContainerNotFound {
            cert_id: cert_id.to_string(),
        });
    }
    let located = locate_container(&wanted, pin, &opts.sources)?;
    let c = located.container;
    let cert = c.certificate.clone().ok_or_else(|| Error::NoCertificate {
        cert_id: wanted.clone(),
    })?;

    let validity = x509::validity(&cert).map_err(|e| Error::Format(format!("{e:#}")))?;
    let now = unix_now();
    if !opts.allow_expired {
        if now > validity.not_after_unix {
            return Err(Error::CertificateExpired {
                not_after: validity.not_after_unix,
            });
        }
        if now < validity.not_before_unix {
            return Err(Error::CertificateNotYetValid {
                not_before: validity.not_before_unix,
            });
        }
    }

    // Candidate container passwords, most specific first.
    let mut candidates: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    match (&opts.container_pin, located.on_token) {
        (Some(p), _) => candidates.push(Zeroizing::new(p.as_bytes().to_vec())),
        (None, false) => candidates.push(Zeroizing::new(pin.as_bytes().to_vec())),
        (None, true) => {
            candidates.push(Zeroizing::new(Vec::new()));
            if !pin.is_empty() {
                candidates.push(Zeroizing::new(pin.as_bytes().to_vec()));
            }
        }
    }
    let mut key = None;
    for candidate in &candidates {
        if let Ok(k) = c.unlock(candidate) {
            key = Some(k);
            break;
        }
    }
    let Some(mut key) = key else {
        return Err(if candidates.iter().all(|p| p.is_empty()) {
            Error::PinRequired {
                kind: PinKind::Container,
            }
        } else {
            Error::WrongPin {
                kind: PinKind::Container,
                attempts_left: None,
            }
        });
    };

    let chain = if opts.include_chain {
        match validation::fetch_ca_chain(&cert, opts.network_timeout_secs) {
            Ok(chain) => chain,
            Err(e) => {
                key.private_le.zeroize();
                return Err(Error::Network {
                    service: NetworkService::Aia,
                    message: format!("{e:#}"),
                });
            }
        }
    } else {
        Vec::new()
    };
    let mut extra_attrs = Vec::new();
    if opts.signing_time {
        match cades::authenticated_attr(0, "", Some(now)) {
            Ok(a) => extra_attrs.push(a),
            Err(e) => {
                key.private_le.zeroize();
                return Err(Error::Other(format!("{e:#}")));
            }
        }
    }

    let signed = cades::sign_bes_ex(&cades::SignBesParams {
        content: data,
        content_digest: None,
        cert_der: &cert,
        curve: &c.curve,
        private_le: &key.private_le,
        expected_public_x_le: &key.public_x_le,
        expected_public_y_le: &key.public_y_le,
        detached: opts.detached,
        extra_signed_attrs: &extra_attrs,
        extra_certificates: &chain,
    });
    key.private_le.zeroize();
    let signed = signed.map_err(|e| Error::Other(format!("{e:#}")))?;

    match &opts.level {
        SignatureLevel::Bes => Ok(signed.der),
        SignatureLevel::T { tsa_url, policy } => {
            let digest_oid = if c.curve.bytes == 32 {
                cades::OID_DIGEST_256
            } else {
                cades::OID_DIGEST_512
            };
            let ts = timestamp::request_timestamp(
                tsa_url,
                &signed.signature,
                digest_oid,
                policy.as_deref(),
                opts.network_timeout_secs,
            )
            .map_err(|e| Error::Network {
                service: NetworkService::Tsa,
                message: format!("{e:#}"),
            })?;
            cades::add_signature_timestamp(&signed.der, &ts.token)
                .map_err(|e| Error::Other(format!("{e:#}")))
        }
    }
}

struct Located {
    container: ClassicContainer,
    on_token: bool,
}

/// Find the container whose certificate thumbprint is `wanted`: disk
/// sources first, then every reader's card.
fn locate_container(wanted: &str, pin: &str, sources: &Sources) -> Result<Located> {
    let mut ignored = Vec::new();
    for dir in disk_dirs(sources, &mut ignored) {
        if let Ok(c) = ClassicContainer::open(&dir) {
            if c.certificate.as_deref().map(thumbprint).as_deref() == Some(wanted) {
                return Ok(Located {
                    container: c,
                    on_token: false,
                });
            }
        }
    }

    let not_found = Error::ContainerNotFound {
        cert_id: wanted.to_string(),
    };
    if !sources.tokens {
        return Err(not_found);
    }
    let readers = match rutoken::list_readers() {
        Ok(r) if r.is_empty() => {
            return Err(Error::NoReader {
                detail: "no PC/SC readers found".into(),
            })
        }
        Ok(r) => r,
        Err(e) => {
            return Err(Error::NoReader {
                detail: format!("{e:#}"),
            })
        }
    };
    let token_pin = Some(pin.as_bytes()).filter(|p| !p.is_empty());
    let mut any_card = false;
    let mut pin_protected = false;
    for reader in readers {
        let Ok(card) = rutoken::RutokenCard::connect(Some(&reader)) else {
            continue;
        };
        any_card = true;
        let Ok(locations) = card.discover_classic_containers(sources.max_depth) else {
            continue;
        };
        for location in locations {
            let header = match card.try_read_container_header_best_effort(&location.path) {
                Ok(h) => h,
                Err(e) => return Err(classify(e, Error::Token)),
            };
            // A PIN-protected header: read the whole container with the PIN
            // and compare afterwards. Without a PIN, remember that a match
            // may be hiding there.
            let (cert, files) = match header {
                Some(h) => (x509::find_certificate(&h), None),
                None => {
                    if token_pin.is_none() {
                        pin_protected = true;
                        continue;
                    }
                    let files = card
                        .read_classic_container(&location.path, token_pin)
                        .map_err(|e| classify(e, Error::Token))?;
                    (x509::find_certificate(&files.header), Some(files))
                }
            };
            if cert.as_deref().map(thumbprint).as_deref() != Some(wanted) {
                continue;
            }
            let files = match files {
                Some(f) => f,
                None => card
                    .read_classic_container(&location.path, token_pin)
                    .map_err(|e| classify(e, Error::Token))?,
            };
            drop(card);
            let container =
                ClassicContainer::from_files(files).map_err(|e| Error::Format(format!("{e:#}")))?;
            return Ok(Located {
                container,
                on_token: true,
            });
        }
    }
    if !any_card {
        return Err(Error::NoToken);
    }
    if pin_protected {
        return Err(Error::PinRequired {
            kind: PinKind::Token,
        });
    }
    Err(not_found)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Verification and inspection
// ---------------------------------------------------------------------------

/// Strongest CAdES profile present in a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Bes,
    T,
    XLongType1,
    A,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bes => "CAdES-BES",
            Self::T => "CAdES-T",
            Self::XLongType1 => "CAdES-X Long Type 1",
            Self::A => "CAdES-A",
        }
    }
}

impl From<verification::CadesProfile> for Profile {
    fn from(p: verification::CadesProfile) -> Self {
        match p {
            verification::CadesProfile::Bes => Self::Bes,
            verification::CadesProfile::T => Self::T,
            verification::CadesProfile::XLongType1 => Self::XLongType1,
            verification::CadesProfile::A => Self::A,
        }
    }
}

/// Revocation status of the signer certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Revocation {
    Good,
    Revoked {
        reason: Option<String>,
    },
    /// OCSP answered "unknown", or could not be reached / validated.
    Unknown,
    /// Not checked: offline mode without a cached answer, or the
    /// certificate is not currently valid.
    NotChecked,
}

#[derive(Clone, Debug)]
pub struct VerifyOptions {
    /// Fetch missing CA certificates over AIA and query OCSP.
    pub online: bool,
    pub timeout_secs: u64,
    /// Use jex's on-disk revocation cache (the CLI's `cert-cache.json`).
    /// Off by default: the library leaves no files behind.
    pub persistent_cache: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            online: true,
            timeout_secs: 8,
            persistent_cache: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SignerReport {
    pub certificate: CertInfo,
    /// signingTime signed attribute, Unix seconds.
    pub signing_time: Option<i64>,
    /// CAdES-T signature timestamp genTime, Unix seconds.
    pub timestamp_time: Option<i64>,
    /// Cryptographic and CAdES-profile checks (messageDigest,
    /// signingCertificateV2, SignerIdentifier, signature, timestamps,
    /// XLT1 / A semantics) all passed.
    pub signature_valid: bool,
    /// The certificate is inside its validity interval now.
    pub certificate_valid_now: bool,
    /// The CA chain could be built and every link's signature verifies.
    /// The root is NOT compared with any trusted list.
    pub chain_ok: bool,
    pub chain_depth: usize,
    pub root_common_name: Option<String>,
    pub revocation: Revocation,
}

#[derive(Clone, Debug)]
pub struct VerifyReport {
    /// Everything passed, as `jex cades verify` reports OK: signature valid,
    /// certificate valid now, chain verified, revocation `Good`.
    pub valid: bool,
    pub profile: Profile,
    pub detached: bool,
    /// jex supports exactly one SignerInfo, so this has one element.
    pub signers: Vec<SignerReport>,
    /// Human-readable reasons for `valid == false`.
    pub errors: Vec<String>,
}

/// Verify a CMS/CAdES signature. `data` is required for detached signatures
/// and, for attached ones, must equal the embedded content if given.
///
/// `Err` is returned only when the input cannot be parsed as CMS SignedData
/// or detached content is missing; a signature that fails a check is an
/// `Ok` report with `valid == false`.
pub fn verify(signature: &[u8], data: Option<&[u8]>, opts: &VerifyOptions) -> Result<VerifyReport> {
    let parsed = cades::parse(signature).map_err(|e| Error::Format(format!("{e:#}")))?;
    if parsed.detached && data.is_none() {
        return Err(Error::MissingContent);
    }
    let mut errors = Vec::new();
    let certificate = certificate_info(&parsed.certificate)?;
    let signing_time = signing_time(&parsed.signed_attrs_der);
    let timestamp_time = parsed
        .signature_timestamp_token
        .as_deref()
        .and_then(timestamp_gen_time);

    let (profile, signature_valid) = match verification::analyze(signature, data) {
        Ok(local) => {
            collect_local_errors(&local, &mut errors);
            (Profile::from(local.profile), local.is_valid())
        }
        Err(e) => {
            errors.push(format!("{e:#}"));
            (inspect_profile(signature, &parsed), false)
        }
    };

    let now = unix_now();
    let mut cache = if opts.persistent_cache {
        certcache::CertCache::load()
    } else {
        certcache::CertCache::ephemeral()
    };
    let embedded = xlong::extract_certificate_values(signature).ok().flatten();
    let mut pool = cades::embedded_certificates(signature).unwrap_or_default();
    pool.extend(embedded.unwrap_or_default());
    let certificate_valid_now = certificate.is_valid_at(now);
    if !certificate_valid_now {
        errors.push("signer certificate is outside its validity interval".into());
    }
    let (chain_ok, chain_depth, root_common_name, revocation) = match validation::verify_signer_pki(
        &parsed.certificate,
        Some(&pool),
        &mut cache,
        opts.online,
        false,
        opts.timeout_secs,
        now,
    ) {
        Ok(pki) => {
            let revocation = match pki.cert_check.revocation_status {
                Some(x509::RevocationCheckResult::Good) => Revocation::Good,
                Some(x509::RevocationCheckResult::Revoked { reason }) => {
                    Revocation::Revoked { reason }
                }
                Some(x509::RevocationCheckResult::Unknown) => Revocation::Unknown,
                None => Revocation::NotChecked,
            };
            (true, pki.chain_depth, pki.root_cn, revocation)
        }
        Err(e) => {
            errors.push(format!("certificate chain: {e:#}"));
            (false, 0, None, Revocation::NotChecked)
        }
    };
    match &revocation {
        Revocation::Good => {}
        Revocation::Revoked { reason } => errors.push(match reason {
            Some(r) => format!("signer certificate is revoked ({r})"),
            None => "signer certificate is revoked".into(),
        }),
        Revocation::Unknown => {
            errors.push("signer certificate revocation status is unknown".into())
        }
        Revocation::NotChecked => {
            errors.push("signer certificate revocation status was not checked".into())
        }
    }
    if opts.persistent_cache {
        let _ = cache.save();
    }

    let valid =
        signature_valid && certificate_valid_now && chain_ok && revocation == Revocation::Good;
    Ok(VerifyReport {
        valid,
        profile,
        detached: parsed.detached,
        signers: vec![SignerReport {
            certificate,
            signing_time,
            timestamp_time,
            signature_valid,
            certificate_valid_now,
            chain_ok,
            chain_depth,
            root_common_name,
            revocation,
        }],
        errors,
    })
}

fn collect_local_errors(local: &verification::LocalVerification, errors: &mut Vec<String>) {
    let b = &local.base;
    let checks = [
        (
            b.message_digest_valid,
            "messageDigest does not match the content",
        ),
        (
            b.signing_certificate_v2_valid,
            "signingCertificateV2 is missing or does not match the certificate",
        ),
        (
            b.signer_id_matches_certificate,
            "SignerIdentifier does not match the certificate",
        ),
        (b.signature_valid, "signature value is invalid"),
        (
            b.timestamp_imprint_valid.unwrap_or(true),
            "signature timestamp imprint is invalid",
        ),
        (
            b.timestamp_token_signature_valid.unwrap_or(true),
            "signature timestamp token signature is invalid",
        ),
        (
            b.timestamp_token_certificate_valid_at_gen_time
                .unwrap_or(true),
            "TSA certificate was not valid at genTime",
        ),
        (
            !local.partial_xlong,
            "incomplete CAdES-X Long Type 1 attribute set",
        ),
    ];
    for (ok, msg) in checks {
        if !ok {
            errors.push(msg.to_string());
        }
    }
    let audits = local
        .xlong_audit
        .iter()
        .flat_map(|a| a.checks.iter().map(|c| (c.ok, &c.name, &c.detail)))
        .chain(
            local
                .archive_audit
                .iter()
                .flat_map(|a| a.checks.iter().map(|c| (c.ok, &c.name, &c.detail))),
        );
    for (ok, name, detail) in audits {
        if !ok {
            errors.push(format!("{name}: {detail}"));
        }
    }
    if local.archive_count > 0 && local.archive_audit.is_none() {
        errors.push("CAdES-A archive timestamps were not audited".into());
    }
}

/// One signer as seen by [`inspect`] (no checks performed).
#[derive(Clone, Debug)]
pub struct Signer {
    pub certificate: CertInfo,
    pub signing_time: Option<i64>,
    pub timestamp_time: Option<i64>,
    pub digest_algorithm: String,
    pub signature_algorithm: String,
}

#[derive(Clone, Debug)]
pub struct SignatureInfo {
    pub profile: Profile,
    pub detached: bool,
    /// Embedded content of an attached signature.
    pub content: Option<Vec<u8>>,
    pub signers: Vec<Signer>,
    /// Every certificate in SignedData.certificates (signer first) and,
    /// for XLT1, in certificateValues.
    pub certificates: Vec<CertInfo>,
    /// genTime of each archive-time-stamp-v3, Unix seconds.
    pub archive_timestamps: Vec<i64>,
}

/// Describe a CMS/CAdES signature without verifying it.
pub fn inspect(signature: &[u8]) -> Result<SignatureInfo> {
    let parsed = cades::parse(signature).map_err(|e| Error::Format(format!("{e:#}")))?;
    let signer_cert = certificate_info(&parsed.certificate)?;
    let mut certificates = vec![signer_cert.clone()];
    let mut all = cades::embedded_certificates(signature).unwrap_or_default();
    all.extend(
        xlong::extract_certificate_values(signature)
            .ok()
            .flatten()
            .unwrap_or_default(),
    );
    for der_cert in all {
        if let Ok(info) = certificate_info(&der_cert) {
            push_unique(&mut certificates, info);
        }
    }
    let archive_timestamps = archive::archive_timestamp_v3_infos(signature)
        .unwrap_or_default()
        .iter()
        .filter_map(|i| x509::generalized_time_to_unix(&i.gen_time).ok())
        .collect();
    Ok(SignatureInfo {
        profile: inspect_profile(signature, &parsed),
        detached: parsed.detached,
        content: parsed.embedded_content.clone(),
        signers: vec![Signer {
            certificate: signer_cert,
            signing_time: signing_time(&parsed.signed_attrs_der),
            timestamp_time: parsed
                .signature_timestamp_token
                .as_deref()
                .and_then(timestamp_gen_time),
            digest_algorithm: parsed.digest_oid.clone(),
            signature_algorithm: parsed.signature_oid.clone(),
        }],
        certificates,
        archive_timestamps,
    })
}

/// Same profile rule as `jex cades inspect`: by attribute presence.
fn inspect_profile(signature: &[u8], parsed: &cades::ParsedCades) -> Profile {
    if archive::archive_timestamp_v3_count(signature).unwrap_or(0) > 0 {
        Profile::A
    } else if xlong::inspect_presence(signature).is_ok_and(|p| p.is_x_long_type_1()) {
        Profile::XLongType1
    } else if parsed.signature_timestamp_token.is_some() {
        Profile::T
    } else {
        Profile::Bes
    }
}

fn timestamp_gen_time(token: &[u8]) -> Option<i64> {
    let info = timestamp::parse_token(token).ok()?;
    x509::generalized_time_to_unix(&info.gen_time).ok()
}

/// signingTime (1.2.840.113549.1.9.5) from the DER SET of signed attributes.
fn signing_time(signed_attrs_der: &[u8]) -> Option<i64> {
    let set = der::parse_tlv(signed_attrs_der).ok()?;
    for attr in der::children(set.value).ok()? {
        let fields = der::children(attr.value).ok()?;
        let [oid, values] = fields.as_slice() else {
            continue;
        };
        if oid.tag != 0x06
            || der::decode_oid(oid.value).as_deref() != Some(cades::OID_ATTR_SIGNING_TIME)
        {
            continue;
        }
        let value = der::children(values.value).ok()?.into_iter().next()?;
        let raw = &values.value[..value.total_len];
        return x509::parse_x509_time(raw).ok().map(|(_, unix)| unix);
    }
    None
}

#[cfg(test)]
mod tests;
