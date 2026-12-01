// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Roman Yerin

//! Jex as a library.
//!
//! The stable, embeddable surface is [`api`]: listing signing certificates on
//! Rutoken (PC/SC) and in on-disk CryptoPro classic containers, CAdES-BES/T
//! signing with a PIN passed in by the caller, verification and inspection.
//! It never prints to stdout and never prompts; see `docs/library.md`.
//!
//! Every other module is the implementation shared with the `jex` binary
//! (CLI, TUI, HTTP daemon, Native Messaging host). Those modules are public
//! only so the binary can be a thin wrapper over this crate; they are hidden
//! from the docs and may change in any release.

pub mod api;
pub mod diag;

#[doc(hidden)]
pub mod archive;
#[doc(hidden)]
pub mod cades;
#[doc(hidden)]
pub mod certcache;
#[doc(hidden)]
pub mod cms_der;
#[doc(hidden)]
pub mod container;
#[doc(hidden)]
pub mod cpkdf;
#[doc(hidden)]
pub mod curves;
#[doc(hidden)]
pub mod der;
#[doc(hidden)]
pub mod enveloped;
#[doc(hidden)]
pub mod gost28147;
#[doc(hidden)]
pub mod gost3410;
#[doc(hidden)]
pub mod gost3412;
#[doc(hidden)]
pub mod ocsp;
#[doc(hidden)]
pub mod oids;
#[doc(hidden)]
pub mod pkix;
#[doc(hidden)]
pub mod rutoken;
#[doc(hidden)]
pub mod timestamp;
#[doc(hidden)]
pub mod validation;
#[doc(hidden)]
pub mod verification;
#[doc(hidden)]
pub mod x509;
#[doc(hidden)]
pub mod xlong;
#[doc(hidden)]
pub mod xml_c14n;
#[doc(hidden)]
pub mod xml_util;
#[doc(hidden)]
pub mod xmldsig;
