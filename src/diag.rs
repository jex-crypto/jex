// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Roman Yerin

//! Library-side diagnostics.
//!
//! A few code paths (revocation cache, XLT1 retries) emit warnings that the
//! CLI has always printed to stderr. An embedding host has no terminal, so the
//! library is silent by default and the `jex` binary switches stderr output on
//! at start-up. Hosts that want the messages can install a sink instead.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    RwLock,
};

static STDERR: AtomicBool = AtomicBool::new(false);
static SINK: RwLock<Option<fn(&str)>> = RwLock::new(None);

/// Mirror library warnings to stderr (what the `jex` binary does).
pub fn set_stderr_warnings(enabled: bool) {
    STDERR.store(enabled, Ordering::Relaxed);
}

/// Route library warnings to `sink` (for example the host's logger);
/// `None` removes it.
pub fn set_warning_sink(sink: Option<fn(&str)>) {
    if let Ok(mut guard) = SINK.write() {
        *guard = sink;
    }
}

#[doc(hidden)]
pub fn emit(message: std::fmt::Arguments<'_>) {
    let sink = SINK.read().ok().and_then(|g| *g);
    let to_stderr = STDERR.load(Ordering::Relaxed);
    if sink.is_none() && !to_stderr {
        return;
    }
    let text = message.to_string();
    if let Some(sink) = sink {
        sink(&text);
    }
    if to_stderr {
        eprintln!("{text}");
    }
}

/// `eprintln!` replacement for library code: silent unless the host opted in.
#[doc(hidden)]
#[macro_export]
macro_rules! warn_diag {
    ($($arg:tt)*) => {
        $crate::diag::emit(format_args!($($arg)*))
    };
}
