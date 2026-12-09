//! Hardened Unicode Normalization & Confusable Skeleton (`hardened-unicode` feature).
//!
//! Applies UAX #15 NFKC normalization and UTS #39 confusable skeleton mapping with a zero-copy
//! ASCII fast-path (`< 5 ns`, zero heap allocations on pure-ASCII payloads).

use std::borrow::Cow;

use unicode_normalization::UnicodeNormalization;
use unicode_security::confusable_detection::skeleton;

use crate::is_suspicious_unicode_backdoor_trigger_codepoint;

/// Normalizes an input string for security-sensitive comparisons (key matching, UI banner checks,
/// human-auditor subject validation, and canary scanning).
///
/// - Pure-ASCII inputs take a zero-allocation `Cow::Borrowed` fast-path.
/// - Non-ASCII inputs have invisible/backdoor trigger codepoints stripped, then undergo
///   UAX #15 NFKC normalization followed by UTS #39 confusable skeleton mapping.
#[must_use]
pub fn normalize_for_security_comparison(input: &str) -> Cow<'_, str> {
    if input.is_ascii() {
        return Cow::Borrowed(input);
    }

    let stripped: String = input
        .chars()
        .filter(|&ch| !is_suspicious_unicode_backdoor_trigger_codepoint(ch))
        .collect();
    let nfkc_form: String = stripped.nfkc().collect();
    let skel: String = skeleton(&nfkc_form).collect();
    Cow::Owned(skel)
}

/// Convenience helper returning an ASCII-lowercased, security-normalized string (with ASCII
/// fast-path).
#[must_use]
pub fn normalize_ascii_lower_for_security(input: &str) -> String {
    normalize_for_security_comparison(input).to_ascii_lowercase()
}

/// Computes the unconditional UTS #39 confusable skeleton (after stripping suspicious trigger
/// codepoints and applying NFKC) and ASCII-lowercases it.
///
/// Use this for both sides of a comparison whenever the untrusted input is non-ASCII, so UTS #39
/// canonical mappings (such as `'I'` and Cyrillic `'\u{0406}'` both mapping to `'l'`) match
/// identically.
#[must_use]
pub fn security_skeleton_ascii_lower(input: &str) -> String {
    let stripped: String = input
        .chars()
        .filter(|&ch| !is_suspicious_unicode_backdoor_trigger_codepoint(ch))
        .collect();
    let nfkc_form: String = stripped.nfkc().collect();
    skeleton(&nfkc_form)
        .collect::<String>()
        .to_ascii_lowercase()
}
