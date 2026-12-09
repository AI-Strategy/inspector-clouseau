//! Strict I-JSON (RFC 7493) streaming pre-validator and bounded deserializer (`json_strict`).
//!
//! Enforces:
//! - Input byte cap (`MAX_JSON_INPUT_BYTES`, default 4 MiB)
//! - Explicit container nesting depth bound (`MAX_JSON_DEPTH`, default 32)
//! - Duplicate object key rejection (eliminates first-key vs. last-key parser differentials)
//! - Total object key count cap (`MAX_JSON_OBJECT_KEYS`, default 10,000)
//! - Rejection of trailing non-whitespace tokens (e.g. concatenated `{}{}`)
//!
//! Uses a streaming validation pass followed by direct `&str -> T` deserialization so full-range
//! `i128` integers (such as `i128::MIN` in `ClouseauSpotCheckCandidate`) are preserved losslessly.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use crate::ClouseauError;

/// Maximum permitted JSON container nesting depth (objects and arrays).
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum permitted JSON input size in bytes (`4 MiB`).
pub const MAX_JSON_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum permitted total object keys across a single JSON document.
pub const MAX_JSON_OBJECT_KEYS: usize = 10_000;

/// Configurable resource and structural bounds for strict I-JSON parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictJsonLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_keys: usize,
}

impl Default for StrictJsonLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_JSON_INPUT_BYTES,
            max_depth: MAX_JSON_DEPTH,
            max_keys: MAX_JSON_OBJECT_KEYS,
        }
    }
}

struct StrictValidatorSeed<'a> {
    depth: usize,
    limits: &'a StrictJsonLimits,
    total_keys: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for StrictValidatorSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValidatorSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict I-JSON value")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_i128<E>(self, _v: i128) -> Result<(), E> {
        Ok(())
    }

    fn visit_u128<E>(self, _v: u128) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_string<E>(self, _v: String) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.limits.max_depth {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeds maximum of {}",
                self.limits.max_depth
            )));
        }
        while seq
            .next_element_seed(StrictValidatorSeed {
                depth: next_depth,
                limits: self.limits,
                total_keys: self.total_keys,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.limits.max_depth {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeds maximum of {}",
                self.limits.max_depth
            )));
        }
        let mut seen_keys: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            *self.total_keys = self.total_keys.saturating_add(1);
            if *self.total_keys > self.limits.max_keys {
                return Err(de::Error::custom(format!(
                    "JSON object key count exceeds maximum of {}",
                    self.limits.max_keys
                )));
            }
            if !seen_keys.insert(key.clone()) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key `{key}`"
                )));
            }
            map.next_value_seed(StrictValidatorSeed {
                depth: next_depth,
                limits: self.limits,
                total_keys: self.total_keys,
            })?;
        }
        Ok(())
    }
}

/// Validates that `raw` is strict I-JSON within `limits` (no duplicate keys, depth `<= max_depth`,
/// size `<= max_bytes`, key count `<= max_keys`, and no trailing tokens).
pub fn validate_strict_ijson(raw: &str, limits: &StrictJsonLimits) -> Result<(), ClouseauError> {
    if raw.len() > limits.max_bytes {
        return Err(ClouseauError::StrictJsonViolation(format!(
            "JSON input size {} exceeds maximum {} bytes",
            raw.len(),
            limits.max_bytes
        )));
    }

    let mut de = serde_json::Deserializer::from_str(raw);
    let mut total_keys = 0usize;
    let seed = StrictValidatorSeed {
        depth: 0,
        limits,
        total_keys: &mut total_keys,
    };
    seed.deserialize(&mut de)
        .map_err(|e| ClouseauError::StrictJsonViolation(e.to_string()))?;
    de.end()
        .map_err(|e| ClouseauError::StrictJsonViolation(format!("trailing JSON tokens: {e}")))?;
    Ok(())
}

/// Parses `raw` into a [`serde_json::Value`] after enforcing strict I-JSON validation.
pub fn parse_strict_ijson_value(
    raw: &str,
    limits: &StrictJsonLimits,
) -> Result<serde_json::Value, ClouseauError> {
    validate_strict_ijson(raw, limits)?;
    serde_json::from_str(raw).map_err(|e| ClouseauError::StrictJsonViolation(e.to_string()))
}

/// Deserializes `raw` directly into `T` after enforcing strict I-JSON streaming validation.
///
/// Preserves full-range `i128` integers because `T` is deserialized directly from `&str` rather
/// than round-tripping through `serde_json::Value`.
pub fn deserialize_strict_ijson<T: DeserializeOwned>(
    raw: &str,
    limits: &StrictJsonLimits,
) -> Result<T, ClouseauError> {
    validate_strict_ijson(raw, limits)?;
    serde_json::from_str(raw).map_err(|e| ClouseauError::StrictJsonViolation(e.to_string()))
}

/// Extracts and unescapes JSON string literals (resolving `\uXXXX`, surrogate pairs, `\/`, `\"`,
/// etc.) from an arbitrary payload string, even if the JSON is embedded inside surrounding text.
///
/// Bounded by `max_bytes` so adversarial inputs cannot cause unbounded allocations.
#[must_use]
pub fn extract_json_escaped_strings(raw: &str, max_bytes: usize) -> Vec<String> {
    if !raw.contains('\\') || !raw.contains('"') {
        return Vec::new();
    }
    let slice = if raw.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };

    let bytes = slice.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            let mut has_backslash = false;
            while i < bytes.len() {
                let b = bytes[i];
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                    has_backslash = true;
                } else if b == b'"' {
                    if has_backslash
                        && let Some(candidate) = slice.get(start..=i)
                        && let Ok(decoded) = serde_json::from_str::<String>(candidate)
                    {
                        out.push(decoded);
                    }
                    break;
                }
                i += 1;
            }
        }
        i += 1;
    }
    out
}
