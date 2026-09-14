//! Reading and writing `.env` files.
//!
//! Deliberately a small, explicit parser rather than a dependency: the format
//! is barely specified, and the half that matters here is round-tripping what
//! this tool itself writes. Anything it cannot parse is reported with a line
//! number instead of being silently dropped — a secret that quietly fails to
//! upload is worse than a failed push.

use std::collections::BTreeMap;

use anyhow::{Result, bail};

/// Serialize to `.env` text, quoting values that would not survive unquoted.
pub fn render(values: &BTreeMap<String, String>) -> String {
    values
        .iter()
        .map(|(key, value)| format!("{key}={}", quote(value)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Quote a value when it contains anything that would change meaning bare.
pub fn quote(value: &str) -> String {
    let needs_quotes = value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '#' | '$' | '`' | '\\'));
    if !needs_quotes {
        return value.to_string();
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("\"{escaped}\"")
}

/// Parse `.env` text into key/value pairs.
///
/// Supports `export ` prefixes, `#` comments, blank lines, and single- or
/// double-quoted values. Escapes are interpreted only inside double quotes,
/// matching how a shell reads the same file.
pub fn parse(text: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (index, raw) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();

        let Some((key, value)) = line.split_once('=') else {
            bail!(
                "{FILE}:{line_number}: expected KEY=value, found {raw:?}",
                FILE = ".env"
            );
        };
        let key = key.trim();
        // The server enforces this too; failing here means the whole push is
        // refused before any of it is applied.
        oxconf_core::secret::validate_key(key)
            .map_err(|e| anyhow::anyhow!(".env:{line_number}: {e}"))?;

        out.insert(key.to_string(), unquote(value.trim()));
    }
    Ok(out)
}

fn unquote(value: &str) -> String {
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'' {
        // Single quotes are literal in the shell, so nothing is unescaped.
        return value[1..value.len() - 1].to_string();
    }
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        }
        return out;
    }
    // Unquoted: an inline comment ends the value, the way a shell reads it.
    match value.split_once(" #") {
        Some((head, _)) => head.trim_end().to_string(),
        None => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_what_it_writes() {
        let mut values = BTreeMap::new();
        values.insert("SIMPLE".to_string(), "value".to_string());
        values.insert("SPACED".to_string(), "two words".to_string());
        values.insert("QUOTED".to_string(), "has \"quotes\"".to_string());
        values.insert("MULTILINE".to_string(), "a\nb".to_string());
        values.insert("EMPTY".to_string(), String::new());
        values.insert("DOLLAR".to_string(), "pa$$word".to_string());

        let parsed = parse(&render(&values)).unwrap();
        assert_eq!(parsed, values);
    }

    #[test]
    fn reads_the_shapes_people_actually_write() {
        let text = "\
# a comment

export EXPORTED=yes
PLAIN=value
SINGLE='literal $NOT_EXPANDED'
DOUBLE=\"interpreted\\nnewline\"
TRAILING=value # inline comment
";
        let parsed = parse(text).unwrap();
        assert_eq!(parsed["EXPORTED"], "yes");
        assert_eq!(parsed["PLAIN"], "value");
        assert_eq!(parsed["SINGLE"], "literal $NOT_EXPANDED");
        assert_eq!(parsed["DOUBLE"], "interpreted\nnewline");
        assert_eq!(parsed["TRAILING"], "value");
    }

    #[test]
    fn a_malformed_line_fails_the_push_rather_than_vanishing() {
        assert!(parse("NOT_AN_ASSIGNMENT").is_err());
        assert!(parse("has space=value").is_err());
        assert!(parse("1LEADING=value").is_err());
    }
}
