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
/// double-quoted values, which may span lines (PEM keys, JSON). Escapes are
/// interpreted only inside double quotes, matching how a shell reads the same
/// file.
pub fn parse(text: &str) -> Result<BTreeMap<String, String>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = BTreeMap::new();
    let mut lines = text.lines().enumerate();
    while let Some((index, raw)) = lines.next() {
        let line_number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
            _ => line,
        };

        let Some((key, value)) = line.split_once('=') else {
            bail!(
                "{FILE}:{line_number}: expected KEY=value, found {raw:?}",
                FILE = ".env"
            );
        };
        let key = key.trim();
        // The server enforces this too; failing here means the whole push is
        // refused before any of it is applied.
        enveil_core::secret::validate_key(key)
            .map_err(|e| anyhow::anyhow!(".env:{line_number}: {e}"))?;

        let mut value = value.trim().to_string();
        if let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
            // A quoted value runs to its closing quote, across lines if need be.
            while closing_quote(&value, quote).is_none() {
                let Some((_, next)) = lines.next() else {
                    bail!(".env:{line_number}: unterminated {quote} quote in {key}");
                };
                value.push('\n');
                value.push_str(next);
            }
        }
        out.insert(key.to_string(), unquote(&value, line_number)?);
    }
    Ok(out)
}

/// Byte offset of the quote closing the value that `value` opens with.
fn closing_quote(value: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in value.char_indices().skip(1) {
        match c {
            // Single quotes are literal in the shell: no escapes inside them.
            '\\' if quote == '"' && !escaped => escaped = true,
            c if c == quote && !escaped => return Some(i),
            _ => escaped = false,
        }
    }
    None
}

fn unquote(value: &str, line_number: usize) -> Result<String> {
    let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        // Unquoted: an inline comment ends the value, the way a shell reads it.
        let end = value.find(" #").or_else(|| value.find("\t#"));
        return Ok(end.map_or(value, |i| &value[..i]).trim_end().to_string());
    };
    let close = closing_quote(value, quote).expect("parse reads to the closing quote");
    let rest = value[close + 1..].trim_start();
    if !(rest.is_empty() || rest.starts_with('#')) {
        bail!(".env:{line_number}: unexpected text after closing quote: {rest:?}");
    }
    let inner = &value[1..close];
    if quote == '\'' {
        return Ok(inner.to_string());
    }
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
    Ok(out)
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
    fn a_comment_after_a_quoted_value_is_not_part_of_it() {
        let parsed = parse("A=\"quoted\" # c\nB='single'  # c\n").unwrap();
        assert_eq!(parsed["A"], "quoted");
        assert_eq!(parsed["B"], "single");
    }

    #[test]
    fn a_quoted_value_may_span_lines() {
        let text = "\
KEY=\"-----BEGIN KEY-----
abc
-----END KEY-----\"
JSON='{
  \"a\": 1
}'
AFTER=x
";
        let parsed = parse(text).unwrap();
        assert_eq!(parsed["KEY"], "-----BEGIN KEY-----\nabc\n-----END KEY-----");
        assert_eq!(parsed["JSON"], "{\n  \"a\": 1\n}");
        assert_eq!(parsed["AFTER"], "x");
    }

    #[test]
    fn tolerates_a_bom_and_a_tab_after_export() {
        let parsed = parse("\u{feff}export\tA=1\nexported=2\n").unwrap();
        assert_eq!(parsed["A"], "1");
        assert_eq!(parsed["exported"], "2");
    }

    #[test]
    fn an_unterminated_quote_is_an_error() {
        assert!(parse("A=\"never closed\nB=1\n").is_err());
        assert!(parse("A=\"x\" trailing\n").is_err());
    }

    #[test]
    fn a_malformed_line_fails_the_push_rather_than_vanishing() {
        assert!(parse("NOT_AN_ASSIGNMENT").is_err());
        assert!(parse("has space=value").is_err());
        assert!(parse("1LEADING=value").is_err());
    }
}
