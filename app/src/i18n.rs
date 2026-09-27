//! English source strings and locale-independent formatting helpers.
//!
//! enveil ships English only. `tr` is the identity function, kept so the call
//! sites inherited from the template stay put; swap in a catalog here if the
//! product ever needs a second language.

pub fn tr(text: &str) -> String {
    text.to_owned()
}

pub fn date(value: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|date| {
            date.with_timezone(&chrono::Utc)
                .format("%m/%d/%Y %H:%M UTC")
                .to_string()
        })
        .unwrap_or_else(|_| value.to_owned())
}

pub fn number(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats_numbers_and_passes_text_through() {
        assert_eq!(tr("Settings"), "Settings");
        assert_eq!(number(1), "1");
        assert_eq!(number(1234), "1,234");
        assert_eq!(number(1234567), "1,234,567");
    }
}
