//! Public company details included in both the server and browser builds.
//! Edit these before publishing. Never put credentials or private data here.

#[derive(Clone, Copy, PartialEq)]
pub struct CompanyDetails {
    pub business_name: &'static str,
    pub address_lines: &'static [&'static str],
    pub email: Option<&'static str>,
    pub phone: Option<&'static str>,
    pub represented_by: Option<&'static str>,
    pub register: Option<&'static str>,
    pub vat_id: Option<&'static str>,
}

#[rustfmt::skip]
pub const COMPANY: CompanyDetails = CompanyDetails {
    business_name: "[Your legal business name]",
    address_lines: &["[Street and number]", "[Postal code, city]", "[Country]"],
    email: Some("hello@enveil.dev"),
    phone: None,
    represented_by: None,
    register: None,
    vat_id: None,
};

// Set false after replacing the sample content with your product's legal text.
pub const LEGAL_CONTENT_IS_PLACEHOLDER: bool = true;
pub const LEGAL_UPDATED: &str = "September 2026";
