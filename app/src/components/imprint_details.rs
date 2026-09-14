use dioxus::prelude::*;

use crate::company::CompanyDetails;

/// Company facts only. Add product-specific disclosures in the Impressum page.
#[component]
pub fn ImprintDetails(company: CompanyDetails) -> Element {
    rsx! {
        h2 { {crate::i18n::tr("Operator")} }
        address { class: "not-italic break-words",
            p {
                strong { "{company.business_name}" }
                for (index, line) in company.address_lines.iter().enumerate() {
                    br { key: "{index}" }
                    "{line}"
                }
            }
        }
        h2 { {crate::i18n::tr("Contact")} }
        if let Some(email) = company.email {
            p { a { href: "mailto:{email}", class: "link break-words", "{email}" } }
        } else {
            p { "[Add your contact email]" }
        }
        if let Some(phone) = company.phone {
            p { {crate::i18n::tr("Phone: {phone}").replace("{phone}", phone)} }
        }
        if let Some(representative) = company.represented_by {
            h2 { {crate::i18n::tr("Represented by")} }
            p { "{representative}" }
        }
        if let Some(register) = company.register {
            h2 { {crate::i18n::tr("Registration")} }
            p { "{register}" }
        }
        if let Some(vat_id) = company.vat_id {
            h2 { {crate::i18n::tr("VAT ID")} }
            p { "{vat_id}" }
        }
    }
}
