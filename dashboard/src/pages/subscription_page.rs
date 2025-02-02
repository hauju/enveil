use dioxus::prelude::*;

use crate::components::StripeProductCards;
#[component]
pub fn SubscriptionPage() -> Element {
    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            div { class: "flex justify-between mb-4",
                h2 { class: "text-2xl font-bold", "Subscription" }
            }
            StripeProductCards {}
        }
    }
}
