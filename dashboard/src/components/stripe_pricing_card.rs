use std::str::FromStr;

use dioxus::prelude::*;
use dioxus_free_icons::{icons::fi_icons::FiCheck, Icon};
use serde::{Deserialize, Serialize};

#[derive(Debug, Props, Clone, PartialEq, Serialize, Deserialize)]
pub struct StripeProductCardProps {
    pub price_id: String,
    pub name: String,
    pub description: String,
    pub price: f64,
    pub features: Vec<String>,
}

#[component]
fn StripeProductCard(props: StripeProductCardProps) -> Element {
    let navigator = use_navigator();
    let mut subscription_id = use_signal(String::new);
    let mut is_active_signal = use_signal(|| false);

    let mut subscription = use_resource(move || async move {
        let result = get_stripe_product().await;
        tracing::info!("Fetching stripe product...");
        let (is_active, id) = match result {
            Ok((is_active, subscription_id)) => (is_active, subscription_id),
            _ => (false, "".to_string()),
        };
        subscription_id.set(id);
        is_active_signal.set(is_active);
    });

    let onclick_subscribe = move |_| async move {
        match checkout().await {
            Ok(url) => {
                navigator.push(url);
            }
            Err(e) => {
                tracing::error!("{:?}", e);
            }
        }
    };

    let onclick_unsubscribe = move |_| async move {
        match unsubscribe(subscription_id()).await {
            Ok(_) => {
                subscription.restart();
            }
            Err(e) => {
                tracing::error!("{:?}", e);
            }
        }
    };

    let subscribe_button = if is_active_signal() {
        rsx! {
            button {
                class: "btn btn-block btn-danger",
                onclick: onclick_unsubscribe,
                "Unsubscribe"
            }
        }
    } else {
        rsx! {
            button {
                class: "btn btn-block btn-primary",
                onclick: onclick_subscribe,
                "Subscribe"
            }
        }
    };

    rsx! {

        div { class: "card w-80 bg-base-300 shadow-sm",
            div { class: "card-body",

                div { class: "flex justify-between",
                    h2 { class: "text-3xl font-bold", {props.name} }
                    span { class: "text-xl", {format!("{:.2} €/mo", props.price)} }
                }
                span { class: "text-sm text-base-content/50", {props.description} }
                ul { class: "mt-6 flex flex-col gap-2 text-xs",
                    for feature in props.features.iter() {
                        li { class: "join gap-2",
                            Icon {
                                class: "size-4",
                                fill: "green",
                                icon: FiCheck,
                            }
                            span { "{feature}" }
                        }
                    }
                }
                div { class: "mt-6", {subscribe_button} }
            }
        }
    }
}

#[component]
pub fn StripeProductCards() -> Element {
    let products = use_server_future(get_products)?;

    let cards = match products() {
        Some(Ok(cards)) => cards,
        _ => vec![],
    };

    rsx! {
        div { class: "grid gap-8 mb-6 lg:mb-16 md:grid-cols-2 justify-items-center",
            for card in cards.iter() {
                StripeProductCard {
                    name: card.name.clone(),
                    description: card.description.clone(),
                    price_id: card.price_id.clone(),
                    price: card.price,
                    features: card.features.clone(),
                }
            }
        }
    }
}

const PRICE_ID: &'static str = "price_1Qn3h8RuddypHBzn9qpuK8rm";
const CUSTOMER_ID: &'static str = "cus_RgQkmXvx4XitqT";

#[server(GetProducts)]
async fn get_products() -> Result<Vec<StripeProductCardProps>, ServerFnError> {
    use stripe::*;
    let secret_key = std::env::var("STRIPE_SECRET_KEY").expect("STRIPE_SECRET_KEY is not set");
    let client = Client::new(secret_key);
    // Retrieve all active products
    let params = stripe::ListProducts {
        active: Some(true),
        ..Default::default()
    };
    let products = Product::list(&client, &params).await?;
    let mut cards = vec![];
    for product in products.data {
        let price_id = product.default_price.unwrap_or_default().id();
        let price = Price::retrieve(&client, &price_id, &[]).await?;

        // Display the price in eur with decimal point
        let price_eur = price.unit_amount.unwrap_or_default() as f64 / 100.0;
        // println!("Price: {:.2} EUR", price_eur);

        let features = product.features.unwrap_or_default();

        // Product Card
        let product_card = StripeProductCardProps {
            name: product.name.unwrap_or_default(),
            description: product.description.unwrap_or_default(),
            price_id: price_id.to_string(),
            price: price_eur,
            features: features
                .iter()
                .map(|f| f.name.clone().unwrap_or_default())
                .collect(),
        };
        cards.push(product_card);
    }

    Ok(cards)
}

#[server(GetStripeProduct)]
async fn get_stripe_product() -> Result<(bool, String), ServerFnError> {
    use stripe::SubscriptionStatus;
    use stripe::{Client, CustomerId, ListSubscriptions, Subscription};
    let secret_key = std::env::var("STRIPE_SECRET_KEY").expect("STRIPE_SECRET_KEY is not set");
    let client = Client::new(secret_key);

    let customer_id = CustomerId::from_str(CUSTOMER_ID).unwrap();

    let params = ListSubscriptions {
        customer: Some(customer_id),
        ..Default::default()
    };
    let subscriptions = Subscription::list(&client, &params).await?.data;

    // Return subscription id if active subscription available
    if let Some(active_subscription) = subscriptions
        .iter()
        .find(|s| s.status == SubscriptionStatus::Active)
    {
        tracing::info!(" Active subscription {:?}", active_subscription.id);
        return Ok((true, active_subscription.id.to_string()));
    }

    Ok((false, "".to_string()))
}

#[server(StripeCheckout)]
async fn checkout() -> Result<String, ServerFnError> {
    use stripe::{
        CheckoutSession, CheckoutSessionMode, Client, CreateCheckoutSession,
        CreateCheckoutSessionLineItems, CustomerId,
    };
    let secret_key = std::env::var("STRIPE_SECRET_KEY").expect("STRIPE_SECRET_KEY is not set");
    let client = Client::new(secret_key);

    let customer_id = CustomerId::from_str(CUSTOMER_ID).unwrap();

    let params = CreateCheckoutSession {
        success_url: Some("http://localhost:8080/success"),
        cancel_url: Some("http://localhost:8080/cancel"),
        customer: Some(customer_id),
        mode: Some(CheckoutSessionMode::Subscription),
        line_items: Some(vec![CreateCheckoutSessionLineItems {
            quantity: Some(1),
            price: Some(PRICE_ID.to_string()),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let checkout_session = CheckoutSession::create(&client, params).await?;
    if let Some(url) = checkout_session.url {
        return Ok(url);
    } else {
        return Err(ServerFnError::new("No url found"));
    }
}

#[server(StripeUnsubscribe)]
async fn unsubscribe(subscription_id: String) -> Result<(), ServerFnError> {
    use stripe::{CancelSubscription, Client, Subscription, SubscriptionId};
    let secret_key = std::env::var("STRIPE_SECRET_KEY").expect("STRIPE_SECRET_KEY is not set");
    let client = Client::new(secret_key);

    // let customer_id = CustomerId::from_str(CUSTOMER_ID).unwrap();

    let subscription_id = SubscriptionId::from_str(&subscription_id).unwrap();

    let params = CancelSubscription {
        invoice_now: Some(false),
        prorate: Some(false),
        cancellation_details: None,
    };

    let _ = Subscription::cancel(&client, &subscription_id, params).await?;

    Ok(())
}
