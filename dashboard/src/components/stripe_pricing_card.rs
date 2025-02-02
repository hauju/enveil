use std::str::FromStr;

use dioxus::prelude::*;

#[derive(Debug, Props, Clone, PartialEq)]
pub struct StripeProductCardProps {
    pub name: String,
    pub description: String,
    pub price: f64,
    pub features: Vec<String>,
}

#[component]
pub fn StripeProductCard(props: StripeProductCardProps) -> Element {
    let navigator = use_navigator();
    let subscription = use_resource(move || get_stripe_product());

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
        match unsubscribe().await {
            Ok(_) => {
                // subscription.reload();
            }
            Err(e) => {
                tracing::error!("{:?}", e);
            }
        }
    };

    let subscribe_button = match subscription() {
        Some(Ok((true, _))) => rsx! {
            button { class: "btn btn-danger", onclick: onclick_unsubscribe, "Unsubscribe" }
        },
        _ => rsx! {
            button { class: "btn btn-primary", onclick: onclick_subscribe, "Subscribe" }
        },
    };

    rsx! {
        p { "Hello" }

        {subscribe_button}
    }
}

#[component]
pub fn StripePricingCard() -> Element {
    let navigator = use_navigator();
    let subscription = use_resource(move || get_stripe_product());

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
        match unsubscribe().await {
            Ok(_) => {
                // subscription.reload();
            }
            Err(e) => {
                tracing::error!("{:?}", e);
            }
        }
    };

    let subscribe_button = match subscription() {
        Some(Ok((true, _))) => rsx! {
            button { class: "btn btn-danger", onclick: onclick_unsubscribe, "Unsubscribe" }
        },
        _ => rsx! {
            button { class: "btn btn-primary", onclick: onclick_subscribe, "Subscribe" }
        },
    };

    rsx! {
        p { "Hello" }

        {subscribe_button}
    }
}

const PRICE_ID: &'static str = "price_1Qn3h8RuddypHBzn9qpuK8rm";
const CUSTOMER_ID: &'static str = "cus_RgQkmXvx4XitqT";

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

#[server(GetProducts)]
async fn get_products() -> Result<(), ServerFnError> {
    use stripe::*;
    let secret_key = std::env::var("STRIPE_SECRET_KEY").expect("STRIPE_SECRET_KEY is not set");
    let client = Client::new(secret_key);
    // Retrieve all active products
    let params = stripe::ListProducts {
        active: Some(true),
        ..Default::default()
    };
    let products = Product::list(&client, &params).await?;

    Ok(())
}

#[server(GetStripeProduct)]
async fn get_stripe_product() -> Result<(bool, String), ServerFnError> {
    use stripe::{Client, CustomerId, ListSubscriptions, Subscription};
    let secret_key = std::env::var("STRIPE_SECRET_KEY").expect("STRIPE_SECRET_KEY is not set");
    let client = Client::new(secret_key);

    let customer_id = CustomerId::from_str(CUSTOMER_ID).unwrap();

    let params = ListSubscriptions {
        customer: Some(customer_id),
        ..Default::default()
    };
    let subscriptions = Subscription::list(&client, &params).await?.data;

    if subscriptions.is_empty() {
        return Ok((false, "No subscriptions found".to_string()));
    }

    tracing::info!("{:?}", subscriptions);

    Ok((true, "Hello".to_string()))
}

#[server(StripeUnsubscribe)]
async fn unsubscribe() -> Result<(), ServerFnError> {
    use stripe::{
        CancelSubscription, Client, CustomerId, ListSubscriptions, Subscription, SubscriptionId,
    };
    let secret_key = std::env::var("STRIPE_SECRET_KEY").expect("STRIPE_SECRET_KEY is not set");
    let client = Client::new(secret_key);

    let customer_id = CustomerId::from_str(CUSTOMER_ID).unwrap();

    let params = ListSubscriptions {
        customer: Some(customer_id),
        ..Default::default()
    };
    let subscription_list = Subscription::list(&client, &params).await?;
    let subscription_id = SubscriptionId::from_str(&subscription_list.data[0].id).unwrap();

    let params = CancelSubscription {
        invoice_now: Some(false),
        prorate: Some(false),
        cancellation_details: None,
    };

    let _ = Subscription::cancel(&client, &subscription_id, params).await?;

    Ok(())
}
