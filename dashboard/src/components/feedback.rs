use dioxus::prelude::*;
use dioxus_free_icons::{icons::bs_icons::BsCode, Icon};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Feedback {
    id: String,
    title: String,
    description: String,
    votes: i32,
    voted_by_user: bool,
}

#[component]
pub fn FeedbackTable() -> Element {
    let mut feedbacks = use_signal(|| {
        vec![
            Feedback {
                id: "1".to_string(),
                title: "Add dark mode support".to_string(),
                description: "It would be great to have dark mode for late night browsing"
                    .to_string(),
                votes: 24,
                voted_by_user: false,
            },
            Feedback {
                id: "2".to_string(),
                title: "Improve mobile responsiveness".to_string(),
                description: "The app is hard to use on small screens".to_string(),
                votes: 18,
                voted_by_user: false,
            },
            Feedback {
                id: "3".to_string(),
                title: "Add keyboard shortcuts".to_string(),
                description: "Power users would benefit from keyboard shortcuts".to_string(),
                votes: 12,
                voted_by_user: false,
            },
        ]
    });

    let mut new_feedback_title = use_signal(String::new);
    let mut new_feedback_description = use_signal(String::new);
    let mut sorting_option = use_signal(|| "most_votes".to_string()); // most_votes, newest

    let submit_new_feedback = move || {
        let title = new_feedback_title.peek().clone();
        let description = new_feedback_description.peek().clone();

        if !title.trim().is_empty() {
            feedbacks.with_mut(|items| {
                let new_id = (items.len() + 1).to_string();
                items.push(Feedback {
                    id: new_id,
                    title,
                    description,
                    votes: 0,
                    voted_by_user: false,
                });
            });

            new_feedback_title.set("".to_string());
            new_feedback_description.set("".to_string());
        }
    };

    let sorted_feedbacks = move || {
        let mut items = feedbacks.read().clone();
        match sorting_option().as_str() {
            "most_votes" => items.sort_by(|a, b| b.votes.cmp(&a.votes)),
            "newest" => items.sort_by(|a, b| b.id.cmp(&a.id)),
            _ => {}
        }
        items
    };

    rsx! {
        div { class: "bg-base-100 p-4 rounded-lg shadow-lg max-w-3xl mx-auto",
            h1 { class: "text-2xl font-bold text-center mb-6", "Feedback" }
            // Sorting options
            div { class: "flex justify-end mb-4",
                select {
                    class: "select select-bordered select-sm",
                    value: "{sorting_option}",
                    oninput: move |evt| sorting_option.set(evt.value()),

                    option { value: "most_votes", "Most Votes" }
                    option { value: "newest", "Newest" }
                }
            }

            // Feedback items
            ul { class: "list mb-8",
                for item in sorted_feedbacks() {
                    li { class: "list-row bg-base-200 p-4 rounded-lg",
                        // Vote button
                        div {
                            button { class: "btn btn-outline min-h-16 px-2 flex flex-col items-center justify-center",
                                span { class: "text-xl", "▲" }
                                span { class: "font-bold", "{item.votes}" }
                            }
                        }
                        // Content
                        div {
                            h3 { class: "font-bold text-lg",
                                a { href: "https://google.de", "{item.title}" }
                            }
                            p { class: "text-sm opacity-80", "{item.description}" }
                        }
                        button { class: "btn btn-square btn-ghost",
                            svg {
                                "viewBox": "0 0 24 24",
                                xmlns: "http://www.w3.org/2000/svg",
                                class: "size-[1.2em]",
                                g {
                                    "stroke-width": "2",
                                    fill: "none",
                                    "stroke-linecap": "round",
                                    "stroke-linejoin": "round",
                                    stroke: "currentColor",
                                    path { d: "M6 3L20 12 6 21 6 3z" }
                                }
                            }
                        }
                    }
                }
            }
            // New feedback form
            div { class: "bg-base-200 p-4 rounded-lg",
                h2 { class: "text-lg font-bold mb-2", "Suggest new idea" }
                div { class: "form-control mb-3",
                    input {
                        class: "input input-bordered w-full",
                        placeholder: "Title",
                        value: "{new_feedback_title}",
                        oninput: move |evt| new_feedback_title.set(evt.value().clone()),
                    }
                }
                div { class: "form-control mb-3",
                    textarea {
                        class: "textarea textarea-bordered w-full",
                        placeholder: "Description (optional)",
                        value: "{new_feedback_description}",
                        oninput: move |evt| new_feedback_description.set(evt.value().clone()),
                    }
                }
                div { class: "flex justify-end",
                    button { class: "btn btn-primary", "Submit feedback" }
                }
            }
        }
    }
}
