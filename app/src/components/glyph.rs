use dioxus::prelude::*;

/// The few icons oxidt-icons 0.1.0 lacks, drawn on its 20 × 20 grid. `terminal` is
/// in its next release.
#[component]
pub fn Glyph(name: &'static str, size: u32) -> Element {
    let path = match name {
        "lock-open" => "M4 8.5h12v9H4zM6 8V6a4 4 0 0 1 7.7-1.5M10 11.5v3",
        "terminal" => "M2.5 4.5 8 10l-5.5 5.5M10.5 15.5h7",
        "pause" => "M7 4.5v11M13 4.5v11",
        _ => "M6.5 4 15 10l-8.5 6z", // play
    };
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 20 20",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.65",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            "aria-hidden": "true",
            path { d: path }
        }
    }
}
