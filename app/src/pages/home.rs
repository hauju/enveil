use dioxus::prelude::*;
use dioxus_free_icons::{Icon, icons::ld_icons::*};

use crate::pages::coming_soon::ComingSoon;
use crate::routes::Route;
use crate::waitlist::use_site_flags;

const REPO_URL: &str = "https://github.com/hauju/enveil";

/// Landing page, or the coming-soon page while `COMING_SOON=true`.
#[component]
pub fn Home() -> Element {
    if use_site_flags().coming_soon {
        return rsx! { ComingSoon {} };
    }

    rsx! {
        Hero {}
        Problem {}
        Running {}
        Features {}
        HowItWorks {}
        Limits {}
        FinalCta {}
    }
}

#[component]
fn Hero() -> Element {
    let mut paused = use_signal(|| false);
    let mut tab = use_signal(|| 0usize);
    // Started from an effect rather than `onmounted`, which does not reliably
    // fire for an element that was hydrated from server-rendered HTML.
    use_effect(|| {
        document::eval(include_str!("../../assets/hero-vault.js"));
    });
    use_drop(|| {
        // Only once the canvas is really gone, checked after the DOM update:
        // during hydration the old instance can drop after the new one
        // mounted, and must not stop it.
        document::eval(
            "setTimeout(() => { if (!document.getElementById('vault-particles')) window.__enveilHeroCleanup?.(); });",
        );
    });
    let (_, command, result) = COMMANDS[tab()];

    rsx! {
        section { class: "vault-hero", "aria-labelledby": "hero-title",
            canvas { id: "vault-particles", class: "vault-particles", "aria-hidden": "true" }
            div { class: "vault-shade", "aria-hidden": "true" }
            Wires {}

            div { class: "vault-copy",
                div { class: "landing-hero-rise",
                    Bracketed {
                        span { class: "vault-pill",
                            span { class: "inline-block w-1.5 h-1.5 rounded-full bg-success" }
                            {crate::i18n::tr("Open source · self-hosted · Rust")}
                        }
                    }
                }
                h1 { id: "hero-title", class: "landing-hero-rise hero-delay-1",
                    {crate::i18n::tr("Secrets for you.")}
                    span { {crate::i18n::tr("Leashes for your agents.")} }
                }
                p { class: "vault-lede landing-hero-rise hero-delay-2",
                    {crate::i18n::tr("One self-hosted store instead of scattered .env files. You sign in; every AI agent and CI job gets its own identity — scoped, read-limited, audited, revocable.")}
                }

                div { class: "landing-hero-rise hero-delay-3 w-full",
                    Bracketed {
                        div { class: "vault-command",
                            div { class: "vault-command-line",
                                span { class: "text-primary select-none", "$ " }
                                span { "{command}" }
                                span { class: "vault-caret", "aria-hidden": "true" }
                            }
                            div { class: "vault-command-result", "{result}" }
                            div { class: "vault-tabs", role: "tablist",
                                for (i, (label, _, _)) in COMMANDS.iter().enumerate() {
                                    button {
                                        key: "{label}",
                                        r#type: "button",
                                        role: "tab",
                                        class: if tab() == i { "vault-tab vault-tab-active" } else { "vault-tab" },
                                        "aria-selected": "{tab() == i}",
                                        onclick: move |_| tab.set(i),
                                        "{label}"
                                    }
                                }
                                Link {
                                    to: Route::LoginPage { redirect_url: "/dashboard".to_string() },
                                    class: "vault-go",
                                    "aria-label": "Open the dashboard",
                                    Icon { icon: LdArrowRight, width: 16, height: 16 }
                                }
                            }
                        }
                    }
                }
                p { class: "vault-caption landing-hero-rise hero-delay-4",
                    a { href: REPO_URL, class: "link link-hover", {crate::i18n::tr("Self-host from GitHub")} }
                    " · "
                    Link {
                        to: Route::DocsPage { slug: vec!["getting-started".into(), "introduction".into()] },
                        class: "link link-hover",
                        {crate::i18n::tr("Read the docs")}
                    }
                    " · "
                    {crate::i18n::tr("No values ever on screen")}
                }
            }

            button {
                class: "vault-motion-toggle",
                r#type: "button",
                "aria-pressed": "{paused}",
                onclick: move |_| {
                    let next = !paused();
                    paused.set(next);
                    document::eval(&format!(
                        "document.getElementById('vault-particles')?.dispatchEvent(new CustomEvent('enveil-motion', {{ detail: {next} }}));"
                    ));
                },
                if paused() {
                    Icon { icon: LdPlay, width: 14, height: 14 }
                    {crate::i18n::tr("Resume motion")}
                } else {
                    Icon { icon: LdPause, width: 14, height: 14 }
                    {crate::i18n::tr("Pause motion")}
                }
            }
        }
    }
}

/// Hero command bar tabs: label, command, what it answers with.
const COMMANDS: [(&str, &str, &str); 4] = [
    (
        "Run",
        "enveil run -- dx serve",
        "12 secrets injected · 0 files written",
    ),
    (
        "Import",
        "enveil import",
        ".env → dev · .env.production → prod · .env.example skipped",
    ),
    (
        "Rollback",
        "enveil rollback STRIPE_KEY 3",
        "restored version 3 · value never shown",
    ),
    (
        "Audit",
        "enveil history DATABASE_URL",
        "v4 · agent claude-dev · 2 min ago · no value fetched",
    ),
];

/// Corner brackets around an element, the way a viewfinder frames a subject.
#[component]
fn Bracketed(children: Element) -> Element {
    rsx! {
        div { class: "vault-bracketed",
            span { class: "vault-corner vault-corner-tl" }
            span { class: "vault-corner vault-corner-tr" }
            span { class: "vault-corner vault-corner-bl" }
            span { class: "vault-corner vault-corner-br" }
            {children}
        }
    }
}

/// Who puts secrets in (left) and who takes them out (right), wired through
/// the vault in the middle.
#[component]
fn Wires() -> Element {
    rsx! {
        div { class: "vault-wires", "aria-hidden": "true",
            svg {
                view_box: "0 0 100 100",
                preserve_aspect_ratio: "none",
                for d in [
                    "M 7 27 C 22 27, 24 50, 38 50",
                    "M 10 50 L 38 50",
                    "M 7 73 C 22 73, 24 50, 38 50",
                    "M 62 50 C 76 50, 78 27, 93 27",
                    "M 62 50 L 90 50",
                    "M 62 50 C 76 50, 78 73, 93 73",
                ] {
                    path { class: "vault-wire", d: "{d}" }
                    path { class: "vault-wire-flow", d: "{d}" }
                }
            }
            Node { side: "left", top: "27%", icon: rsx! { Icon { icon: LdUser, width: 16, height: 16 } }, label: "you", detail: "keychain login" }
            Node { side: "left", top: "50%", icon: rsx! { Icon { icon: LdFileText, width: 16, height: 16 } }, label: ".env", detail: "enveil import" }
            Node { side: "left", top: "73%", icon: rsx! { Icon { icon: LdLayoutDashboard, width: 16, height: 16 } }, label: "dashboard", detail: "rotate · roll back" }
            Node { side: "right", top: "27%", icon: rsx! { Icon { icon: LdBot, width: 16, height: 16 } }, label: "claude-dev", detail: "dev · 600/min" }
            Node { side: "right", top: "50%", icon: rsx! { Icon { icon: LdTerminal, width: 16, height: 16 } }, label: "enveil run", detail: "nothing on disk" }
            Node { side: "right", top: "73%", icon: rsx! { Icon { icon: LdGithub, width: 16, height: 16 } }, label: "github actions", detail: "oidc · single use" }
        }
    }
}

#[component]
fn Node(
    side: &'static str,
    top: &'static str,
    icon: Element,
    label: &'static str,
    detail: &'static str,
) -> Element {
    rsx! {
        div { class: "vault-node vault-node-{side}", style: "top: {top}",
            span { class: "vault-node-icon", {icon} }
            span { class: "flex flex-col leading-tight",
                span { class: "text-base-content/90", "{label}" }
                span { class: "text-base-content/45", "{detail}" }
            }
        }
    }
}

/// "The whole thing, running": the terminal demo, below the hero.
#[component]
fn Running() -> Element {
    rsx! {
        section { class: "container mx-auto px-4 py-24 max-w-4xl",
            h2 { class: "text-3xl sm:text-4xl font-black tracking-tight mb-4 text-center",
                {crate::i18n::tr("This is the whole thing, ")}
                span { class: "text-primary", {crate::i18n::tr("running.")} }
            }
            p { class: "text-base-content/60 text-center max-w-xl mx-auto mb-12",
                {crate::i18n::tr("Import once, then prefix your commands. Values stay on the server; the page and the terminal only ever show key names.")}
            }
            Bracketed { Terminal {} }
        }
    }
}

/// The hero demo: what a day with enveil looks like, values never on screen.
#[component]
fn Terminal() -> Element {
    rsx! {
        div { class: "ox-terminal",
            div { class: "ox-terminal-bar",
                span { class: "ox-dot" }
                span { class: "ox-dot" }
                span { class: "ox-dot" }
                span { class: "ml-3 text-base-content/40", "~/projects/stepshots" }
            }
            div { class: "ox-terminal-body",
                Line { cmd: "enveil import", }
                Out { "== .env            → stepshots/dev" }
                Out { "== .env.production → stepshots/prod" }
                Out { "== .env.example    skipped" }
                Line { cmd: "enveil list" }
                div { class: "ox-out flex items-center gap-3",
                    span { "DATABASE_URL" }
                    span { class: "ox-redact w-28" }
                }
                div { class: "ox-out flex items-center gap-3",
                    span { "STRIPE_KEY  " }
                    span { class: "ox-redact w-20" }
                }
                Line { cmd: "enveil run -- dx serve" }
                Out { "serving on http://127.0.0.1:8080 · 0 files written" }
                div { class: "ox-out mt-3 pt-3 border-t border-base-300/60 text-warning",
                    "audit  agent claude-dev  read 12 secrets  "
                    span { class: "text-error", "throttled at 600/min" }
                }
            }
        }
    }
}

#[component]
fn Line(cmd: &'static str) -> Element {
    rsx! {
        div { class: "ox-line",
            span { class: "text-primary select-none", "$ " }
            span { "{cmd}" }
        }
    }
}

#[component]
fn Out(children: Element) -> Element {
    rsx! {
        div { class: "ox-out", {children} }
    }
}

#[component]
fn Problem() -> Element {
    rsx! {
        section { class: "border-y border-base-300 bg-base-200/40",
            div { class: "container mx-auto px-4 py-16 max-w-6xl",
                p { class: "font-mono text-xs uppercase tracking-[0.2em] text-base-content/50 mb-8",
                    {crate::i18n::tr("the .env problem, now with agents")}
                }
                div { class: "grid md:grid-cols-3 gap-8",
                    ProblemItem {
                        title: "Your .env is in the context window",
                        body: "A coding agent that can read your repo can read .env — and paste it into a prompt, a log, or a pull request.",
                    }
                    ProblemItem {
                        title: "One token means everything",
                        body: "Hand an agent your personal token and it holds your reach across every project, with nothing slowing it down.",
                    }
                    ProblemItem {
                        title: "Nobody knows who read what",
                        body: "When a key leaks, the first question is who had it. With files, the answer is everyone and every backup.",
                    }
                }
            }
        }
    }
}

#[component]
fn ProblemItem(title: &'static str, body: &'static str) -> Element {
    rsx! {
        div {
            h3 { class: "font-bold text-lg mb-2", {crate::i18n::tr(title)} }
            p { class: "text-base-content/60 leading-relaxed", {crate::i18n::tr(body)} }
        }
    }
}

#[component]
fn Features() -> Element {
    rsx! {
        section { class: "container mx-auto px-4 py-24 max-w-6xl",
            h2 { class: "text-3xl sm:text-4xl font-black tracking-tight mb-4 max-w-2xl",
                {crate::i18n::tr("An agent is not a user. enveil does not pretend it is.")}
            }
            p { class: "text-base-content/60 max-w-2xl mb-14",
                {crate::i18n::tr("Every design choice starts from the same question: what happens when the thing holding the credential is running unattended?")}
            }

            div { class: "grid md:grid-cols-6 gap-4",
                FeatureCard {
                    span: "md:col-span-4",
                    icon: rsx! { Icon { icon: LdBot, width: 22, height: 22 } },
                    title: "Machine identities with read budgets",
                    body: "Each agent gets a token scoped to the environments it needs, with its own expiry and a limit on secrets read per minute and per hour. Going over is refused and recorded — a runaway loop shows up in the trail instead of draining prod.",
                    code: "agent claude-dev · stepshots/dev · read · 600/min",
                }
                FeatureCard {
                    span: "md:col-span-2",
                    icon: rsx! { Icon { icon: LdTerminal, width: 22, height: 22 } },
                    title: "Nothing on disk",
                    body: "enveil run puts secrets into the child process and writes no file.",
                    code: "enveil run -- cargo test",
                }
                FeatureCard {
                    span: "md:col-span-2",
                    icon: rsx! { Icon { icon: LdGitBranch, width: 22, height: 22 } },
                    title: "CI without stored tokens",
                    body: "GitHub Actions proves who it is with its OIDC token. Each one is exchanged once, for an identity that expires in minutes.",
                    code: "permissions: id-token: write",
                }
                FeatureCard {
                    span: "md:col-span-4",
                    icon: rsx! { Icon { icon: LdLockKeyhole, width: 22, height: 22 } },
                    title: "Encryption that knows where it lives",
                    body: "Values are sealed under a per-project key and bound to their project, environment and name — ciphertext copied from prod into dev fails to decrypt. The master key rotates with one command, without re-encrypting a single value.",
                    code: "enveil-server rotate-master-key",
                }
                FeatureCard {
                    span: "md:col-span-3",
                    icon: rsx! { Icon { icon: LdFileLock, width: 22, height: 22 } },
                    title: "Every read is on the record",
                    body: "The audit write sits inside the decrypt. If it cannot be recorded, the value is not returned.",
                    code: "read · who · what · when · from where",
                }
                FeatureCard {
                    span: "md:col-span-3",
                    icon: rsx! { Icon { icon: LdHistory, width: 22, height: 22 } },
                    title: "Undo without looking",
                    body: "Every write keeps the old value. Roll back a bad rotation without the credential ever being shown.",
                    code: "enveil rollback STRIPE_KEY 3",
                }
            }
        }
    }
}

#[component]
fn FeatureCard(
    span: &'static str,
    icon: Element,
    title: &'static str,
    body: &'static str,
    code: &'static str,
) -> Element {
    rsx! {
        div { class: "card card-elevated card-hover bg-base-200 h-full min-w-0 {span}",
            div { class: "card-body gap-3",
                span { class: "icon-animate inline-flex items-center justify-center w-11 h-11 rounded-xl bg-primary/10 text-primary",
                    {icon}
                }
                h3 { class: "card-title text-lg", {crate::i18n::tr(title)} }
                p { class: "text-base-content/60 text-sm leading-relaxed flex-1", {crate::i18n::tr(body)} }
                code { class: "mt-2 block font-mono text-xs text-base-content/50 bg-base-100 border border-base-300 rounded-lg px-3 py-2 overflow-x-auto whitespace-nowrap",
                    "{code}"
                }
            }
        }
    }
}

#[component]
fn HowItWorks() -> Element {
    rsx! {
        section { class: "border-t border-base-300 bg-base-200/40",
            div { class: "container mx-auto px-4 py-24 max-w-6xl",
                h2 { class: "text-3xl sm:text-4xl font-black tracking-tight mb-14",
                    {crate::i18n::tr("From twenty .env files to one command.")}
                }
                div { class: "grid md:grid-cols-3 gap-8",
                    Step {
                        n: "01",
                        title: "Sign in once",
                        body: "Browser login; the token goes to your OS keychain, never a file.",
                        cmd: "enveil login",
                    }
                    Step {
                        n: "02",
                        title: "Move a project in",
                        body: ".env goes to dev, .env.production to prod. Templates are skipped.",
                        cmd: "enveil init --create && enveil import",
                    }
                    Step {
                        n: "03",
                        title: "Run with it",
                        body: "Delete the files. Prefix the command instead.",
                        cmd: "enveil run -- dx serve",
                    }
                }
            }
        }
    }
}

#[component]
fn Step(n: &'static str, title: &'static str, body: &'static str, cmd: &'static str) -> Element {
    rsx! {
        div { class: "relative min-w-0",
            span { class: "font-mono text-5xl font-black text-primary/20 leading-none", "{n}" }
            h3 { class: "font-bold text-lg mt-3 mb-2", {crate::i18n::tr(title)} }
            p { class: "text-base-content/60 mb-4 leading-relaxed", {crate::i18n::tr(body)} }
            code { class: "block font-mono text-sm bg-base-100 border border-base-300 rounded-lg px-3 py-2 overflow-x-auto whitespace-nowrap",
                span { class: "text-primary select-none", "$ " }
                "{cmd}"
            }
        }
    }
}

/// Said plainly, because the people this is for will check.
#[component]
fn Limits() -> Element {
    rsx! {
        section { class: "container mx-auto px-4 py-24 max-w-3xl",
            div { class: "rounded-2xl border border-warning/30 bg-warning/5 p-8",
                p { class: "font-mono text-xs uppercase tracking-[0.2em] text-warning mb-4",
                    {crate::i18n::tr("where the boundary is")}
                }
                p { class: "text-lg leading-relaxed mb-4",
                    {crate::i18n::tr("With enveil run --proxy, secret values stay on the server. The local adapter holds placeholders and forwards requests; the server injects credentials only for their allowed HTTPS hosts. Substitution covers headers and the URL, not request bodies.")}
                }
                p { class: "text-base-content/60 leading-relaxed",
                    {crate::i18n::tr("Give agents a proxy-only identity so they can use credentials without fetching them. Choose allowed hosts carefully: an upstream can still return a secret in its response, and proxy access still permits actions at that upstream.")}
                }
            }
        }
    }
}

#[component]
fn FinalCta() -> Element {
    rsx! {
        section { class: "relative overflow-hidden border-t border-base-300",
            div { class: "landing-hero-glow" }
            div { class: "container relative mx-auto px-4 py-24 max-w-3xl text-center",
                h2 { class: "text-3xl sm:text-5xl font-black tracking-tight mb-5",
                    {crate::i18n::tr("Your secrets, on your server.")}
                }
                p { class: "text-base-content/60 text-lg mb-10",
                    {crate::i18n::tr("Rust, PostgreSQL, one container. Open source, built on the Oxidt kit.")}
                }
                div { class: "flex flex-col sm:flex-row justify-center gap-3",
                    a {
                        href: REPO_URL,
                        class: "btn btn-primary btn-lg btn-strong rounded-xl gap-2",
                        Icon { icon: LdGithub, width: 18, height: 18 }
                        {crate::i18n::tr("Get the source")}
                    }
                    Link {
                        to: Route::DocsPage { slug: vec!["getting-started".into(), "introduction".into()] },
                        class: "btn btn-ghost btn-lg rounded-xl gap-2",
                        Icon { icon: LdBookOpen, width: 18, height: 18 }
                        {crate::i18n::tr("Read the docs")}
                    }
                }
            }
        }
    }
}
