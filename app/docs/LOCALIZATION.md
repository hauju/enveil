# Localization

English and German are included for the application interface, authentication screens, verification emails, invitation emails (Teams), and the background email example. The footer contains a language selector on public, login and authenticated pages.

## Selection and rendering

An explicit selection writes the `oxidt_locale` cookie for one year (`HttpOnly`, `SameSite=Lax`, and `Secure` with secure cookies). A same-origin POST changes the language and reloads the current page. Selection works before login and persists for that browser. Without a cookie, the highest-quality supported `Accept-Language` entry wins; English is the fallback. This is a browser preference, not an account preference synced across devices.

`App` resolves the locale in a server future and provides a shared signal. SSR and hydration start with the same locale. The application wrapper has the matching `lang` attribute during SSR, and the document language is updated after hydration. Do not cache localized responses publicly without varying by language/cookie and authentication.

## Translate application copy

English source phrases are lookup keys. Add German values to `locales/de.json` and render with `crate::i18n::tr("Settings")`. Unknown phrases fall back to the original English. Translate complete phrases before inserting variables:

```rust
crate::i18n::tr("Welcome to {name}").replace("{name}", &name)
```

Use `number` for grouped integer counts and `date` for locale-formatted timestamps (displayed in UTC). Product names, user content and stored status/role identifiers are not translated. Translate their presentation labels instead.

Shared authentication copy lives in `crates/oxidt-auth/locales/de.json`; `auth::locale::Locale` is the common language contract. The email sender's `send_verification_code_localized` hook preserves compatibility with existing senders. Starting a login captures the request locale in the session, including for resends. Teams invitation emails use the inviter's selected language. Background jobs persist their selected locale in their typed payload.

## Content and additional languages

The embedded developer documentation and editable legal article bodies remain English source content; their navigation and page chrome can be translated. Replace and translate those articles for your product. External identity-provider pages and arbitrary provider error details remain owned by those providers.

To add another language, extend `Locale`, negotiation, the selector, date/number conventions, catalogs, and email templates together. Keep placeholders identical across languages. Catalog and locale-selection tests run with the normal application/auth test suites.
