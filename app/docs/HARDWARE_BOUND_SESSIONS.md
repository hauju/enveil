# Hardware-bound CLI sessions

A person's CLI login can be lifted by any process running as that person. This document describes how a touch on a security key closes that gap, using generic FIDO2 / WebAuthn: any key or platform authenticator that can hold a passkey works (Nitrokey 3, YubiKey, Touch ID, Windows Hello).

It is not an HSM for the server's master key and not client-side encryption. Proxy mode needs the server to see plaintext, and that stays.

## The problem

`enveil login` keeps a JSON credential in the OS keychain under service `enveil`, account = the server URL (`crates/enveil-cli/src/login.rs`). It holds an `oat_` access token, a refresh token and the OAuth client id. Access tokens live 30 days and refresh tokens 90, rotated on use (`app/src/server/oauth/token.rs`).

On macOS the keychain is reached through `/usr/bin/security` on purpose (`crates/enveil-cli/src/keychain.rs`): items it creates trust `security`, so reading them back never prompts, whichever enveil binary asks. The consequence is that any process running as the person reads them without a prompt too:

```sh
security find-generic-password -s enveil -w    # the person's full credential, no dialog
```

Linux (Secret Service) and Windows (Credential Manager) give the item to any process of the same user once the session is unlocked, so the property is not macOS-specific.

An agent under `enveil run`, or any agent with a shell, can therefore stop acting as its `evl_` machine identity and start acting as the person. That undoes the model in the README: an agent gets a scope list, a read budget and its own revocation, and the person's token has none of them.

A touch on a security key is the one thing an agent on the machine cannot produce. That is the lever.

## Threat

The attacker is a process running as the person on the person's machine: an agent with shell access, a compromised dev dependency, a postinstall script.

What it gets from the keychain:

- An access token valid for up to 30 days, with the person's role in the organization the login was made in. Every project there is reachable, not the one environment the agent was scoped to.
- For an Admin or Owner, the values of protected environments (`prod` by default), since `require_unprotected` in `app/src/server/secret.rs` only stops Members.
- `POST /api/v1/identities`: it can mint itself a fresh `evl_` identity with any scope, which then outlives the stolen token.
- Writes, `rollback`, and proxy host changes (`PUT /api/v1/projects/{project}/secrets/{key}/proxy-hosts`), which widen where a credential may be sent.
- The refresh token. Using it rotates the family, so the person's next renewal looks like a replay and the server ends the login. That is noisy, but it happens after the fact.

What it does not get:

- The browser session. Trust policies, approvals and API keys are managed through session-authenticated server functions (`/api/policies/*`, `/api/approvals/*`, `/api/keys/*`), which an `oat_` token cannot call.
- Other organizations. The org is fixed on the key (`resolve_api_key` in `app/src/server/api_auth.rs`).
- Anything the person's role does not allow, and no master key or data key.

`ENVEIL_TOKEN` has the same property for machine identities: an agent can read it from its own environment. That is accepted, because an `evl_` token carries only its scopes, budget and expiry. The gap this document closes is the person's token.

## Design

Two tiers. Ship tier 1 first: it is server-side, works with every passkey a person has already enrolled, and covers the actions that matter most. Tier 2 then shortens what a lifted token is worth at all.

Both use the passkeys enrolled in Settings (`user_passkeys`, `app/src/server/passkey_store.rs`). There is no separate enrollment. A credential row holds a base64url credential id, the COSE public key, the signature counter, transports and a name; that is everything needed to verify an assertion from a browser or from the CLI.

Verification reuses oxidt-auth's relying party (`oxidt-auth/src/webauthn.rs`, feature `passkey-rp`). It is a small in-tree verifier on `ring` and `ciborium`, not `webauthn-rs`. It checks ceremony type, challenge, exact origin, the RP ID hash, the signature and that the counter advances, and it requires user verification. Passkeys exist only in `AUTH_MODE=local`, so both tiers do too.

## Tier 1: server-side step-up

Sensitive actions need a WebAuthn assertion from the last 5 minutes.

Which actions, when the organization's policy is on:

- Reading values of a protected environment: `get`, `export`, the plaintext `manifest`, and revealing an old version. In the web app, the matching `/api/secrets/reveal`, `/api/secrets/versions/reveal` and `/api/secrets/export`.
- Writing to a protected environment: set, delete, rollback. Replacing a production value is as useful to an attacker as reading it.
- Creating a machine identity, from the CLI or the dashboard. An identity outlives the token that minted it.
- Changing a secret's proxy hosts or its approval switch.
- Deciding a proxy approval, and creating or deleting a trust policy.
- Unprotecting an environment, and turning the policy itself off. Otherwise the gate opens itself.

Using a protected value through the proxy is not gated. The value is not disclosed, and a prompt every 5 minutes during `enveil run --proxy` would make the policy unusable.

Freshness is 5 minutes. Long enough for `pull` followed by a deploy, short enough that a stamp left behind is not worth much.

"This caller has a recent assertion" is a timestamp, not a second token:

- For an `oat_` key: a new `step_up_at` column on `api_keys`. A refresh issues a new key row and does not copy it.
- For a browser session: `step_up_at` in the tower-sessions record, next to the logged-in user.
- A JWT caller (FerrisKey mode) has no record to stamp and is refused protected actions while the policy is on.

A refused call is a 403 with the existing error fields:

```json
{
  "error": "prod is protected and needs a touch on your security key. Run the command yourself to approve it; an agent should use a machine identity scoped to what it needs.",
  "reason": "step_up_required",
  "retryable": false
}
```

`retryable: false` and the wording are for an agent holding a lifted token: it learns that waiting or looping will not help, and what to ask for instead. The CLI already maps 403 to exit code 3. The refusal is recorded in the audit trail against the person, which is the signal that someone used their token without them.

In the web app the step-up is a normal `navigator.credentials.get()`: the page catches `step_up_required`, fetches options, calls oxidt-auth's `browser_get_passkey`, posts the result, and retries.

In the CLI, on `step_up_required` with a terminal attached, the CLI creates a step-up request, opens the browser at the step-up page (as `enveil login` does), polls, and retries the refused call once. With `--device`, or without a browser, it prints the URL and a short code instead, like `enveil login --device`. Without a terminal it prints the refusal and exits 3. The step-up page shows what the request is for (the action, project and environment, the requesting client, its IP) before it asks for the touch, and only completes for a browser session of the same user as the requesting key.

## Tier 2: `enveil login --security-key`

The keychain holds no refresh token. Access tokens live 15 minutes, and renewal is a WebAuthn assertion made by the CLI over CTAP, which needs a touch.

- Login runs the existing browser or device flow with a flag on the authorization request. The server then requires a passkey for that sign-in, issues a 15-minute access token, issues no refresh token, and marks the key row as hardware-bound.
- The keychain entry keeps the access token, the client id and the expiry. The client id is not secret; it names which login a renewal is for.
- Renewal asks the server for a challenge for that client. The server answers with the challenge, the RP ID, the origin, and `allowCredentials` listing the user's credential ids and transports. A resident key is not needed: the server knows the user from the client, so it can name the credentials.
- The CLI performs `getAssertion` against an attached key, building `clientDataJSON` with the origin the server sent, since the verifier checks it exactly. The server verifies against `user_passkeys`, bumps the counter, mints a new 15-minute token and stamps `step_up_at`. A renewal therefore counts as a step-up for the next 5 minutes.
- The CLI renews lazily, when a command runs and the token has under a minute left. Nothing renews in the background.

Renewal checks user presence, and asks for user verification as preferred, not required. Presence is the property this design rests on, and requiring verification would mean typing a PIN on every renewal with keys that have no fingerprint reader. oxidt-auth's `verify_authentication` requires UV today, so this needs a variant that takes the requirement as a parameter. Login keeps requiring UV.

Rust options for the client side:

- `webauthn-authenticator-rs`, from the kanidm project that also maintains `webauthn-rs`. Backends for USB HID, NFC, the Windows WebAuthn API and caBLE (a phone as authenticator). Check its stability notes before depending on it.
- `authenticator` (Mozilla's authenticator-rs, used by Firefox). USB HID on all three platforms.
- `ctap-hid-fido2`. HID only, small.

Platform friction, stated plainly:

- **Linux** needs read/write access to the hidraw device. Recent systemd tags FIDO keys for the logged-in user; older systems need udev rules (libfido2 ships `70-u2f.rules`).
- **Windows** blocks raw FIDO HID access for non-admin processes. The CLI must use the Windows WebAuthn API (`webauthn.dll`), which also reaches Windows Hello.
- **macOS** reaches USB keys through hidapi without setup. Touch ID and iCloud Keychain passkeys are not reachable over CTAP from a command-line tool; they need AuthenticationServices and an entitlement a CLI does not have.

Where CTAP cannot reach an authenticator (Touch ID on macOS, an SSH session whose key is on the laptop), renewal falls back to the tier 1 step-up page: the CLI prints or opens the URL, the touch happens in a browser, the CLI polls and receives the new token. Every passkey works this way, only with one more hop.

If the key is unplugged mid-session, the current token keeps working until it expires. The next renewal fails with `No security key found. Plug it in and run the command again, or approve in the browser: <url>`, exit code 2 like any other `LoginNeeded`.

## How it is supposed to be used

### Enroll a key

Settings, **Passkeys**, **Add passkey**. A USB key, Touch ID and Windows Hello are all the same kind of entry. Enroll at least two, so a lost key does not end access.

### Sign in with it

```sh
enveil login --security-key            # browser sign-in with a passkey; nothing renewable in the keychain
enveil login --security-key --device   # the same from an SSH session; renewals print a URL to approve
enveil whoami                          # shows "security key session, expires in 14m"
```

When a renewal or a step-up needs a touch, the CLI says what for, then waits:

```
$ enveil pull -e prod
enveil: exporting acme-api/prod needs a touch on your security key.
Touch your key now (YubiKey 5C NFC)…
Wrote .env
```

### What an agent sees

An agent that lifted the person's token and calls the API gets the 403 above. Through the CLI, without a terminal:

```
$ enveil get STRIPE_SECRET_KEY -e prod
enveil: reading STRIPE_SECRET_KEY: prod is protected and needs a touch on your security key. Run the command yourself to approve it; an agent should use a machine identity scoped to what it needs.
$ echo $status
3
```

The person sees the refusal on the Audit page, attributed to them, from a client and IP they can check.

### Turn it on for an organization

Settings, organization, **Require a security key for protected environments**. Owners only, and turning it off needs a touch itself. Members without a passkey are told to enroll one before they can do a gated action.

### CI and agents

Nothing changes. Machine identities carry explicit scopes and are not asked for a touch. CI already needs no stored token: OIDC trust policies mint a short-lived identity per run. Scripts that used a person's API key against a protected environment stop working under the policy, and should move to a machine identity.

## What it does not protect against

- **Riding a legitimate touch.** A touch is consent to one assertion, not to one command. An agent can start a gated command, or a step-up request, while the person is about to touch for something else. Printing what the assertion is for before prompting, and showing it on the step-up page, is the mitigation; it is not a guarantee.
- **The stamp is per token.** A lifted token is the same row as the person's, so a step-up the person performs also opens the 5-minute window for whoever holds a copy.
- **A compromised OS.** Malware that can inject into the CLI or the browser can relay an assertion made for something else.
- **A lifted short-lived token.** Under tier 2 a lifted token works until it expires. That is minutes, and it cannot be renewed without a touch.
- **The proxy.** A lifted token can still use protected values through the proxy, at the allowed hosts only.

## Server changes

- [ ] Migration: `api_keys.step_up_at TIMESTAMPTZ` (new).
- [ ] Migration: `api_keys.hardware_bound BOOLEAN NOT NULL DEFAULT false` (new). The token endpoint never issues a refresh token for such a key.
- [ ] Migration: `organizations.require_step_up BOOLEAN NOT NULL DEFAULT false` (new).
- [ ] `environments.protected` already exists (`0033_environment_protected.sql`); reuse it.
- [ ] Migration: `step_up_requests` (new): id, user, org, requesting `api_keys` id or client id, purpose, challenge, short user code, status, `expires_at` (2 minutes), `used_at`. Single use. Holds the challenge for both the step-up page and CTAP renewal, since neither has a browser session to park it in.
- [ ] `AppError::StepUpRequired(String)` (new): status 403, reason `step_up_required`, not retryable.
- [ ] A `require_step_up` check (new) next to `require_unprotected` in `app/src/server/secret.rs`, and calls from each gated action above, on both the token API and the server functions.
- [ ] Endpoints (all new): `POST /api/v1/step-up` creates a request for the calling key and returns its id, URL and code; `GET /api/v1/step-up/{id}` reports its status; the `/step-up/{id}` page; session-authenticated options and verify server functions that stamp the browser session or the requesting key.
- [ ] Tier 2 (new): a challenge endpoint keyed by client id, and a grant type on the existing `/oauth/token` that takes an assertion.
- [ ] oxidt-auth: an assertion verifier that takes the user-verification requirement as a parameter.
- [ ] Audit actions in `crates/enveil-core/src/audit.rs` (new): `StepUpCompleted`, `StepUpRefused`, `SecurityKeySessionRenewed`, `StepUpPolicyChanged`.
- [ ] Settings: the organization switch, and a hint on the Passkeys card when the organization requires one.

## CLI changes

- [ ] `enveil login --security-key`, combinable with `--device`.
- [ ] `Credential` gains a hardware-bound marker; renewal for it goes through CTAP or the step-up page, never `/oauth/token` with a refresh token.
- [ ] `RENEW_BEFORE` (24 hours today) becomes per credential: one minute for a hardware-bound login.
- [ ] On `step_up_required` with a terminal: create the request, open or print the URL, poll, retry once. Without a terminal: print the refusal, exit 3.
- [ ] Before any touch prompt, print the action, project and environment.
- [ ] A CTAP client behind a cargo feature, with the Windows WebAuthn API backend on Windows.
- [ ] `whoami` reports a security-key session and its remaining minutes.

## Open questions

1. Is 15 minutes the right access-token lifetime, and should an organization be able to set it?
2. Should a `step_up_refused` against a person's token email them, like the throttle alert does for identities?
3. Should the step-up stamp be bound to the action it was made for, instead of a window, so a lifted copy of the token cannot share it?
4. FerrisKey mode has no local passkeys. Refuse the policy there, or verify through the identity provider?
5. Should `enveil run --proxy` under a hardware-bound login be refused outright, given that a long dev server will ask for a touch every 15 minutes?
