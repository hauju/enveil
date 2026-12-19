# Signing keys for agents (idea)

Status: idea, not scheduled. Companion to `HARDWARE_BOUND_SESSIONS.md`, which is about the person's login. This one is about what an agent signs with.

enveil today lets an agent use a bearer credential without holding it: proxy mode gives the command a placeholder and the server injects the value at the allowed host. The same shape works for asymmetric keys. The agent gets a key handle, the server performs the operation, the private key never leaves. The server can then keep the key in software, or in a hardware module such as a Nitrokey HSM 2 on a Raspberry Pi, and the agent cannot tell the difference.

## Why

An agent that signs commits, mints SSH certificates or publishes releases needs a private key. Today that key sits in the agent's filesystem or `SSH_AUTH_SOCK`, so it is copyable, unattributable and revocable only by rotating it everywhere. An agent is not a user, and it should not sign as one either.

What enveil adds is not the hardware. Keys that cannot be extracted come from any HSM, TPM or cloud KMS. What is missing in all of them is the layer in front: who may use which key for what, a budget, an audit record per operation, and a person's approval before first use. That layer is what enveil already is for secrets.

## What agents would do with it

- Sign git commits and tags with a key that belongs to the machine identity, so the signature names the agent, not its author. Revoke by deleting the key.
- Obtain short-lived SSH certificates for host access instead of a copied private key.
- Sign release artifacts (cosign, minisign) from CI with an OIDC-minted identity and no key in the workflow.
- Mint service-to-service JWTs.
- Decrypt age or SOPS files without the age key ever reaching the agent.

## Design sketch

A new secret kind, `key`, alongside the existing value secrets. It lives in a project environment, has a history, and is addressed by name like any secret. Its value is never disclosed; the API offers operations on it instead.

| Operation | What it does |
| --- | --- |
| `sign` | Signs a digest or message; returns the signature |
| `decrypt` | Unwraps a ciphertext; returns plaintext |
| `public` | Returns the public key; needs no capability beyond scope |

Operations go through the existing machinery:

- **Capability.** `Proxy` already means "use without reading". A key operation needs exactly that. No new capability.
- **Budget.** Each operation is charged against the identity's read budget, so a loop of signatures is bounded and visible, the same as a loop of reads.
- **Audit.** A new action `key_used`, recorded inside the function that touches the key, with operation, digest and the identity that asked. Mirrors `secret_proxied`.
- **Purposes.** The hosts list on a value secret becomes a purposes list on a key: `ssh-cert:principal=deploy`, `git:repo=acme/api`, `cosign:repo=acme/api`. A request names its purpose; the server refuses purposes not on the list. The approvals page works unchanged: a person approves an identity's first use of a key for a purpose, for an hour, a day, 30 days or until revoked.

Key material has a backend:

- **Software** first. The private key is encrypted under the project data key like any value, and the server performs the operation in memory. This is the whole product; it ships without hardware.
- **PKCS#11** second. The project data key still wraps nothing for these keys; the server holds a slot and a PIN and asks the module to sign. A Nitrokey HSM 2 through OpenSC, a YubiHSM 2 through its connector, or a cloud KMS all sit behind the same trait. The CLI and the agent see no difference.

## Delivery to agents

Mirror proxy mode. The agent should not need to know about enveil at all:

```sh
enveil run --ssh-agent -- git push         # SSH_AUTH_SOCK points at a local adapter
enveil run --ssh-agent -- git commit -S    # gpg.format=ssh signs through the same socket
```

The adapter speaks the SSH agent protocol to the command and forwards each sign request to the server with the identity's token. The server checks scope, purpose, budget and approval, performs the operation, and returns the signature. Revocation, expiry and removed purposes apply to the next request without restarting the command. Nothing is written to disk.

An MCP tool `sign_with_key` covers everything that is not SSH-shaped. Its description says the operation is attributed and that the key is never disclosed.

## The Pi

A Raspberry Pi with a Nitrokey HSM 2 is a reasonable self-hosted home for the PKCS#11 backend. Know what it buys:

- The stick guarantees the key cannot be copied off it. A compromised Pi can still sign until the key is deleted, because the Pi caches the PIN and the HSM 2 has no touch button. The boundary is the Pi's software, which is enveil-server.
- No Ed25519: the SmartMX2 controller's certified library does not have it. ECDSA P-256 covers SSH, git and cosign. Also RSA up to 4096, Brainpool, secp256k1, AES-CBC.
- Tens of operations per second. Enough for agents, not for TLS termination.
- Backup is n-of-m DKEK shares, so a lost stick does not lose the keys.
- One stick, one Pi, one SD card. Fine for a self-hosted install. The hosted tier stays on the software backend or a cloud KMS.

If buying hardware fresh, a YubiHSM 2 has per-key capabilities and domains in the device itself, and a mini PC with a TPM gives non-exportable keys with Ed25519 for nothing. The Nitrokey HSM 2 wins on price and on open, European tooling.

## What it does not do

- It is not a sandbox. An identity allowed to sign SSH certificates for `deploy` can open every session that principal can. Purposes narrow the key, not what the key authorises elsewhere.
- Approval is by a person in the web app, as for proxy hosts. The HSM 2 cannot ask for a touch. A security key with user presence stays on the person's side, see `HARDWARE_BOUND_SESSIONS.md`.
- Software-backed keys are as safe as the server. That is the same statement enveil already makes for every secret.

## Order of work

1. `key` secret kind, software backend, `sign` and `public`, `key_used` audit action, budget charging. Verify with a project test that a `Proxy` identity can sign and a `Read` identity still cannot export the key.
2. Purposes and approvals on keys, reusing the hosts and approval tables.
3. `enveil run --ssh-agent` adapter in `enveil-cli`, reusing the proxy adapter's token handling. Verify with `git commit -S` under it and a revoked identity getting a refusal mid-session.
4. MCP tool.
5. PKCS#11 backend behind a trait, tested against SoftHSM in CI and a Nitrokey HSM 2 on a Pi by hand.

## Open questions

- Does `key` belong in an environment, or is it project-level? Keys rarely differ between `dev` and `prod` the way values do.
- Should `decrypt` ship at all in the first cut? It returns plaintext, which `sign` never does.
- Where does the public key get published: `enveil key public`, or also as an SSH `allowed_signers` export for git verification?
