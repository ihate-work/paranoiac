# paranoiac

A zero-trust, 2FA protected token broker.

## Terms

Token: a short-lived opaque string, for a [workload identity](https://www.paloaltonetworks.com/cyberpedia/what-is-workload-identity).

Permanent Secret: The secret required to issue a token. Highly critical and often permament. It never leaves a Provider.

Workload Agent: what requests token from a Provider, for the token's consumer workload identity, through a *Server*.

Provider: an implementation that turns a Secret into a Token for one upstream service. Each provider defines its own secret format, token type, and scoping rules. Today the only provider is

Server: the bus allowing workload agent / provider to communicate.
- A server CAN be just a protocol running on public, even shared transport like [ntfy](https://ntfy.sh).
- A server CAN be stateful for audit purpose.

A token is still a secret credential you don't want to leak. Yet a stolen token would have much smaller blast radius, limited by the token's fine grained scope and short TTL.

## Supported token types

- _Github App_, where the Secret is the App's RSA private key and the Token is an [installation access token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation) (`ghs_…`) — scoped to specific repos and permissions, valid for at most 1 hour.

## Flows

### Provider

- be visible, for a workload agent to register
    - A provider should only be visible shortly, to reduce the attack surface
- show pairing instructions (will include its own address, should only be valid shortly)
- allow a paired workload agent to request for a token
    - e.g. a gh token for use in a repo
- allow user to set auto-approve condition
    - conditions can be based on the repo, the agent's identity, frequency etc)
- allow user to approval a request when the auto approve condition don't match
    - a click or input in UI
    - OR, more auth factor (passphrase, FIDO passkey , etc)
- issue token and send back to agent, after the request aprpoved

### Workload Agent

- register itself to one or more provider ("pairing")
- request token from paired provider
- provide helpers for the tokens' consumer
    - like `git-cred-helper` or `gh`
- provide chain loading for the tokens' consumer
    - like `AGENT exec-with-token --in-env ENV_VAR -- CONSUMER ...`
- allow token be written to file, as a hatch for use cases not supported by the 2 above
- optionally, cache token in encrypted storage

### Server

- forward messages between providers and agents

## Security spec

- provider and agent's identity and pairing MUST be based on asymmetric cryptology
    - The public key are used to encrypt message for its recepeijnt, and its author to prove the authorship
    - The private key MUST NOT leave the owner
    - Key pair SHOULD be rotated periodically
        - Expired keys can be kept for a grace period, to allow offline devices to get in sync again.
            - In the period , the old key pair CAN be used to sync new key pair, and nothing else.
            - After the grace period, the old key pair MUST NOT be used or recognized again.
- token request and token MUST be sent encrypted, encrypted with the recipent's public key
    - To guard against MITM
- A provider's secret MUST NOT levave the provider
- A token MUST NOT be visible to parties other than the provider, the workflow agent, and the workload.

## Features

- Keep a high-value secret stored securely, and let less-secured identities (a GH client controlled by an LLM Agent, or a shared PC) request short-lived scoped tokens instead. Github App tokens can be used as a git credential helper, or with the GH CLI.
- Fully auditable
- Passwordless by design — a WebAuthn passkey is the identity and gates every issuance; the secret is decrypted on-device only behind a passkey tap.
- Push notification (WebPush) — the device is nudged to approve a pending request.
- Pluggable providers — add a new token type without touching the relay, audit, or notification layers.

## License

Apache 2.0
