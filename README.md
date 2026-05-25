# paranoiac

A zero-trust token broker. Currently only for Github App Tokens.

## Terms

Token: a short-lived opaque string. Issued by a `paranoiac` instance, for a [workload identity](https://www.paloaltonetworks.com/cyberpedia/what-is-workload-identity).

Secret: specifically the secret required to issue a token.

Technicially a token is still a secret you don't want to leak. Yet a stolen token would have much smaller blast radius, limited by the token's fine grained scope and short TTL.

## Features

- Have Github App private certificate stored securely, allow less secured identities (a GH client controlled by LLM Agent, or in a shared PC) to request tokens. The tokens can be used with GH CLI or .
- Full auditable
- Optional 2FA : WebAuthn
- Push notification (WebPush)

## Supported token types

- Github App

## Supported Secret type

- env variable
- yaml file
- static file

## How it works

## How to deploy for yourself

### Cloudflare Worker (Wrangler)

### Cloudflare Worker (terraform/tofu)

## Code

All code is a pnpm workspace.

### Frontend: preact

- vite
- preact
- PrimeReact

### API: hono for Node.js or 

- wrangler
- hono and node.js adapter

### Snippts

## License

Apache 2.0
