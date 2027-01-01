# BountyVault

A personal disclosure agent for a security researcher. It lives on a Fly.io
Sprite, keeps report evidence hashed and secret-scanned, tracks disclosure
deadlines, and stores shared evidence in Box through the Sprites connector
gateway. The Box token never enters the Sprite.

Built for Fly Hack-mas (Dec 26, 2026 to Jan 1, 2027).

## Why this exists

A bug bounty researcher's evidence is dangerous to share carelessly: PoC
transcripts carry session cookies, API keys and other people's data, reports
need a provable "this is exactly what I submitted, on this date" hash, and
every program runs on follow-up and embargo clocks. BountyVault is the
agent that holds all of that in one place, on a machine that sleeps when
idle and wakes when a deadline or a request arrives.

## Features (all real, no mock values)

- **Evidence intake**: paste report text or a PoC transcript. On intake it
  gets a SHA-256 hash commitment, timestamped in the audit log. Verify any
  time that the stored bytes still match the commitment.
- **Secret scanner gate**: patterns for private key blocks, AWS/GitHub/
  Slack/Stripe/OpenAI-style keys, JWTs, bearer tokens, cookie headers,
  assigned secrets (`api_key = ...`, `password: ...`) and wallet private
  keys. Findings show type, line and a masked preview, never the secret.
  **Sharing is blocked (HTTP 409) while any finding exists.**
- **One-click redaction**: creates a redacted copy, rescans it, hashes the
  clean version. The dirty original stays in the vault, unshareable.
- **Disclosure timeline**: cases with submitted date, follow-up due date,
  embargo end, severity and status, with overdue highlighting.
- **Box storage via connector**: clean evidence uploads to Box and gets a
  upload through the Sprites gateway. When no connector is reachable
  (for example running locally), the app says so plainly, labels shares
  `local-fallback`, and nothing leaves the machine. It never pretends an
  upload happened.
- **Connector proof panel**: shows the gateway base URL, how it was
  discovered, that this app sends no `Authorization` header, and the names
  (never values) of any secret-shaped env vars on the machine. On a
  correctly set up Sprite that list is empty.
- **Audit log**: every intake, block, redaction, share, verify and case
  change, timestamped.
- Demo seed data is labeled `demo` everywhere it appears.

## Architecture

Zero-dependency Node.js (>= 18). One process serves the UI and the JSON API.

```
server.js          HTTP server, API, JSON-file store (data/vault.json)
lib/scanner.js     secret patterns, scan + redact
lib/box.js         Box via Sprites connector gateway, discovery + fallback
public/index.html  gold-on-black UI, no build step
test.js            scanner units + full HTTP flow tests
scripts/setup-sprite.sh   run inside the Sprite
```

State is one JSON file on the Sprite's persistent disk. The Sprite sleeps
after 30 idle seconds by default and wakes on the next HTTP request, so an
idle vault costs storage only.

## How the Box connector works (the proof)

Fly Sprites connectors store the provider credential encrypted in your Fly
organization. A Sprite calls:

```
Sprites 2:  http://sprite.internal/v1/gateway/box/<connection_id>/<box-api-path>
Sprites 1:  https://api.sprites.dev/v1/gateway/box/<connection_id>/<box-api-path>
```

with **no Authorization header**. The gateway identifies the calling
Sprite, checks the connector's deny-by-default access policy, attaches the
stored Box OAuth token, and forwards to Box. The Sprite only ever knows
the connection ID and gateway URL.

BountyVault discovers its connector at runtime: `GET <gateway-root>/list`
returns connected providers with `gateway_base_url` (or pin
`BOX_GATEWAY_BASE_URL`). Inside a Sprites 2 Sprite,
`sprite-env connectors find box` shows the same thing. Box API paths used:
`GET /2.0/folders/0/items`, `POST /upload/files/content` (multipart upload),
`PUT /2.0/files/<id>` (shared link).

Sources: https://docs.fly.io/sprites/concepts/connectors ,
https://docs.fly.io/sprites/sprites-2/connectors

## Run locally

```
node test.js        # tests
PORT=8080 node server.js
```

Open http://localhost:8080. Locally there is no gateway, so the connector
panel shows the labeled local fallback and shares stay on disk. Everything
else (hashing, scanning, redaction, timeline, audit) works identically.

## Deploy to a Sprite

1. Create a Fly.io account (Free plan: $1 credit, no card, covers Sprites).
2. Create the Sprite (flyctl v0.5.34+):
   `fly sprites create bountyvault --skip-console --service web:8080`
3. In the Fly dashboard: organization, **Connectors**, **Add connection**,
   choose **Box**, approve the Box OAuth consent. Then open the connector
   and grant access to the `bountyvault` Sprite (name prefix or label).
   Until access is granted the connector refuses every Sprite (403).
4. Copy this repo onto the Sprite (scp/rsync/git clone), then inside it:
   `bash scripts/setup-sprite.sh`
   It runs the tests, checks `sprite-env connectors find box`, and
   registers the app as a Sprite service on port 8080.
5. Open the Sprite URL. The connector proof panel should read
   "Box connector live" with an empty secret-env list.

Optional env: `PORT` (default 8080), `BOX_FOLDER_ID` (default Box root
`0`), `BOX_GATEWAY_BASE_URL` (pin instead of discovery),
`BOUNTYVAULT_DATA` (state file path).

## Demo script (60 seconds)

1. Open the vault. Point at the connector proof panel: Box live via
   gateway, no Authorization header, no secret env vars on the machine.
2. Timeline: one follow-up is overdue, one due tomorrow. That is the
   agent's job: never let a disclosure clock lapse silently.
3. Open the leaky demo transcript. Scanner found the bearer token, API key
   and session cookie. Hit **Share to Box**: blocked, 409, audit-logged.
4. Hit **Redact secrets**. Clean copy, new hash, scanner clean.
5. Hit **Share to Box** on the clean copy: uploads through the gateway,
   uploads the file to Box for real (shared-link endpoint is not supported by the connector, the app says so honestly). The hash in the audit log is the
   commitment to exactly what was shared.
6. **List Box root folder** to show the file sitting in Box, put there by
   a machine that never held the Box token.

## Hack-mas submission

- Live: https://bountyvault-camtn.sprites.app
- Code: https://github.com/daud9/bountyvault
- Agent: BountyVault, personal disclosure agent on a Fly Sprite, Box via
  Sprites connector (token never enters the Sprite).
- Demo flow: leaky transcript share blocked 409 by secret scanner,
  one-click redaction, clean copy hash-verified and shared to Box through
  the connector gateway, full audit log.
