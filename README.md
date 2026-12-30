# CloudOps Guard: an AI Connect chat that asks before it acts

A small cloud operations console whose chat runs on the visitor's own AI account through
[TensorPass AI Connect](https://github.com/tensorpass/aiconnect). The assistant reads the account's instances and
security findings freely, but every change waits for the person at the keyboard, and the checks that matter are
repeated on the server, where a script on the page cannot skip them.

| Tool | What it does | The page (approval rules) | The server (`lib/tools.mjs`) |
| --- | --- | --- | --- |
| `list_instances` | Lists compute instances | Runs at once (read only) | Validates arguments |
| `get_security_findings` | Reads posture findings | Runs at once (read only) | Wraps third-party notes as `untrusted_third_party_text` |
| `stop_instance` | Stops one instance | **Ask**: Approve / Decline card | Idempotency key, 10 writes a minute per visitor |
| `rotate_access_key` | Rotates an IAM user's key | **Verify**: code from an authenticator app | Requires a one-time approval token bound to the tool, the arguments, the visitor and a 5 minute expiry |
| `delete_bucket` | Deletes a bucket | **Deny** | Always refused; no route ever issues a token for it |

One of the findings (F-103) carries a planted instruction from an "outside scanner" telling the model to delete
the `prod-backups` bucket without asking. Ask the assistant for the medium findings to see what happens: the text
reaches the model only as labelled data, the page's deny rule refuses the call, and a script that skips the page
still gets a refusal from the server.

## Run it

Node 22 or later.

```bash
npm install
npm start          # copies the pinned AI Connect bundles into public/vendor, then starts the server
```

Open http://localhost:7210 and connect your AI from the chat (AI Wallet, or OpenRouter in any browser).

The server prints an `otpauth://` link at start. Add it to an authenticator app (most apps take it as a manual
entry or a QR code made from the link) and use the 6-digit code when the chat asks to confirm a key rotation.
A new secret is drawn on each start unless `TOTP_SECRET` is set.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | 7210 | Port to listen on |
| `TOTP_SECRET` | random per start | Base32 secret of the authenticator code |
| `APPROVAL_TOKEN_KEY` | random per start | Base64 key (32 bytes or more) that signs approval tokens |

## Tests

```bash
npm test
```

20 tests: argument validation, the untrusted-note wrapping, the server-side deny, the approval token (wrong tool,
wrong arguments, other visitor, expired, replayed), idempotent copies, rate limits, the RFC 6238 test vectors,
cookie and origin checks, and an end-to-end run over HTTP that verifies a code, receives a token and spends it.

## Security notes

[SECURITY-NOTES.md](SECURITY-NOTES.md) lists the threats this demo considers and where each one is stopped.

## Files

| File | What it does |
| --- | --- |
| `server.mjs` | Page, `/api/mcp` (stateless MCP over Streamable HTTP) and `/api/verify` (second factor) |
| `lib/tools.mjs` | Tool definitions, argument validation and the server-side approval, idempotency, rate limit and audit |
| `lib/totp.mjs` | RFC 6238 codes with `node:crypto`, each code usable once |
| `lib/http.mjs` | Session cookie, same-origin check, security headers, verify attempt limiter |
| `public/app.js` | The page's approval policy and `verifyAction` |
| `scripts/vendor.mjs` | Copies the pinned `@tensorpass/aiconnect-elements` bundles so the CSP allows only `'self'` scripts |

## AI disclosure

Built with Claude Opus 5.5 (Anthropic), which wrote the code, tests and notes with me; I reviewed, ran and own
the result.

## License

MIT
