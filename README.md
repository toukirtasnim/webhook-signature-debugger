# Webhook Signature Verification Failed? Find Which Input Is Wrong

**Your webhook signature check fails, and the error tells you nothing.**

This tool verifies Stripe, GitHub, Slack, Shopify and generic HMAC-SHA256 signatures locally.
When verification fails, it tests the known failure variants and names the one that matches — re-serialised JSON, a trailing newline, secret whitespace, and more — each with the exact fix.

Your secret is read from an environment variable only and never leaves your machine.
No install, no network, Python standard library only.

![Webhook signature verification failed? Raw body file, signature header and secret from an environment variable go in; out comes VERIFIED, or MISMATCH diagnosed — re-serialised JSON, trailing newline, BOM (byte-order mark), CRLF (Windows line endings), secret whitespace, missing whsec_ prefix, stale timestamp — with the exact fix](assets/hero.svg)

**Before:** "No signatures found matching the expected signature for payload." Which of the three inputs — body, header, secret — is wrong? Guessing takes an afternoon.
**After:** one local command names the wrong input, or plainly says no known variant matched and gives you the checklist in the order to check it.

## Quickstart

No pip install, no `chmod`. You need Python 3.9 or newer. On Windows, use `py webhook_signature_debugger.py …` wherever this README says `python3 webhook_signature_debugger.py …`.

```bash
git clone https://github.com/toukirtasnim/webhook-signature-debugger.git
cd webhook-signature-debugger
sh examples/demo.sh
```

**Windows without Git Bash or WSL?** Skip `examples/demo.sh` — it is a shell script. Use the `py … sign` and `py … diagnose` commands below directly; they need nothing but Python. In cmd use `set WEBHOOK_SECRET=your-secret`, in PowerShell `$env:WEBHOOK_SECRET='your-secret'`, instead of `export …`; and put each command on one line (the `\` continuations below are bash-only).

**No git?** On the GitHub repo page, use **Code → Download ZIP**, unzip it, and `cd` into the unzipped `webhook-signature-debugger-main` folder — every command below then works exactly as written.

The demo uses a clearly fictional secret and fixed timestamps, so its output is the same on every run. It signs the shipped example body, verifies it, then diagnoses three failures. Exact output (steps 1–3):

```text
== 1. Sign the raw body (Stripe scheme, fixed timestamp) ==
Stripe-Signature: t=1767225600,v1=594bd0d8982d3cc5102882806920e01d4335a51728dd97dd10780b7b305bd383

== 2. Diagnose the valid delivery (expect VERIFIED, exit 0) ==
VERIFIED - stripe signature matches the raw body and the timestamp is within the 300s tolerance.

== 3. Same signature, re-serialised JSON body (expect diagnosed, exit 1) ==
MISMATCH - diagnosed:
  Signature matches a re-serialised form of the supplied body: pretty-printed JSON (2-space indent). The supplied bytes differ from the signed bytes; this proves the difference, not which side re-serialised.
  Fix: Verify against the raw request bytes exactly as received, before any JSON parsing. Capture the raw body first (framework body-parser settings / raw-body option), verify, then parse.
```

The demo then shows a wrong secret (a plain "no known variant matched" plus checklist) and a valid signature replayed an hour later (rejected as stale), and exits 0 only if every case behaved as documented.

## Diagnose a failing delivery

First, a self-contained example you can run as-is, using the demo secret and the shipped example files. It diagnoses the re-serialised body from the demo, as JSON:

```bash
export WEBHOOK_SECRET='demo-webhook-secret-not-real'
python3 webhook_signature_debugger.py diagnose --provider stripe \
  --body-file examples/body-reserialised.json \
  --signature 't=1767225600,v1=594bd0d8982d3cc5102882806920e01d4335a51728dd97dd10780b7b305bd383' \
  --now 1767225600 --json
```

Exact output (exit code 1, because it is a mismatch):

```json
{
  "provider": "stripe",
  "verified": false,
  "verdict": "diagnosed",
  "diagnoses": [
    {
      "id": "json-pretty",
      "title": "Signature matches a re-serialised form of the supplied body: pretty-printed JSON (2-space indent). The supplied bytes differ from the signed bytes; this proves the difference, not which side re-serialised.",
      "fix": "Verify against the raw request bytes exactly as received, before any JSON parsing. Capture the raw body first (framework body-parser settings / raw-body option), verify, then parse."
    }
  ],
  "timestamp": 1767225600,
  "age_seconds": 0,
  "tolerance_seconds": 300,
  "body_bytes": 89,
  "checklist": []
}
```

`--now SECONDS` overrides "now" for reproducible checks like this one (and tests); leave it out for a real delivery. `--json` gives the machine-readable form above; without it you get the short human form from the demo.

### Your delivery (template)

You need three things from the same delivery: the **raw body bytes** saved to a file, the **signature header** value, and the **signing secret** in an environment variable. Replace all three placeholders — secret, body file, and signature — with yours:

```bash
export WEBHOOK_SECRET='your signing secret'
python3 webhook_signature_debugger.py diagnose --provider stripe \
  --body-file body.json \
  --signature 't=<unix seconds>,v1=<hex from your Stripe-Signature header>'
```

Swap `--provider` for `github`, `slack` (add `--timestamp` with the `X-Slack-Request-Timestamp` value), `shopify`, or `generic` (plain HMAC-SHA256 of the body, optional `--prefix sha256=`). Use `--secret-env NAME` if your secret lives in a differently named variable.

Pasted the signature with its header name, like `Stripe-Signature: t=…,v1=…` copied from a log? That is fine — a known header-name prefix (`Stripe-Signature:`, `X-Hub-Signature-256:`, `X-Slack-Signature:`, `X-Shopify-Hmac-Sha256:`) is stripped automatically.

Exit codes: `0` verified, `1` mismatch (diagnosed, stale, or no variant matched), `2` usage or input error (missing file, unset secret variable, malformed header — always a clear message, never a traceback).

**What a diagnosis proves — and what it cannot.** A match proves the supplied bytes differ from the signed bytes in exactly the named way. It cannot know which side changed them: your handler, an editor, a logging round trip, or the capture itself. The wording stays neutral for that reason; where the change happened is yours to trace.

## Sign a test delivery for your handler

Replace the secret placeholder with your own test secret (and `examples/body.json` with your body file, if you have one):

```bash
export WEBHOOK_SECRET='your signing secret'
python3 webhook_signature_debugger.py sign --provider stripe --body-file examples/body.json
python3 webhook_signature_debugger.py sign --provider slack --body-file examples/body.json
python3 webhook_signature_debugger.py sign --provider github --body-file examples/body.json
python3 webhook_signature_debugger.py sign --provider shopify --body-file examples/body.json
```

`sign` prints the header to send to your own handler (for Slack, both the timestamp and signature headers) — printing the generated signature is the point of `sign`; `diagnose` never prints the expected signature. `--timestamp SECONDS` fixes the timestamp for reproducible tests; it defaults to now.

Add `--json` for a machine-readable shape — `provider`, `header_name`, `header_value`, and `timestamp` (null for providers without one). Signing `examples/body.json` with the demo secret and `--timestamp 1767225600` gives exactly:

```json
{
  "provider": "stripe",
  "header_name": "Stripe-Signature",
  "header_value": "t=1767225600,v1=594bd0d8982d3cc5102882806920e01d4335a51728dd97dd10780b7b305bd383",
  "timestamp": 1767225600
}
```

Send the body file's exact bytes with that header and your handler should accept it — if it does not, an input inside your handler differs from what you sent, and `diagnose` on what your handler actually received will name how.

`python3 webhook_signature_debugger.py --version` prints the version; `--help` lists every flag.

## Providers

Schemes verified against the official docs on **2026-12-23** (sources below).

| Provider | Header | Signed bytes | Secret | Timestamp check |
|---|---|---|---|---|
| Stripe | `Stripe-Signature: t=<seconds>,v1=<hex>` | `<t>.<raw body>` | Full endpoint secret, `whsec_` prefix included; test and live secrets differ, each endpoint has its own | Default 300s tolerance; `--tolerance 0` disables the recency check, as in Stripe's libraries |
| GitHub | `X-Hub-Signature-256: sha256=<hex>` | Raw body | The secret token set on that webhook | None |
| Slack | `X-Slack-Signature: v0=<hex>` plus `X-Slack-Request-Timestamp` | `v0:<timestamp>:<raw body>` | App Signing Secret (Basic Information), not the verification token or a bot token | 300s, matching Slack's five-minute guidance |
| Shopify | `X-Shopify-Hmac-Sha256: <base64>` | Raw body | The app's client secret, not an access token | None |
| Generic | `<prefix><hex>` (`--prefix`, default none) | Raw body | Your shared secret | None |

All five are HMAC-SHA256 — hex-encoded, except Shopify, which sends base64. Comparisons use a constant-time compare (`hmac.compare_digest`): GitHub requires one, Slack recommends one, Stripe's libraries do it, and Shopify's docs instruct one. Stripe headers may carry several `v1` values while a secret rolls; any one matching counts as valid, and `v0` never counts.

## Failure variants it names

When the correct check fails, the tool re-signs with each known mistake applied and reports every variant that matches the signature you received. Diagnosis ids (as they appear in `--json`) are listed so you can match output to this table:

| Variant (ids) | What it means |
|---|---|
| Re-serialised JSON (`json-compact`, `json-compact-sorted`, `json-pretty`, `json-pretty-sorted`) | The supplied bytes are a re-encoded form of the signed JSON (or the reverse). Key order, spacing and indent change the bytes. The most common cause. |
| Trailing newline missing (`trailing-newline-missing`, `trailing-crlf-missing`, `trailing-cr-missing`) | The signed body ended with LF, CRLF (Windows line ending) or CR that the supplied body lacks. |
| Trailing newline extra (`trailing-newline-extra`) | The supplied body has a trailing LF, CRLF or CR the signed body did not. |
| UTF-8 BOM added / removed (`bom-extra`, `bom-missing`) | A BOM (byte-order mark) at the start of one side only — the body was decoded as text somewhere instead of kept as bytes. |
| Line endings (`crlf-vs-lf`, `lf-vs-crlf`) | CRLF (Windows) vs LF (Unix) line endings differ between supplied and signed bytes. |
| Surrounding whitespace (`body-whitespace-trimmed`, `body-whitespace-missing`) | The signed body is the trimmed form of the supplied body, or had a leading/trailing space, tab or newline the supplied body lacks. |
| Secret whitespace (`secret-whitespace`) | Your secret value has a copied newline or spaces around it. |
| `whsec_` prefix (`whsec-prefix-missing`, `whsec-prefix-stripped`) | Stripe signs with the full `whsec_...` secret. |
| Stale timestamp (`stale-timestamp`) | Signature valid, timestamp outside tolerance: clock skew or a replayed capture. |
| Millisecond timestamp (`timestamp-milliseconds`) | Named only when proved: either the signature is valid over a millisecond timestamp, or re-signing with the seconds form matches. A random signature with a millisecond header stays no-match. Providers send unix seconds. |
| Header format (`uppercase-hex`, `missing-prefix`, `extra-prefix`) | The digest is right, the comparison string is wrong. |
| Shopify encoding (`shopify-hex-encoding`, `shopify-base64-padding`, `shopify-base64-urlsafe`) | Digest right, encoding wrong: hex instead of base64, missing `=` padding, or the URL-safe base64 alphabet. |
| Wrong signed-payload shape (`payload-shape-body-only`, `payload-shape-colon`, `payload-shape-no-separator`, `payload-shape-no-version`, `payload-shape-no-timestamp`) | Body alone, or `t:body` / no separator instead of `t.body` (Stripe); missing `v0:` or timestamp (Slack). |
| GitHub legacy SHA-1 (`github-sha1`, `github-sha1-header`) | You read `X-Hub-Signature` instead of `X-Hub-Signature-256`, or a SHA-256 digest carries the `sha1=` prefix. |

If **no** variant matches, the tool says so plainly — most likely the wrong secret, or the body file is not the raw bytes received — and prints the checklist in the order worth checking. It never guesses a cause it cannot prove by re-signing.

## Getting the raw body in your framework

The signature covers the exact bytes received, before any JSON or form parsing. Capture those bytes first, verify, then parse. To debug with this tool, save the captured bytes to a file (locally, and delete it afterwards — bodies can contain customer data) and pass it with `--body-file`.

**Express** — a raw-body parser for the webhook route only, registered before any JSON parser:

```js
app.post('/webhooks', express.raw({ type: 'application/json' }), (req, res) => {
  const rawBody = req.body; // Buffer of the exact bytes received
  require('fs').writeFileSync('body.json', rawBody); // debugging only
});
```

Or keep the parsed body and stash the raw bytes with the `verify` callback:

```js
app.use(express.json({
  verify: (req, res, buf) => { req.rawBody = buf; },
}));
```

**Flask** — `request.get_data()` returns the raw bytes; call it before anything parses the body:

```python
raw_body = request.get_data()  # bytes, exactly as received
with open("body.json", "wb") as f:  # debugging only
    f.write(raw_body)
```

**Django** — read `request.body` (bytes) before accessing `request.POST`, which parses the body:

```python
raw_body = request.body  # bytes, exactly as received
with open("body.json", "wb") as f:  # debugging only
    f.write(raw_body)
```

The same principle applies everywhere: once a framework has parsed the body into an object, re-serialising it will not reliably reproduce the original bytes.

## FAQ

**Where do I get the raw body?**
From the request before any JSON or form parsing — see the framework snippets above.

Save those exact bytes to a file for this tool; do not open and re-save it in an editor first.

**Why does re-serialised JSON fail if the data is identical?**
The signature covers bytes, not data. Key order, spacing, number formatting and unicode escaping all change the bytes, so the HMAC changes. That is the point: any modification, however harmless-looking, is detectable.

**My signature verifies here but my handler still rejects it. Now what?**
Then an input inside your handler differs from what you gave this tool: log the body bytes, header and secret *length* (never the secret) your handler actually uses, save that body to a file, and run `diagnose` on it. The variant it names is how the supplied bytes differ from the signed bytes.

**Is it safe to paste my secret into this?**
You never paste it: it is read from an environment variable, never printed, stored or logged. `diagnose` never prints the expected signature either, so its logs cannot be replayed (`sign` prints the signature it generates, by design, for your own handler). Nothing here makes a network request. Still, treat any terminal session with a live secret in its environment with care, and prefer test-mode secrets while debugging.

**The timestamp is valid but old because I captured the delivery yesterday.**
That is the replay protection working. Re-sign the same body with `sign` (fresh timestamp) to test your handler, instead of replaying the captured header.

**Does it support other providers?**
Any provider that sends plain hex HMAC-SHA256 of the raw body works with `--provider generic` (add `--prefix` if its header has one). Providers with different signed-payload shapes are not covered; the diagnosis would plainly report no variant matched rather than guess.

## What it does NOT do

It is not a webhook server, tunnel, or replay tool: it does not receive deliveries, forward them, or send anything anywhere. It does not fetch secrets from Stripe, GitHub, Slack or Shopify, and it cannot tell you whether a secret is the *right* one — only whether a given secret, body and header agree, and if not, which known mistake explains the disagreement. It never prints your secret, and `diagnose` never prints the expected signature.

## Security notes

- Secret from environment variable only (`--secret-env`, default `WEBHOOK_SECRET`); never printed, stored, or logged.
- `diagnose` never prints the expected signature; `sign` prints the signature it generates, by design, so you can send it to your own handler.
- Constant-time comparison via `hmac.compare_digest` — GitHub requires it, Slack recommends it, Stripe's libraries do it, and Shopify's docs instruct it.
- No network access, no dependencies, body file capped at 5 MiB, malformed input exits 2 with a clear message (echoed fragments truncated).
- Only test deliveries and secrets you own. A valid signature proves the sender knew the secret; keep yours out of code, logs and screenshots.

## Sources

Provider schemes verified against official documentation on 2026-12-23:

- Stripe, "Receive Stripe events in your webhook endpoint" — raw-body requirement, `whsec_` per-endpoint secrets, 5-minute default tolerance, re-signed retries: https://docs.stripe.com/webhooks
- GitHub, "Validating webhook deliveries" — `X-Hub-Signature-256`, HMAC hex digest, never compare with `==`, and the published test vector used in this repo's tests (secret `It's a Secret to Everybody`, payload `Hello, World!`): https://docs.github.com/en/enterprise-server@3.9/webhooks/using-webhooks/validating-webhook-deliveries
- Slack, "Verifying requests from Slack" — `v0:timestamp:body`, raw body before deserialisation, five-minute window, constant-time compare: https://docs.slack.dev/authentication/verifying-requests-from-slack/
- Shopify, "Verify webhook deliveries" — `X-Shopify-Hmac-Sha256` base64 HMAC-SHA256 of the raw request body, keyed with the app's client secret, constant-time comparison: https://shopify.dev/docs/apps/build/webhooks/verify-deliveries

## Tests

```bash
python3 -m unittest discover -s tests
sh examples/demo.sh
```

90 tests: every provider and failure variant, GitHub's official test vector, sign→diagnose round trips, `--json`, `--version`, exit codes, secret never appearing in output, and missing/empty/oversized/malformed input — including deeply nested and lone-surrogate JSON bodies, which must not traceback.

## More tools like this

- [claude-mcp-failed-to-connect](https://github.com/toukirtasnim/claude-mcp-failed-to-connect) — MCP server failed to connect in Claude Code? Names the failing layer and the exact fix.
- [claude-hook-doctor](https://github.com/toukirtasnim/claude-hook-doctor) — Claude Code hook not firing? Layer-by-layer diagnosis.
- [n8n-workflow-handover](https://github.com/toukirtasnim/n8n-workflow-handover) — hand over an n8n workflow so the next person can actually run it.

## License

MIT. See [LICENSE](LICENSE).
