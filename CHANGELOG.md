# Changelog

## v1.0.0 — 2026-12-23

- First release.
- Webhook signature debugger for Stripe, GitHub, Slack, Shopify and generic
  HMAC-SHA256: `diagnose` verifies a signature locally against the
  raw body file, and on mismatch tests the known failure variants —
  re-serialised JSON (compact, sorted keys, pretty 2-space, pretty
  sorted), trailing LF/CRLF/CR missing or extra, UTF-8 BOM, CRLF/LF
  line endings, surrounding whitespace trimmed or missing, secret
  whitespace, `whsec_` prefix missing/stripped, stale timestamp,
  millisecond timestamp (only when proved — signature valid over the ms timestamp, or re-signing in seconds matches; random signature stays no-match),
  uppercase hex, missing/doubled header prefix, Shopify hex/padding/
  URL-safe-base64 encoding, wrong signed-payload shape, and GitHub's
  legacy SHA-1 header — naming every variant that matches, with the
  exact fix and provenance-neutral wording (the supplied bytes differ
  from the signed bytes; which side changed them is not claimed). No
  variant matched is reported plainly with a checklist, never a
  guessed cause. A signature pasted with its header name
  (`Stripe-Signature: t=...`) is accepted.
- `sign` generates a valid signature header (Stripe, GitHub, Slack,
  Shopify, generic) for testing your own handler, with a fixed `--timestamp`
  option for reproducible tests.
- Secret from an environment variable only (`--secret-env`, default
  `WEBHOOK_SECRET`); never printed, stored or logged, and the
  `diagnose` never prints the expected signature (`sign` prints the
  signature it generates, by design). Constant-time comparison via
  `hmac.compare_digest` — GitHub requires it, Slack recommends it,
  Stripe's libraries do it, and Shopify's docs instruct it. Multiple Stripe `v1` values supported
  (any match is valid); `v0` never counts.
- `--json` output; exit 0 verified / 1 mismatch / 2 usage or input
  error. Missing, empty, directory or oversized (>5 MiB) body file,
  unset secret variable and malformed headers all exit 2 with a clear
  message and no traceback.
- Provider schemes verified against official Stripe, GitHub, Slack
  and Shopify
  documentation on 2026-12-23; GitHub's published test vector is in
  the test suite.
- Worked demo (`sh examples/demo.sh`): sign, verify, re-serialised
  JSON diagnosed, wrong secret unmatched, stale timestamp
  rejected — fictional secret and fixed timestamps, same output
  every run.
- Python standard library only; 90-test unittest suite included.
- Framework raw-body snippets (Express, Flask, Django) in the README.
