#!/usr/bin/env python3
"""Webhook signature debugger: find why signature verification failed.

Verifies Stripe, GitHub, Slack, Shopify and generic HMAC-SHA256 webhook
signatures locally, and when verification fails, tests the known
failure variants (re-serialised JSON, trailing newline, BOM, CRLF,
secret whitespace, missing whsec_ prefix, stale or millisecond
timestamps, header prefix/case mistakes, wrong signed-payload shape)
and names the one that matches, with the exact fix.

The secret is read from an environment variable only. It is never
printed, stored, or logged. Diagnose never prints the expected
signature (sign prints the signature it generates, by design, so you
can send it to your own handler). Comparisons use
hmac.compare_digest (constant time): GitHub requires a constant-time
compare, Slack recommends one, Stripe's libraries do it, and
Shopify's docs instruct one.

Provider schemes verified against official docs on 2026-12-23:
  Stripe  https://docs.stripe.com/webhooks
  GitHub  https://docs.github.com/en/enterprise-server@3.9/webhooks/using-webhooks/validating-webhook-deliveries
  Slack   https://docs.slack.dev/authentication/verifying-requests-from-slack/
  Shopify https://shopify.dev/docs/apps/build/webhooks/verify-deliveries

Python standard library only. No network access.
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
import time

VERSION = "1.0.0"
VERIFIED_STAMP = "2026-12-23"
MAX_BODY_BYTES = 5 * 1024 * 1024
PROVIDERS = ("stripe", "github", "slack", "shopify", "generic")
HEADER_NAMES = {
    "stripe": "Stripe-Signature",
    "github": "X-Hub-Signature-256",
    "slack": "X-Slack-Signature",
    "shopify": "X-Shopify-Hmac-Sha256",
    "generic": "Signature",
}
SOURCES = (
    "Stripe: https://docs.stripe.com/webhooks\n"
    "GitHub: https://docs.github.com/en/enterprise-server@3.9/webhooks/"
    "using-webhooks/validating-webhook-deliveries\n"
    "Slack: https://docs.slack.dev/authentication/verifying-requests-from-slack/\n"
    "Shopify: https://shopify.dev/docs/apps/build/webhooks/verify-deliveries"
)


class UsageError(Exception):
    """Input problem reported cleanly with exit code 2."""


def _truncate(text, limit=80):
    """Cap echoed user input in error messages."""
    text = str(text)
    return text if len(text) <= limit else text[:limit] + "..."


# ---------------------------------------------------------------- signing

def hmac_hex(secret_bytes, payload):
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def hmac_bytes(secret_bytes, payload):
    return hmac.new(secret_bytes, payload, hashlib.sha256).digest()


def signed_payload(provider, body, timestamp):
    """Bytes the provider actually signs, per its official docs."""
    if provider == "stripe":
        return str(timestamp).encode("ascii") + b"." + body
    if provider == "slack":
        return b"v0:" + str(timestamp).encode("ascii") + b":" + body
    return body  # github, shopify, generic


def expected_hex(provider, secret, body, timestamp):
    return hmac_hex(secret.encode("utf-8"),
                    signed_payload(provider, body, timestamp))


def sign_header(provider, secret, body, timestamp, prefix=""):
    """Return (header_name, header_value) for a valid signature."""
    if provider == "shopify":
        # Shopify sends base64, not hex (official docs, 2026-12-23).
        raw = hmac_bytes(secret.encode("utf-8"), body)
        return (HEADER_NAMES[provider],
                base64.b64encode(raw).decode("ascii"))
    digest = expected_hex(provider, secret, body, timestamp)
    if provider == "stripe":
        return HEADER_NAMES[provider], "t=%d,v1=%s" % (timestamp, digest)
    if provider == "github":
        return HEADER_NAMES[provider], "sha256=" + digest
    if provider == "slack":
        return HEADER_NAMES[provider], "v0=" + digest
    return HEADER_NAMES[provider], prefix + digest


# ------------------------------------------------------------- header parse

class ParsedHeader(object):
    def __init__(self):
        self.digests = []        # candidate hex strings, as given
        self.timestamp = None    # stripe t= value (int)
        self.format_notes = []   # diagnosable format problems (ids)


def _is_hex(text):
    if not text:
        return False
    try:
        int(text, 16)
    except ValueError:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in text)


def parse_header(provider, header, prefix=""):
    """Parse a signature header. Raises UsageError if unparseable.

    Diagnosable format problems (missing/extra prefix, uppercase hex)
    are recorded in format_notes instead of raising, so the caller can
    name them as the diagnosis when the digest itself matches.
    """
    parsed = ParsedHeader()
    if header is None or not header.strip():
        raise UsageError("signature header is empty; pass the full "
                         "%s header value with --signature"
                         % HEADER_NAMES[provider])
    header = header.strip()
    # Accept a signature pasted with its header name, e.g.
    # "Stripe-Signature: t=...,v1=..." copied from a log or devtools.
    name = HEADER_NAMES[provider]
    if header.lower().startswith(name.lower() + ":"):
        header = header[len(name) + 1:].strip()
        if not header:
            raise UsageError("signature header is empty after the "
                             "%s: name; pass the full header value"
                             % name)

    if provider == "stripe":
        seen_t = None
        for part in header.split(","):
            part = part.strip()
            if not part:
                continue
            if "=" not in part:
                raise UsageError(
                    "malformed Stripe-Signature header: %r is not a "
                    "key=value pair (expected e.g. t=1234567890,v1=<hex>)"
                    % _truncate(part))
            key, _, value = part.partition("=")
            key, value = key.strip(), value.strip()
            if key == "t":
                seen_t = value
            elif key == "v1":
                parsed.digests.append(value)
            # v0 and any other schemes are ignored: only v1 counts.
        if seen_t is None:
            raise UsageError("malformed Stripe-Signature header: no t= "
                             "timestamp found (expected t=<unix seconds>,"
                             "v1=<hex>)")
        try:
            parsed.timestamp = int(seen_t)
        except ValueError:
            raise UsageError("malformed Stripe-Signature header: t=%r is "
                             "not an integer unix timestamp"
                             % _truncate(seen_t))
        if parsed.timestamp <= 0:
            raise UsageError("malformed Stripe-Signature header: t=%d is "
                             "not a positive unix timestamp"
                             % parsed.timestamp)
        if not parsed.digests:
            raise UsageError("malformed Stripe-Signature header: no v1= "
                             "signature found (v0 is a test-only scheme "
                             "and never counts)")
    elif provider == "shopify":
        value = header.strip()
        if len(value) == 64 and _is_hex(value):
            # Hex where Shopify sends base64: diagnosable if it matches.
            parsed.format_notes.append("shopify-hex-encoding")
            parsed.digests.append(value.lower())
        else:
            candidate = value
            if "-" in candidate or "_" in candidate:
                parsed.format_notes.append("shopify-base64-urlsafe")
                candidate = candidate.translate(
                    str.maketrans("-_", "+/"))
            if len(candidate) % 4:
                parsed.format_notes.append("shopify-base64-padding")
                candidate += "=" * (-len(candidate) % 4)
            try:
                raw = base64.b64decode(candidate, validate=True)
            except (binascii.Error, ValueError):
                raise UsageError(
                    "malformed signature: %r is not base64. Shopify "
                    "sends a base64 HMAC-SHA256 in the "
                    "X-Shopify-Hmac-Sha256 header; pass that value "
                    "exactly as received." % _truncate(value))
            if len(raw) != 32:
                raise UsageError(
                    "malformed signature: base64 decodes to %d bytes, "
                    "expected a 32-byte HMAC-SHA256 digest. Check you "
                    "copied the whole X-Shopify-Hmac-Sha256 header."
                    % len(raw))
            parsed.digests.append(raw.hex())
    elif provider in ("github", "slack", "generic"):
        want = {"github": "sha256=", "slack": "v0="}.get(provider, prefix)
        value = header
        if provider == "github" and value.startswith("sha1="):
            # Legacy X-Hub-Signature header: diagnosable, not malformed.
            parsed.format_notes.append("github-sha1-header")
            value = value[len("sha1="):]
            parsed.digests.append(value.strip())
            return _validate_digests(provider, parsed)
        if want:
            if value.startswith(want + want):
                parsed.format_notes.append("extra-prefix")
                value = value[len(want):]
            if value.startswith(want):
                value = value[len(want):]
            elif provider in ("github", "slack") or prefix:
                parsed.format_notes.append("missing-prefix")
        parsed.digests.append(value.strip())
    else:  # pragma: no cover - argparse restricts choices
        raise UsageError("unknown provider %r" % _truncate(provider))

    return _validate_digests(provider, parsed)


def _validate_digests(provider, parsed):
    for digest in parsed.digests:
        if not _is_hex(digest):
            raise UsageError(
                "malformed signature: %r is not hexadecimal. Pass the "
                "full %s header value exactly as received."
                % (_truncate(digest), HEADER_NAMES[provider]))
        if len(digest) != 64:
            # A 40-char GitHub digest is the legacy SHA-1 header; that is
            # diagnosable, so let it through for the variant check.
            if not (provider == "github" and len(digest) == 40):
                raise UsageError(
                    "malformed signature: expected a 64-character "
                    "HMAC-SHA256 hex digest, got %d characters. Check "
                    "you copied the whole %s header."
                    % (len(digest), HEADER_NAMES[provider]))
        if provider != "shopify" and digest != digest.lower():
            if "uppercase-hex" not in parsed.format_notes:
                parsed.format_notes.append("uppercase-hex")
    return parsed


# ---------------------------------------------------------------- variants

def _json_variants(body):
    """Re-serialised forms of a JSON body, if it parses as JSON."""
    try:
        text = body.decode("utf-8-sig")
        obj = json.loads(text)
        forms = [
            ("json-compact", "compact JSON (no spaces)",
             json.dumps(obj, separators=(",", ":"), ensure_ascii=False)),
            ("json-compact-sorted", "compact JSON with sorted keys",
             json.dumps(obj, separators=(",", ":"), ensure_ascii=False,
                        sort_keys=True)),
            ("json-pretty", "pretty-printed JSON (2-space indent)",
             json.dumps(obj, indent=2, ensure_ascii=False)),
            ("json-pretty-sorted",
             "pretty-printed JSON (2-space indent, sorted keys)",
             json.dumps(obj, indent=2, ensure_ascii=False,
                        sort_keys=True)),
        ]
        return [(vid, label, text_form.encode("utf-8"))
                for vid, label, text_form in forms]
    except (UnicodeDecodeError, UnicodeEncodeError, ValueError,
            RecursionError):
        # Deeply nested JSON (RecursionError) and lone surrogates such
        # as {"a": "\ud800"} (UnicodeEncodeError on re-encode) simply
        # have no re-serialised variants; never traceback on them.
        return []

def _body_variants(body):
    """(id, label, transformed_body) for known body-difference mistakes.

    If signing the transformed body matches the given signature, the
    signed bytes were the transformed bytes. Labels are provenance-
    neutral: they state how the supplied body differs from the signed
    body, never which side (handler, editor, capture, sender) changed
    it, because the tool cannot know that.
    """
    # Simple byte transforms first: when one of them and a JSON
    # re-serialisation produce identical bytes, the simpler
    # explanation is named first (the other is listed as an alias).
    variants = []
    variants.append(("trailing-newline-missing",
                     "a trailing newline (LF) present in the signed "
                     "body but missing from the supplied body",
                     body + b"\n"))
    variants.append(("trailing-crlf-missing",
                     "a trailing CRLF (Windows line ending) present "
                     "in the signed body but missing from the "
                     "supplied body",
                     body + b"\r\n"))
    variants.append(("trailing-cr-missing",
                     "a trailing CR present in the signed body but "
                     "missing from the supplied body",
                     body + b"\r"))
    if body.endswith(b"\r\n"):
        variants.append(("trailing-newline-extra",
                         "a trailing CRLF (Windows line ending) in "
                         "the supplied body that the signed body "
                         "did not have",
                         body[:-2]))
    elif body.endswith(b"\n") or body.endswith(b"\r"):
        variants.append(("trailing-newline-extra",
                         "a trailing newline in the supplied body "
                         "that the signed body did not have",
                         body[:-1]))
    if body.startswith(b"\xef\xbb\xbf"):
        variants.append(("bom-extra",
                         "a UTF-8 BOM (byte-order mark) at the start "
                         "of the supplied body that the signed body "
                         "did not have",
                         body[3:]))
    else:
        variants.append(("bom-missing",
                         "a UTF-8 BOM (byte-order mark) at the start "
                         "of the signed body that the supplied body "
                         "lacks",
                         b"\xef\xbb\xbf" + body))
    if b"\r\n" in body:
        variants.append(("crlf-vs-lf",
                         "CRLF (Windows) line endings in the supplied "
                         "body where the signed body had LF (Unix) "
                         "line endings",
                         body.replace(b"\r\n", b"\n")))
    if b"\n" in body:
        variants.append(("lf-vs-crlf",
                         "LF (Unix) line endings in the supplied body "
                         "where the signed body had CRLF (Windows) "
                         "line endings",
                         body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")))
    stripped = body.strip()
    if stripped != body:
        variants.append(("body-whitespace-trimmed",
                         "surrounding whitespace in the supplied body "
                         "that the signed body did not have (the "
                         "signed body is the trimmed form)",
                         stripped))
    # Opposite direction: the signed body had surrounding whitespace
    # the supplied body lacks. The exact amount is unknowable in
    # general, so test the common single-character forms; an exact
    # re-signing match still proves those signed bytes.
    for where, pad in (("a leading space", b" "), ("a trailing space", b" "),
                       ("a leading tab", b"\t"), ("a trailing tab", b"\t"),
                       ("a leading newline", b"\n"),
                       ("a leading CRLF", b"\r\n")):
        transformed = pad + body if where.startswith("a leading") \
            else body + pad
        variants.append(("body-whitespace-missing",
                         "%s present in the signed body but missing "
                         "from the supplied body" % where,
                         transformed))
    for vid, label, transformed in _json_variants(body):
        variants.append((vid, label, transformed))
    return variants

FIXES = {
    "json": ("Verify against the raw request bytes exactly as received, "
             "before any JSON parsing. Capture the raw body first "
             "(framework body-parser settings / raw-body option), verify, "
             "then parse."),
    "trailing-newline-missing": (
        "Keep the raw body byte for byte: do not strip or trim it "
        "before verifying, and do not lose its final newline to an "
        "editor, echo, or logging round trip."),
    "trailing-crlf-missing": (
        "Keep the raw body byte for byte, including a final CRLF "
        "(Windows line ending); do not strip or trim it before "
        "verifying."),
    "trailing-cr-missing": (
        "Keep the raw body byte for byte, including a final CR; do "
        "not strip or trim it before verifying."),
    "trailing-newline-extra": (
        "Verify the exact received bytes; a trailing newline added "
        "by an editor, echo, or logging round trip changes the "
        "signature."),
    "bom-extra": (
        "Save/copy the body without a BOM (byte-order mark), and "
        "read the request as raw bytes, not decoded text."),
    "bom-missing": (
        "Verify the raw received bytes; decoding the body as text "
        "can drop a BOM (byte-order mark)."),
    "crlf-vs-lf": (
        "Line endings differ between the supplied and signed bytes "
        "(editor, git autocrlf, or a text-mode file read can convert "
        "them). Read and verify raw bytes."),
    "lf-vs-crlf": (
        "Line endings differ between the supplied and signed bytes "
        "(editor, git autocrlf, or a text-mode file read can convert "
        "them). Read and verify raw bytes."),
    "body-whitespace-trimmed": (
        "Surrounding whitespace differs between the supplied and "
        "signed bytes. Verify the exact raw bytes, untrimmed."),
    "body-whitespace-missing": (
        "Surrounding whitespace differs between the supplied and "
        "signed bytes. Verify the exact raw bytes, untrimmed."),
    "secret-whitespace": (
        "Your secret has leading/trailing whitespace (a copied newline "
        "in the env var is the usual cause). Trim the value where you "
        "set it, e.g. re-set the environment variable without the "
        "trailing newline."),
    "whsec-prefix-missing": (
        "Use the full endpoint signing secret including its whsec_ "
        "prefix. Stripe signs with the whole whsec_... value, per "
        "endpoint; test-mode and live-mode secrets also differ."),
    "whsec-prefix-stripped": (
        "This signature was made with the secret minus its whsec_ "
        "prefix, which is not how Stripe signs. If you generated this "
        "signature yourself for testing, sign with the full whsec_... "
        "secret; if Stripe sent it, the secret in your env var is not "
        "this endpoint's secret."),
    "uppercase-hex": (
        "The digest matches except for letter case. Providers send "
        "lowercase hex; compare case-insensitively or lowercase the "
        "header value before comparing."),
    "missing-prefix": (
        "The digest itself is right but the header prefix is missing. "
        "Compare against the full header value (prefix included), or "
        "strip the prefix from the received header before comparing "
        "digests."),
    "extra-prefix": (
        "The header prefix appears twice. Strip it once from the "
        "received header, or compare full header values, not a digest "
        "against a prefixed string."),
    "stale-timestamp": (
        "The signature is valid but the timestamp is outside the "
        "tolerance window, so a correct verifier rejects it as a "
        "possible replay. Check server clock sync (NTP), and do not "
        "replay old captured deliveries; each retry is re-signed with "
        "a fresh timestamp."),
    "timestamp-milliseconds": (
        "The timestamp looks like milliseconds since the epoch, not "
        "seconds. Providers send unix seconds; divide by 1000 (or fix "
        "the clock/unit conversion) before verifying."),
    "payload-shape": (
        "Sign the exact string the provider documents (see the "
        "provider table in the README), not the body alone or a "
        "different separator."),
    "shopify-hex-encoding": (
        "Shopify sends the HMAC-SHA256 digest base64-encoded, not "
        "hex. Encode the digest as base64 before comparing, or "
        "base64-decode the header and compare raw bytes."),
    "shopify-base64-padding": (
        "Shopify sends standard base64 including any = padding. "
        "Compare against the full header value, padding included."),
    "shopify-base64-urlsafe": (
        "Shopify sends standard base64 (+ and /), not the URL-safe "
        "alphabet (- and _). Use standard base64 encoding."),
    "github-sha1": (
        "This is the legacy SHA-1 header (X-Hub-Signature). Use "
        "X-Hub-Signature-256 with HMAC-SHA256 instead."),
}

NO_MATCH_CHECKLIST = [
    "Wrong secret is the most likely cause: per-endpoint secrets "
    "differ (Stripe test vs live, each endpoint its own whsec_ secret; "
    "Slack signing secret, not the verification token or bot token; "
    "GitHub secret token set on that webhook; Shopify app client "
    "secret, not an access token).",
    "The body file is not the raw bytes received: re-capture it "
    "without parsing, pretty-printing, or an editor round trip.",
    "Wrong header: check you copied the signature header for this "
    "provider, complete and unmodified, from the same delivery as "
    "the body.",
    "Wrong timestamp (Slack): the X-Slack-Request-Timestamp must come "
    "from the same request as the signature and body.",
    "A proxy or framework modified the body or headers before your "
    "handler saw them.",
]


def _matches_any(candidate_hex, digests):
    return any(hmac.compare_digest(candidate_hex, d.lower())
               for d in digests)


def diagnose(provider, secret, body, header, timestamp=None,
             tolerance=300, now=None, prefix=""):
    """Return a result dict. Raises UsageError for unparseable input."""
    if now is None:
        now = int(time.time())
    parsed = parse_header(provider, header, prefix)

    if provider == "stripe":
        ts = parsed.timestamp
    elif provider == "slack":
        if timestamp is None:
            raise UsageError("Slack diagnosis needs --timestamp with "
                             "the X-Slack-Request-Timestamp value from "
                             "the same request")
        ts = timestamp
    else:
        ts = None

    result = {
        "provider": provider,
        "verified": False,
        "verdict": None,
        "diagnoses": [],
        "timestamp": ts,
        "age_seconds": (now - ts) if ts is not None else None,
        "tolerance_seconds": tolerance if ts is not None else None,
        "body_bytes": len(body),
        "checklist": [],
    }

    def add(vid, title):
        fix_key = "json" if vid.startswith("json-") else vid
        if vid.startswith("payload-shape"):
            fix_key = "payload-shape"
        if vid == "github-sha1-header":
            fix_key = "github-sha1"
        result["diagnoses"].append(
            {"id": vid, "title": title, "fix": FIXES[fix_key]})

    # Legacy GitHub SHA-1 header.
    if provider == "github" and any(len(d) == 40 for d in parsed.digests):
        sha1 = hmac.new(secret.encode("utf-8"), body,
                        hashlib.sha1).hexdigest()
        if _matches_any(sha1, parsed.digests):
            add("github-sha1",
                "Signature matches HMAC-SHA1 of the body: this is the "
                "legacy X-Hub-Signature header, not "
                "X-Hub-Signature-256.")
            result["verdict"] = "diagnosed"
            return result

    correct = expected_hex(provider, secret, body, ts)
    digest_ok = _matches_any(correct, parsed.digests)

    if digest_ok and not parsed.format_notes:
        if ts is not None and tolerance > 0 \
                and abs(now - ts) > tolerance:
            if ts > 10 ** 11:
                add("timestamp-milliseconds",
                    "Signature is valid, but the timestamp %d is in "
                    "milliseconds, not seconds." % ts)
            else:
                add("stale-timestamp",
                    "Signature is valid, but the timestamp is %d "
                    "seconds from now, outside the %ds tolerance."
                    % (abs(now - ts), tolerance))
            result["verdict"] = "stale"
            return result
        result["verified"] = True
        result["verdict"] = "verified"
        return result

    if digest_ok and parsed.format_notes:
        for note in parsed.format_notes:
            titles = {
                "uppercase-hex": "Digest matches, but the header hex "
                                 "is uppercase; providers send "
                                 "lowercase.",
                "missing-prefix": "Digest matches, but the header is "
                                  "missing its prefix.",
                "extra-prefix": "Digest matches, but the header "
                                "prefix is doubled.",
                "github-sha1-header": "Digest matches HMAC-SHA256, "
                                      "but the header carries the "
                                      "legacy sha1= prefix; use "
                                      "X-Hub-Signature-256.",
                "shopify-hex-encoding": "Digest matches, but it is "
                                        "hex-encoded; Shopify sends "
                                        "base64.",
                "shopify-base64-padding": "Digest matches, but the "
                                          "base64 padding (=) is "
                                          "missing; Shopify sends "
                                          "padded base64.",
                "shopify-base64-urlsafe": "Digest matches, but the "
                                          "base64 uses the URL-safe "
                                          "alphabet (- and _); "
                                          "Shopify sends standard "
                                          "base64 (+ and /).",
            }
            add(note, titles[note])
        result["verdict"] = "diagnosed"
        return result

    # --- failure variants -------------------------------------------------
    found = []  # (id, title, dedupe_key)

    # Secret variants.
    secret_variants = []
    if secret.strip() != secret:
        secret_variants.append(
            ("secret-whitespace",
             "Signature matches when surrounding whitespace is trimmed "
             "from your secret: the secret in your environment has "
             "extra whitespace.",
             secret.strip()))
    if provider == "stripe":
        if secret.startswith("whsec_"):
            secret_variants.append(
                ("whsec-prefix-stripped",
                 "Signature matches with the whsec_ prefix removed "
                 "from your secret.",
                 secret[len("whsec_"):]))
        else:
            secret_variants.append(
                ("whsec-prefix-missing",
                 "Signature matches when whsec_ is added to your "
                 "secret: your secret is missing its whsec_ prefix.",
                 "whsec_" + secret))
    for vid, title, alt_secret in secret_variants:
        if _matches_any(expected_hex(provider, alt_secret, body, ts),
                        parsed.digests):
            found.append((vid, title, ("secret", alt_secret)))

    # Body variants (dedupe identical transformed bytes, keep aliases).
    by_bytes = {}
    for vid, label, transformed in _body_variants(body):
        if transformed == body:
            continue
        by_bytes.setdefault(transformed, []).append((vid, label))
    for transformed, labels in by_bytes.items():
        candidate = hmac_hex(secret.encode("utf-8"),
                             signed_payload(provider, transformed, ts))
        if _matches_any(candidate, parsed.digests):
            vid, label = labels[0]
            aliases = [other for other_vid, other in labels[1:]]
            if vid.startswith("json-"):
                title = ("Signature matches a re-serialised form of "
                         "the supplied body: %s. The supplied bytes "
                         "differ from the signed bytes; this proves "
                         "the difference, not which side "
                         "re-serialised." % label)
            else:
                title = ("Signature matches the signed bytes: the "
                         "supplied body differs from the signed body "
                         "by %s." % label)
            if aliases:
                title += (" (The same bytes are also: %s.)"
                          % "; ".join(aliases))
            found.append((vid, title, ("body", transformed)))

    # Signed-payload shape variants.
    shapes = []
    if provider == "stripe":
        shapes = [
            ("payload-shape-body-only",
             "Signature matches HMAC of the body alone, without the "
             "\"t.\" prefix Stripe signs.",
             body),
            ("payload-shape-colon",
             "Signature matches \"t:body\" with a colon; Stripe signs "
             "\"t.body\" with a dot.",
             str(ts).encode("ascii") + b":" + body),
            ("payload-shape-no-separator",
             "Signature matches timestamp and body with no separator; "
             "Stripe signs \"t.body\".",
             str(ts).encode("ascii") + body),
        ]
    elif provider == "slack":
        shapes = [
            ("payload-shape-body-only",
             "Signature matches HMAC of the body alone; Slack signs "
             "\"v0:timestamp:body\".",
             body),
            ("payload-shape-no-version",
             "Signature matches \"timestamp:body\"; Slack signs "
             "\"v0:timestamp:body\".",
             str(ts).encode("ascii") + b":" + body),
            ("payload-shape-no-timestamp",
             "Signature matches \"v0:body\"; Slack signs "
             "\"v0:timestamp:body\".",
             b"v0:" + body),
        ]
        if ts > 10 ** 11:
            shapes.append((
                "timestamp-milliseconds",
                "Signature matches when the timestamp is converted "
                "from milliseconds to seconds (%d): pass unix "
                "seconds." % (ts // 1000),
                b"v0:" + str(ts // 1000).encode("ascii") + b":" + body))
    for vid, title, payload in shapes:
        if _matches_any(hmac_hex(secret.encode("utf-8"), payload),
                        parsed.digests):
            found.append((vid, title, ("shape", payload)))

    # Stripe millisecond timestamp inside the header itself: only
    # diagnose it when re-signing with the seconds form matches, so a
    # random signature with a millisecond t= stays a no-match.
    if provider == "stripe" and ts > 10 ** 11:
        seconds_payload = str(ts // 1000).encode("ascii") + b"." + body
        if _matches_any(hmac_hex(secret.encode("utf-8"),
                                 seconds_payload), parsed.digests):
            found.append((
                "timestamp-milliseconds",
                "Signature matches when the t= timestamp is "
                "converted from milliseconds to seconds (%d); "
                "Stripe sends unix seconds." % (ts // 1000),
                ("ts-ms", ts)))

    if found:
        for vid, title, _key in found:
            add(vid, title)
        result["verdict"] = "diagnosed"
        return result

    result["verdict"] = "no-match"
    result["checklist"] = NO_MATCH_CHECKLIST
    return result


# ------------------------------------------------------------------- input

def read_body(path):
    try:
        with open(path, "rb") as handle:
            body = handle.read(MAX_BODY_BYTES + 1)
    except FileNotFoundError:
        raise UsageError("body file not found: %s. Save the raw "
                         "request body to a file and pass its path "
                         "with --body-file." % path)
    except IsADirectoryError:
        raise UsageError("body file is a directory: %s. Pass the file "
                         "containing the raw request body." % path)
    except OSError as exc:
        raise UsageError("could not read body file %s: %s"
                         % (path, exc.strerror or exc))
    if len(body) == 0:
        raise UsageError("body file is empty: %s. The signature covers "
                         "the exact raw bytes received; an empty file "
                         "cannot be diagnosed." % path)
    if len(body) > MAX_BODY_BYTES:
        raise UsageError("body file is larger than %d bytes; refusing "
                         "to read it. Webhook bodies are far smaller "
                         "than this." % MAX_BODY_BYTES)
    return body


def read_secret(env_name):
    secret = os.environ.get(env_name)
    if secret is None or secret == "":
        raise UsageError(
            "secret environment variable %s is not set (or is empty). "
            "Set it first, e.g. export %s='your signing secret'. The "
            "secret is read from the environment only and is never "
            "printed." % (env_name, env_name))
    return secret


def parse_timestamp(value, flag="--timestamp"):
    try:
        ts = int(value)
    except (TypeError, ValueError):
        raise UsageError("%s must be an integer unix timestamp in "
                         "seconds, got %r" % (flag, _truncate(value)))
    if ts <= 0:
        raise UsageError("%s must be a positive unix timestamp in "
                         "seconds, got %d" % (flag, ts))
    return ts


# ------------------------------------------------------------------ output

def print_diagnosis(result):
    provider = result["provider"]
    if result["verdict"] == "verified":
        line = "VERIFIED - %s signature matches the raw body" % provider
        if result["timestamp"] is not None \
                and result["tolerance_seconds"]:
            line += (" and the timestamp is within the %ds tolerance"
                     % result["tolerance_seconds"])
        print(line + ".")
        return
    if result["verdict"] == "stale":
        print("MISMATCH - signature valid, timestamp rejected:")
    elif result["verdict"] == "diagnosed":
        print("MISMATCH - diagnosed:")
    else:
        print("MISMATCH - no known variant matched.")
        print("Most likely the wrong secret, or the body file is not "
              "the raw bytes received. This tool cannot tell which; "
              "check, in order:")
        for i, item in enumerate(result["checklist"], 1):
            print("  %d. %s" % (i, item))
        return
    for diag in result["diagnoses"]:
        print("  %s" % diag["title"])
        print("  Fix: %s" % diag["fix"])


# --------------------------------------------------------------------- CLI

def build_parser():
    parser = argparse.ArgumentParser(
        prog="webhook_signature_debugger.py",
        description=(
            "Webhook signature verification failed? Find which input "
            "is wrong. Verifies Stripe, GitHub, Slack, Shopify and generic "
            "HMAC-SHA256 webhook signatures locally; on mismatch it "
            "tests the known failure variants (re-serialised JSON, "
            "trailing newline, BOM, CRLF, secret whitespace, whsec_ "
            "prefix, stale/millisecond timestamp, header prefix/case) "
            "and names the matching one with the exact fix. The "
            "secret comes from an environment variable only and is "
            "never printed. Provider schemes verified against "
            "official docs on %s:\n%s" % (VERIFIED_STAMP, SOURCES)),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="webhook-signature-debugger " + VERSION)
    sub = parser.add_subparsers(dest="command")

    def common(p):
        p.add_argument("--provider", required=True, choices=PROVIDERS,
                       help="stripe, github, slack, shopify, or "
                            "generic (plain HMAC-SHA256 of the body)")
        p.add_argument("--body-file", required=True,
                       help="file containing the raw request body "
                            "bytes exactly as received")
        p.add_argument("--secret-env", default="WEBHOOK_SECRET",
                       metavar="NAME",
                       help="environment variable holding the signing "
                            "secret (default: WEBHOOK_SECRET). The "
                            "secret is never printed or stored.")
        p.add_argument("--timestamp", metavar="SECONDS",
                       help="unix timestamp in seconds: required for "
                            "slack diagnose (X-Slack-Request-"
                            "Timestamp); for sign, defaults to now. "
                            "Stripe diagnose reads t= from the header.")
        p.add_argument("--prefix", default="", metavar="PREFIX",
                       help="generic provider only: header prefix, "
                            "e.g. sha256=")
        p.add_argument("--json", action="store_true",
                       help="machine-readable JSON output")

    diag = sub.add_parser(
        "diagnose",
        help="verify a signature; on mismatch, name the wrong input")
    common(diag)
    diag.add_argument("--signature", required=True,
                      help="full signature header value as received, "
                           "e.g. 't=...,v1=...' (Stripe), "
                           "'sha256=...' (GitHub), 'v0=...' (Slack), "
                           "base64 (Shopify). A pasted header-name "
                           "prefix, e.g. 'Stripe-Signature: t=...', "
                           "is stripped.")
    diag.add_argument("--tolerance", type=int, default=300,
                      metavar="SECONDS",
                      help="timestamp tolerance for stripe/slack "
                           "(default 300; 0 disables the recency "
                           "check, as in Stripe's libraries)")
    diag.add_argument("--now", metavar="SECONDS",
                      help="override 'now' (unix seconds) for "
                           "reproducible checks and tests")

    sign = sub.add_parser(
        "sign",
        help="generate a valid signature header to test your handler")
    common(sign)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    try:
        if getattr(args, "tolerance", 0) < 0:
            raise UsageError("--tolerance must be 0 or more seconds")
        body = read_body(args.body_file)
        secret = read_secret(args.secret_env)
        timestamp = None
        if args.timestamp is not None:
            timestamp = parse_timestamp(args.timestamp)

        if args.command == "sign":
            ts = timestamp if timestamp is not None else int(time.time())
            name, value = sign_header(args.provider, secret, body, ts,
                                      args.prefix)
            shown_ts = ts if args.provider in ("stripe", "slack") \
                else None
            if args.json:
                print(json.dumps({
                    "provider": args.provider,
                    "header_name": name,
                    "header_value": value,
                    "timestamp": shown_ts,
                }, indent=2))
            else:
                if args.provider == "slack":
                    print("X-Slack-Request-Timestamp: %d" % ts)
                print("%s: %s" % (name, value))
            return 0

        now = parse_timestamp(args.now, "--now") \
            if args.now is not None else None
        result = diagnose(args.provider, secret, body, args.signature,
                          timestamp=timestamp,
                          tolerance=args.tolerance, now=now,
                          prefix=args.prefix)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print_diagnosis(result)
        return 0 if result["verified"] else 1
    except UsageError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"error": str(exc)}, indent=2),
                  file=sys.stderr)
        else:
            print("error: %s" % exc, file=sys.stderr)
        return 2
    except BrokenPipeError:  # pragma: no cover
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(main())
