"""Tests for webhook_signature_debugger. Run from the repo root:

    python3 -m unittest discover -s tests
"""

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

import webhook_signature_debugger as wsd  # noqa: E402

SECRET = "test-secret-not-real"
TS = 1767225600
BODY = b'{\n  "id": "evt_1",\n  "amount": 4200\n}'


def stripe_header(secret=SECRET, body=BODY, ts=TS):
    return wsd.sign_header("stripe", secret, body, ts)[1]


def diag(provider, secret, body, header, **kw):
    kw.setdefault("now", TS)
    return wsd.diagnose(provider, secret, body, header, **kw)


def ids(result):
    return [d["id"] for d in result["diagnoses"]]


class TestOfficialVectors(unittest.TestCase):
    def test_github_official_example(self):
        # GitHub docs "Validating webhook deliveries" test values,
        # verified 2026-12-23.
        result = diag(
            "github", "It's a Secret to Everybody", b"Hello, World!",
            "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c"
            "22c46f4379c8b043e17")
        self.assertTrue(result["verified"])
        self.assertEqual(result["verdict"], "verified")

    def test_github_sign_matches_official_example(self):
        _name, value = wsd.sign_header(
            "github", "It's a Secret to Everybody", b"Hello, World!", TS)
        self.assertEqual(
            value,
            "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c"
            "22c46f4379c8b043e17")


class TestStripe(unittest.TestCase):
    def test_valid(self):
        result = diag("stripe", SECRET, BODY, stripe_header())
        self.assertTrue(result["verified"])

    def test_multiple_v1_any_match_is_valid(self):
        bogus = "0" * 64
        header = "t=%d,v1=%s,v1=%s" % (
            TS, bogus, stripe_header().split("v1=")[1])
        self.assertTrue(diag("stripe", SECRET, BODY, header)["verified"])

    def test_v0_ignored(self):
        header = stripe_header() + ",v0=" + "0" * 64
        self.assertTrue(diag("stripe", SECRET, BODY, header)["verified"])

    def test_stale(self):
        result = diag("stripe", SECRET, BODY, stripe_header(),
                      now=TS + 3600)
        self.assertEqual(result["verdict"], "stale")
        self.assertIn("stale-timestamp", ids(result))
        self.assertFalse(result["verified"])

    def test_future_beyond_tolerance_is_stale(self):
        result = diag("stripe", SECRET, BODY, stripe_header(),
                      now=TS - 3600)
        self.assertEqual(result["verdict"], "stale")

    def test_tolerance_zero_disables_recency(self):
        result = diag("stripe", SECRET, BODY, stripe_header(),
                      now=TS + 999999, tolerance=0)
        self.assertTrue(result["verified"])

    def test_custom_tolerance(self):
        result = diag("stripe", SECRET, BODY, stripe_header(),
                      now=TS + 600, tolerance=900)
        self.assertTrue(result["verified"])

    def test_whsec_prefix_missing(self):
        header = stripe_header(secret="whsec_" + SECRET)
        result = diag("stripe", SECRET, BODY, header)
        self.assertIn("whsec-prefix-missing", ids(result))

    def test_whsec_prefix_stripped(self):
        header = stripe_header(secret=SECRET)
        result = diag("stripe", "whsec_" + SECRET, BODY, header)
        self.assertIn("whsec-prefix-stripped", ids(result))

    def test_millisecond_timestamp_in_header(self):
        header = stripe_header(ts=TS * 1000)
        result = diag("stripe", SECRET, BODY, header, now=TS)
        self.assertIn("timestamp-milliseconds", ids(result))

    def test_payload_shape_body_only(self):
        digest = hmac.new(SECRET.encode(), BODY,
                          hashlib.sha256).hexdigest()
        result = diag("stripe", SECRET, BODY,
                      "t=%d,v1=%s" % (TS, digest))
        self.assertIn("payload-shape-body-only", ids(result))

    def test_payload_shape_colon(self):
        payload = str(TS).encode() + b":" + BODY
        digest = hmac.new(SECRET.encode(), payload,
                          hashlib.sha256).hexdigest()
        result = diag("stripe", SECRET, BODY,
                      "t=%d,v1=%s" % (TS, digest))
        self.assertIn("payload-shape-colon", ids(result))

    def test_millisecond_header_seconds_signed_diagnosed(self):
        # Signature made over seconds, header t= in milliseconds.
        digest = stripe_header().split("v1=")[1]
        result = diag("stripe", SECRET, BODY,
                      "t=%d,v1=%s" % (TS * 1000, digest), now=TS)
        self.assertIn("timestamp-milliseconds", ids(result))

    def test_millisecond_header_random_signature_no_match(self):
        result = diag("stripe", SECRET, BODY,
                      "t=%d,v1=%s" % (TS * 1000, "a" * 64), now=TS)
        self.assertEqual(result["verdict"], "no-match")
        self.assertEqual(result["diagnoses"], [])

    def test_payload_shape_no_separator(self):
        payload = str(TS).encode() + BODY
        digest = hmac.new(SECRET.encode(), payload,
                          hashlib.sha256).hexdigest()
        result = diag("stripe", SECRET, BODY,
                      "t=%d,v1=%s" % (TS, digest))
        self.assertIn("payload-shape-no-separator", ids(result))

    def test_malformed_no_t(self):
        with self.assertRaises(wsd.UsageError):
            diag("stripe", SECRET, BODY, "v1=" + "a" * 64)

    def test_malformed_no_v1(self):
        with self.assertRaises(wsd.UsageError):
            diag("stripe", SECRET, BODY, "t=%d,v0=%s" % (TS, "a" * 64))

    def test_malformed_t_not_int(self):
        with self.assertRaises(wsd.UsageError):
            diag("stripe", SECRET, BODY,
                 "t=soon,v1=" + "a" * 64)

    def test_malformed_not_key_value(self):
        with self.assertRaises(wsd.UsageError):
            diag("stripe", SECRET, BODY, "garbage")


class TestGithub(unittest.TestCase):
    def header(self, secret=SECRET, body=BODY):
        return wsd.sign_header("github", secret, body, TS)[1]

    def test_valid(self):
        self.assertTrue(
            diag("github", SECRET, BODY, self.header())["verified"])

    def test_missing_prefix_diagnosed(self):
        bare = self.header().split("=", 1)[1]
        result = diag("github", SECRET, BODY, bare)
        self.assertIn("missing-prefix", ids(result))
        self.assertFalse(result["verified"])

    def test_extra_prefix_diagnosed(self):
        result = diag("github", SECRET, BODY,
                      "sha256=" + self.header())
        self.assertIn("extra-prefix", ids(result))

    def test_uppercase_hex_diagnosed(self):
        header = "sha256=" + self.header().split("=", 1)[1].upper()
        result = diag("github", SECRET, BODY, header)
        self.assertIn("uppercase-hex", ids(result))

    def test_sha1_legacy_diagnosed(self):
        digest = hmac.new(SECRET.encode(), BODY,
                          hashlib.sha1).hexdigest()
        result = diag("github", SECRET, BODY, "sha1=" + digest)
        self.assertIn("github-sha1", ids(result))

    def test_sha256_digest_with_sha1_prefix_diagnosed(self):
        digest = self.header().split("=", 1)[1]
        result = diag("github", SECRET, BODY, "sha1=" + digest)
        self.assertIn("github-sha1-header", ids(result))

    def test_wrong_secret_no_match(self):
        result = diag("github", "other-secret", BODY, self.header())
        self.assertEqual(result["verdict"], "no-match")
        self.assertTrue(result["checklist"])


class TestSlack(unittest.TestCase):
    def header(self, secret=SECRET, body=BODY, ts=TS):
        return wsd.sign_header("slack", secret, body, ts)[1]

    def test_valid(self):
        result = diag("slack", SECRET, BODY, self.header(),
                      timestamp=TS)
        self.assertTrue(result["verified"])

    def test_timestamp_required(self):
        with self.assertRaises(wsd.UsageError):
            diag("slack", SECRET, BODY, self.header())

    def test_stale(self):
        result = diag("slack", SECRET, BODY, self.header(),
                      timestamp=TS, now=TS + 3600)
        self.assertEqual(result["verdict"], "stale")

    def test_millisecond_timestamp_diagnosed(self):
        result = diag("slack", SECRET, BODY, self.header(),
                      timestamp=TS * 1000, now=TS)
        self.assertIn("timestamp-milliseconds", ids(result))

    def test_payload_shape_no_version(self):
        payload = str(TS).encode() + b":" + BODY
        digest = hmac.new(SECRET.encode(), payload,
                          hashlib.sha256).hexdigest()
        result = diag("slack", SECRET, BODY, "v0=" + digest,
                      timestamp=TS)
        self.assertIn("payload-shape-no-version", ids(result))

    def test_missing_prefix_diagnosed(self):
        bare = self.header().split("=", 1)[1]
        result = diag("slack", SECRET, BODY, bare, timestamp=TS)
        self.assertIn("missing-prefix", ids(result))

    def test_payload_shape_body_only(self):
        digest = hmac.new(SECRET.encode(), BODY,
                          hashlib.sha256).hexdigest()
        result = diag("slack", SECRET, BODY, "v0=" + digest,
                      timestamp=TS)
        self.assertIn("payload-shape-body-only", ids(result))

    def test_payload_shape_no_timestamp(self):
        digest = hmac.new(SECRET.encode(), b"v0:" + BODY,
                          hashlib.sha256).hexdigest()
        result = diag("slack", SECRET, BODY, "v0=" + digest,
                      timestamp=TS)
        self.assertIn("payload-shape-no-timestamp", ids(result))


class TestGeneric(unittest.TestCase):
    def test_valid_no_prefix(self):
        _n, value = wsd.sign_header("generic", SECRET, BODY, TS)
        self.assertTrue(diag("generic", SECRET, BODY, value)["verified"])

    def test_valid_with_prefix(self):
        _n, value = wsd.sign_header("generic", SECRET, BODY, TS,
                                    prefix="sha256=")
        result = diag("generic", SECRET, BODY, value, prefix="sha256=")
        self.assertTrue(result["verified"])

    def test_missing_prefix_diagnosed(self):
        _n, value = wsd.sign_header("generic", SECRET, BODY, TS)
        result = diag("generic", SECRET, BODY, value, prefix="sha256=")
        self.assertIn("missing-prefix", ids(result))

    def test_extra_prefix_diagnosed(self):
        _n, value = wsd.sign_header("generic", SECRET, BODY, TS,
                                    prefix="sha256=")
        result = diag("generic", SECRET, BODY, "sha256=" + value,
                      prefix="sha256=")
        self.assertIn("extra-prefix", ids(result))

    def test_uppercase_hex_diagnosed(self):
        _n, value = wsd.sign_header("generic", SECRET, BODY, TS,
                                    prefix="sha256=")
        header = "sha256=" + value.split("=", 1)[1].upper()
        result = diag("generic", SECRET, BODY, header,
                      prefix="sha256=")
        self.assertIn("uppercase-hex", ids(result))


class TestShopify(unittest.TestCase):
    def header(self, secret=SECRET, body=BODY):
        return wsd.sign_header("shopify", secret, body, TS)[1]

    def test_sign_is_base64_and_valid(self):
        value = self.header()
        self.assertEqual(len(base64.b64decode(value)), 32)
        result = diag("shopify", SECRET, BODY, value)
        self.assertTrue(result["verified"])

    def test_hex_instead_of_base64_diagnosed(self):
        digest = hmac.new(SECRET.encode(), BODY,
                          hashlib.sha256).hexdigest()
        result = diag("shopify", SECRET, BODY, digest)
        self.assertIn("shopify-hex-encoding", ids(result))
        self.assertFalse(result["verified"])

    def test_missing_base64_padding_diagnosed(self):
        value = self.header().rstrip("=")
        result = diag("shopify", SECRET, BODY, value)
        self.assertIn("shopify-base64-padding", ids(result))

    def test_urlsafe_base64_diagnosed(self):
        # Find a body whose base64 digest uses + or / deterministically.
        for i in range(1000):
            body = b'{"n": %d}' % i
            value = self.header(body=body)
            if "+" in value or "/" in value:
                break
        urlsafe = value.replace("+", "-").replace("/", "_")
        result = diag("shopify", SECRET, body, urlsafe)
        self.assertIn("shopify-base64-urlsafe", ids(result))

    def test_malformed_base64(self):
        with self.assertRaises(wsd.UsageError):
            diag("shopify", SECRET, BODY, "not base64!!")

    def test_wrong_secret_no_match(self):
        result = diag("shopify", "other-secret", BODY, self.header())
        self.assertEqual(result["verdict"], "no-match")


class TestHeaderNamePrefix(unittest.TestCase):
    def test_pasted_header_name_stripped_all_providers(self):
        cases = [
            ("stripe", "Stripe-Signature: " + stripe_header(), {}),
            ("github", "X-Hub-Signature-256: "
             + wsd.sign_header("github", SECRET, BODY, TS)[1], {}),
            ("slack", "X-Slack-Signature: "
             + wsd.sign_header("slack", SECRET, BODY, TS)[1],
             {"timestamp": TS}),
            ("shopify", "X-Shopify-Hmac-Sha256: "
             + wsd.sign_header("shopify", SECRET, BODY, TS)[1], {}),
            # Header names are case-insensitive.
            ("github", "x-hub-signature-256: "
             + wsd.sign_header("github", SECRET, BODY, TS)[1], {}),
        ]
        for provider, header, kw in cases:
            result = diag(provider, SECRET, BODY, header, **kw)
            self.assertTrue(result["verified"], (provider, header))


class TestBodyVariants(unittest.TestCase):
    """Each variant: sign the original bytes, diagnose mangled bytes."""

    def check(self, signed_body, supplied_body, expect_id):
        header = stripe_header(body=signed_body)
        result = diag("stripe", SECRET, supplied_body, header)
        self.assertIn(expect_id, ids(result),
                      "%s not in %s" % (expect_id, ids(result)))
        self.assertFalse(result["verified"])

    def test_json_compact(self):
        compact = b'{"id":"evt_1","amount":4200}'
        self.check(compact, BODY, "json-compact")

    def test_json_compact_sorted(self):
        body = b'{"b": 1, "a": 2}'
        signed = b'{"a":2,"b":1}'
        self.check(signed, body, "json-compact-sorted")

    def test_json_pretty(self):
        compact = b'{"id":"evt_1","amount":4200}'
        self.check(BODY, compact, "json-pretty")

    def test_json_pretty_sorted(self):
        body = b'{"b":1,"a":2}'
        signed = b'{\n  "a": 2,\n  "b": 1\n}'
        self.check(signed, body, "json-pretty-sorted")

    def test_trailing_newline_missing(self):
        self.check(BODY + b"\n", BODY, "trailing-newline-missing")

    def test_trailing_newline_extra(self):
        self.check(BODY, BODY + b"\n", "trailing-newline-extra")

    def test_bom_extra(self):
        self.check(BODY, b"\xef\xbb\xbf" + BODY, "bom-extra")

    def test_bom_missing(self):
        self.check(b"\xef\xbb\xbf" + BODY, BODY, "bom-missing")

    def test_crlf_vs_lf(self):
        supplied = BODY.replace(b"\n", b"\r\n")
        self.check(BODY, supplied, "crlf-vs-lf")

    def test_lf_vs_crlf(self):
        signed = BODY.replace(b"\n", b"\r\n")
        self.check(signed, BODY, "lf-vs-crlf")

    def test_trailing_crlf_missing(self):
        self.check(BODY + b"\r\n", BODY, "trailing-crlf-missing")

    def test_trailing_cr_missing(self):
        self.check(BODY + b"\r", BODY, "trailing-cr-missing")

    def test_body_whitespace_trimmed(self):
        self.check(BODY, b"  " + BODY + b"\n",
                   "body-whitespace-trimmed")

    def test_body_whitespace_missing(self):
        # Signed body had a leading space the supplied body lacks.
        self.check(b" " + BODY, BODY, "body-whitespace-missing")

    def test_secret_whitespace(self):
        header = stripe_header(secret=SECRET)
        result = diag("stripe", "  " + SECRET + "\n", BODY, header)
        self.assertIn("secret-whitespace", ids(result))

    def test_wrong_secret_and_body_no_match(self):
        header = stripe_header(secret="someone-elses-secret")
        result = diag("stripe", SECRET, BODY, header)
        self.assertEqual(result["verdict"], "no-match")
        self.assertEqual(result["diagnoses"], [])
        self.assertGreaterEqual(len(result["checklist"]), 4)


class TestSignRoundtrip(unittest.TestCase):
    def test_roundtrip_all_providers(self):
        for provider in wsd.PROVIDERS:
            _n, value = wsd.sign_header(provider, SECRET, BODY, TS,
                                        prefix="sha256=")
            result = diag(provider, SECRET, BODY, value, timestamp=TS,
                          prefix="sha256=")
            self.assertTrue(result["verified"], provider)

    def test_sign_header_names(self):
        self.assertEqual(
            wsd.sign_header("stripe", SECRET, BODY, TS)[0],
            "Stripe-Signature")
        self.assertEqual(
            wsd.sign_header("github", SECRET, BODY, TS)[0],
            "X-Hub-Signature-256")
        self.assertEqual(
            wsd.sign_header("slack", SECRET, BODY, TS)[0],
            "X-Slack-Signature")
        self.assertEqual(
            wsd.sign_header("shopify", SECRET, BODY, TS)[0],
            "X-Shopify-Hmac-Sha256")


class TestInputErrors(unittest.TestCase):
    def test_missing_body_file(self):
        with self.assertRaises(wsd.UsageError):
            wsd.read_body(os.path.join(REPO, "no-such-file.json"))

    def test_empty_body_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            path = fh.name
        try:
            with self.assertRaises(wsd.UsageError):
                wsd.read_body(path)
        finally:
            os.unlink(path)

    def test_directory_body_file(self):
        with self.assertRaises(wsd.UsageError):
            wsd.read_body(REPO)

    def test_oversized_body_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"x" * (wsd.MAX_BODY_BYTES + 1))
            path = fh.name
        try:
            with self.assertRaises(wsd.UsageError):
                wsd.read_body(path)
        finally:
            os.unlink(path)

    def test_missing_secret_env(self):
        os.environ.pop("WSD_TEST_SECRET_XYZ", None)
        with self.assertRaises(wsd.UsageError):
            wsd.read_secret("WSD_TEST_SECRET_XYZ")

    def test_empty_secret_env(self):
        os.environ["WSD_TEST_SECRET_XYZ"] = ""
        try:
            with self.assertRaises(wsd.UsageError):
                wsd.read_secret("WSD_TEST_SECRET_XYZ")
        finally:
            os.environ.pop("WSD_TEST_SECRET_XYZ", None)

    def test_malformed_hex(self):
        with self.assertRaises(wsd.UsageError):
            diag("github", SECRET, BODY, "sha256=not-hex!")

    def test_short_digest(self):
        with self.assertRaises(wsd.UsageError):
            diag("github", SECRET, BODY, "sha256=" + "a" * 32)

    def test_empty_header(self):
        with self.assertRaises(wsd.UsageError):
            diag("github", SECRET, BODY, "  ")


class TestHostileBodies(unittest.TestCase):
    def test_deeply_nested_json_no_traceback(self):
        body = b"[" * 5000 + b"]" * 5000
        header = stripe_header(body=b"{}")
        result = diag("stripe", SECRET, body, header)
        self.assertEqual(result["verdict"], "no-match")

    def test_lone_surrogate_json_no_traceback(self):
        body = b'{"a": "\\ud800"}'
        header = stripe_header(body=b"{}")
        result = diag("stripe", SECRET, body, header)
        self.assertEqual(result["verdict"], "no-match")

    def test_malformed_header_echo_truncated(self):
        with self.assertRaises(wsd.UsageError) as ctx:
            diag("stripe", SECRET, BODY, "x" * 500)
        self.assertLess(len(str(ctx.exception)), 250)
        self.assertNotIn("x" * 100, str(ctx.exception))


class TestCLI(unittest.TestCase):
    def run_cli(self, args, env_secret=SECRET):
        env = dict(os.environ)
        if env_secret is None:
            env.pop("WEBHOOK_SECRET", None)
        else:
            env["WEBHOOK_SECRET"] = env_secret
        return subprocess.run(
            [sys.executable,
             os.path.join(REPO, "webhook_signature_debugger.py")] + args,
            capture_output=True, text=True, env=env, cwd=REPO)

    def body_path(self):
        fh = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
        fh.write(BODY)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_help_exit_0_and_stamp(self):
        proc = self.run_cli(["--help"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("2026-12-23", proc.stdout)
        self.assertIn("docs.stripe.com", proc.stdout)

    def test_no_command_exit_2(self):
        self.assertEqual(self.run_cli([]).returncode, 2)

    def test_sign_then_diagnose_exit_codes(self):
        path = self.body_path()
        sign = self.run_cli(["sign", "--provider", "stripe",
                             "--body-file", path,
                             "--timestamp", str(TS)])
        self.assertEqual(sign.returncode, 0, sign.stderr)
        header = sign.stdout.strip().split(": ", 1)[1]
        ok = self.run_cli(["diagnose", "--provider", "stripe",
                           "--body-file", path, "--signature", header,
                           "--now", str(TS)])
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("VERIFIED", ok.stdout)
        bad = self.run_cli(["diagnose", "--provider", "stripe",
                            "--body-file", path, "--signature", header,
                            "--now", str(TS + 3600)])
        self.assertEqual(bad.returncode, 1)

    def test_json_output_valid_and_secret_free(self):
        path = self.body_path()
        header = stripe_header()
        proc = self.run_cli(["diagnose", "--provider", "stripe",
                             "--body-file", path, "--signature", header,
                             "--now", str(TS), "--json"])
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertTrue(data["verified"])
        self.assertNotIn(SECRET, proc.stdout + proc.stderr)

    def test_secret_never_in_any_output(self):
        path = self.body_path()
        for args in (
                ["sign", "--provider", "slack", "--body-file", path,
                 "--timestamp", str(TS)],
                ["diagnose", "--provider", "github", "--body-file", path,
                 "--signature", "sha256=" + "b" * 64],
                ["diagnose", "--provider", "stripe", "--body-file", path,
                 "--signature", "garbage"]):
            proc = self.run_cli(args)
            self.assertNotIn(SECRET, proc.stdout + proc.stderr, args)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)

    def test_missing_secret_exit_2(self):
        path = self.body_path()
        proc = self.run_cli(["sign", "--provider", "github",
                             "--body-file", path], env_secret=None)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("WEBHOOK_SECRET", proc.stderr)

    def test_missing_body_exit_2_no_traceback(self):
        proc = self.run_cli(["sign", "--provider", "github",
                             "--body-file", "nope.json"])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)

    def test_malformed_header_exit_2(self):
        path = self.body_path()
        proc = self.run_cli(["diagnose", "--provider", "stripe",
                             "--body-file", path,
                             "--signature", "hello"])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)

    def test_slack_sign_prints_timestamp_header(self):
        path = self.body_path()
        proc = self.run_cli(["sign", "--provider", "slack",
                             "--body-file", path,
                             "--timestamp", str(TS)])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("X-Slack-Request-Timestamp: %d" % TS, proc.stdout)
        self.assertIn("X-Slack-Signature: v0=", proc.stdout)

    def test_version(self):
        proc = self.run_cli(["--version"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn(wsd.VERSION, proc.stdout)

    def test_sign_json_shape(self):
        path = self.body_path()
        proc = self.run_cli(["sign", "--provider", "shopify",
                             "--body-file", path, "--json"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["provider"], "shopify")
        self.assertEqual(data["header_name"], "X-Shopify-Hmac-Sha256")
        self.assertEqual(len(base64.b64decode(data["header_value"])),
                         32)
        self.assertIsNone(data["timestamp"])

    def test_demo_script(self):
        proc = subprocess.run(["sh", "examples/demo.sh"],
                              capture_output=True, text=True, cwd=REPO)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Demo OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
