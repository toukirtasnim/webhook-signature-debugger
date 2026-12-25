# Contributing

Thanks for helping make webhook signature failures diagnosable instead
of guessable.

## Running the tests

No dependencies and no install step. You need Python 3.9 or newer:

```bash
python3 -m unittest discover -s tests
sh examples/demo.sh
```

All tests must pass, and the demo must exit 0.

## Safety rules (non-negotiable)

1. The secret is read from an environment variable only. Never add a
   flag, file, or prompt that takes a secret value, and never print,
   store, or log the secret; `diagnose` must never print the
   expected signature (`sign` prints its generated signature, by
   design).
2. Comparisons stay constant-time (`hmac.compare_digest`).
3. No network access, ever. The tool works on files and headers the
   user already has.
4. Every example, fixture and test uses fictional secrets and bodies.
   Provider-published test vectors (such as GitHub's documented
   example) are the only exception, and must be labelled as such.
5. A diagnosis must be provable by re-signing: if no variant matches,
   the tool says so. Never add a guessed cause.

## Adding a provider or variant

Provider schemes must be verified against the provider's official
documentation, cited in the README sources with a dated verification
stamp, and covered by tests (valid, stale where applicable, malformed
header, sign→diagnose round trip). New failure variants need a test
that signs the original bytes and diagnoses the mangled ones, a plain
title naming what happened, and an exact fix. Update the README
variant table and add a CHANGELOG entry.

## Reporting a wrong diagnosis

Open a bug report with the provider, the command, and the smallest
**fictional** body/secret/header that reproduces it. Never paste a
real signing secret, a live signature header, or customer payload
data.
