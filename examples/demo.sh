#!/bin/sh
# Demo: sign a fictional Stripe-style body, then diagnose a valid
# delivery, a re-serialised-JSON failure, a wrong secret, and a stale
# timestamp. Uses a clearly fictional demo secret and fixed times, so
# the output is the same on every run. Exit 0 means every case behaved
# as documented.
set -u
cd "$(dirname "$0")/.." || exit 1

export WEBHOOK_SECRET='demo-webhook-secret-not-real'
TS=1767225600
fail=0

echo "== 1. Sign the raw body (Stripe scheme, fixed timestamp) =="
HEADER=$(python3 webhook_signature_debugger.py sign --provider stripe \
  --body-file examples/body.json --timestamp "$TS" \
  | sed 's/^Stripe-Signature: //')
echo "Stripe-Signature: $HEADER"

echo
echo "== 2. Diagnose the valid delivery (expect VERIFIED, exit 0) =="
python3 webhook_signature_debugger.py diagnose --provider stripe \
  --body-file examples/body.json --signature "$HEADER" --now "$TS"
[ $? -eq 0 ] || fail=1

echo
echo "== 3. Same signature, re-serialised JSON body (expect diagnosed, exit 1) =="
python3 webhook_signature_debugger.py diagnose --provider stripe \
  --body-file examples/body-reserialised.json --signature "$HEADER" \
  --now "$TS"
[ $? -eq 1 ] || fail=1

echo
echo "== 4. Wrong secret (expect no known variant, exit 1) =="
WEBHOOK_SECRET='demo-wrong-secret-not-real' \
  python3 webhook_signature_debugger.py diagnose --provider stripe \
  --body-file examples/body.json --signature "$HEADER" --now "$TS"
[ $? -eq 1 ] || fail=1

echo
echo "== 5. Valid signature replayed an hour later (expect stale, exit 1) =="
python3 webhook_signature_debugger.py diagnose --provider stripe \
  --body-file examples/body.json --signature "$HEADER" \
  --now $((TS + 3600))
[ $? -eq 1 ] || fail=1

echo
if [ "$fail" -eq 0 ]; then
  echo "Demo OK: valid verified, re-serialised JSON named, wrong secret"
  echo "unmatched, stale timestamp rejected."
else
  echo "Demo FAILED: a case did not behave as documented."
fi
exit "$fail"
