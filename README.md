# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/seviragrup45/log-secret-redactor-fastest/rank.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/seviragrup45/log-secret-redactor-fastest/reward.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Bounty: https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f

`main.ts` (Node.js standard library only) reads the one log in
`/input/<id>.in` and writes `/output/<id>.out` with, in exact
order: API keys `(sk|pk|mfk)_[A-Za-z0-9_-]{12,}` replaced by
`[KEY]`, emails by `[EMAIL]`, and 16-digit card sequences by
`[CARD]` — every other byte untouched.

The naive three-regex version spent most of its time backtracking
in the email pattern. This version works on the latin1 view of the
bytes (all patterns are ASCII-only), scans keys by `_` and emails
by `@` replicating the regexes' leftmost-greedy semantics exactly,
and keeps the card regex: about 8x faster on the 1.8 MB practice
log with byte-identical output, fuzz-verified against the regexes.

Licensed under MIT; see the LICENSE file beside this one.
