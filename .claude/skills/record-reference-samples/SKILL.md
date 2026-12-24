---
name: record-reference-samples
description: Ask the reference haproxy what a sample expression, converter, fetch, ACL or log-format evaluates to, or what it says when refusing one, and compare thousands of cases with the Rust code. Use when adding or changing a fetch, converter, matching method or rule keyword.
---
# Compare expressions with the reference

```sh
python3 -I crates/hap-sample/tests/data/record.py --out /tmp/rec --seed 7 --random 3000 --fuzz 2500
HAP_SAMPLE_RECORDS=/tmp/rec cargo test -p hap-sample --test reference -- --nocapture
```

Without options `record.py` rewrites the committed records next to it. For a new keyword add fixed cases
(`LOG_CASES`, `ACL_CASES`, `value_cases`) and teach `random_cases`/`match_cases` to produce it.

## How the reference is asked

- Messages: `haproxy -c` with the case on one line. `%[...]` in `http-request return hdr a '...'` parses it.
- Values: `http-request return status 200 hdr r0 "%[e0]" hdr r1 "%[e1]" ...`, then one request. A line holds
  64 words, so about 20 per rule. An empty value may leave the header out. End chains with `,hex`.
- ACL results: declare `acl x0 ...` and return `"%[acl(x0)]"`.
- Response fetches need a server behind the proxy; the recorder only covers requests.

## Before believing a difference

Run the case alone. Results that change with the neighbours are C reusing memory:

- `has_ctl` without parentheses writes its mask into the shared empty argument list, after which every
  keyword used without arguments sees it (hashes turn on avalanche).
- `iif` leaves its string's size unset; `json` and `be2hex` after it then succeed or fail at random.
- Real quirks that look like this and are reproduced: `le2dec` shifts an `int`, `-m len` compares unsigned.
