# Equal-sequence retransmission correction, 12 December 2026

## Why this matters to the submitted entry

An incident responder should not lose a valid captured TLS record because a later conflicting duplicate sorts
before it alphabetically. This increment addresses **usefulness, completeness and documentation clarity** in
the [2026 Volatility Plugin Contest rules](https://volatilityfoundation.org/volatility-plugin-contest/), for the
vol3-ktls entry submitted on 4 December. It is a tested software correction, not an additional contest entry,
an award, or evidence that anyone deployed the plugin in an investigation.

## Reproduction and result

`streams()` sorted `(sequence_offset, payload)` tuples. Equal offsets therefore selected the lexicographically
smaller payload, even when it was captured later. Sorting only by offset preserves capture order for ties and
retains the existing lower-offset overlap policy.

The regression uses both pcap and pcapng, both payload orders, a longer duplicate, and a shorter duplicate.
A ninth case wraps the public RFC 8448 client record in a synthetic capture and appends a deliberately corrupted
duplicate with the same TCP sequence. No private keys or real customer traffic are involved.

| Check | Before | After |
|---|---|---|
| Nine regression cases | 7 failed, 2 passed | 9 passed |
| RFC record plus corrupt duplicate | 0 records opened, 0 bytes | 1 record opened, exact 50-byte RFC payload |
| Full suite, Debian 6.1 sample | not claimed for old code in this round | 38 passed |
| Full suite, Debian 6.12 sample | not claimed for old code in this round | 38 passed |
| Full suite, Debian 5.10 without kTLS | not claimed for old code in this round | 26 passed, 12 intentionally skipped |
| `streams()` mutation campaign | not run against old code | 40 killed, 0 survived, 0 timeout |

Commands, from the repository root:

```sh
.venv/bin/pytest -q tests/test_lib.py -k 'equal_sequence or conflicting_retransmission'
.venv/bin/pytest tests -rs
KVER=6.12.115+deb13.1-cloud-amd64 KTLS_WORK=$PWD/sample/work-6.12 .venv/bin/pytest tests -rs
KVER=5.10.0-32-cloud-amd64 KTLS_WORK=$PWD/sample/work-5.10 .venv/bin/pytest tests -rs
```

Run the three sample suites sequentially: Volatility subprocesses share a symbol cache by default. Initial
parallel runs in this round returned subprocess failures (1 on 6.1, 2 on 6.12); the isolated reruns are the
reported result. The initial failures did not expose stderr, so their cause is not established.

Outputs: [before](red.txt), [nine regression cases after](green-focused.txt),
[6.1](green-6.1.txt), [6.12](green-6.12.txt), [5.10](green-5.10.txt),
[mutation results](mutations.txt). For mutation reproduction, use the flat disposable-copy setup in
`tests/run_mutmut.sh`, with the run restricted to:

```sh
mutmut run --max-children 4 'ktls_lib.x_streams__mutmut_*'
```

## Limits

The conflict capture is synthetic and uses an RFC vector, not a new native capture. The existing memory
images remain unchanged. This does not change differing-offset overlap policy, missing-packet handling,
SYN-with-data behavior, connection reuse, or checksum validation. It does not claim to reproduce which
conflicting bytes a particular endpoint actually accepted. No external user or reviewer endorsement is claimed.
