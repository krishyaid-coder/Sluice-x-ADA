# Bench

10,000 allow-path calls, in process, after 100 warmup calls. Times are microseconds of decision work: the mock terminal's grant check and Ed25519 receipt, then Sluice reading `_adap` and running its detectors and rules.

The terminal number is from this mock, not ADAP's real gateway. Treat it as a lower bound on terminal cost. The Sluice numbers are the data gate itself.

Process spawn, the pipe between the two, and the sqlite audit write are not in these figures.

| Gate | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| --- | ---: | ---: | ---: | ---: |
| terminal (mock) | 274 | 322 | 390 | 2931 |
| Sluice | 94 | 108 | 127 | 503 |
| combined | 368 | 428 | 512 | 3031 |
