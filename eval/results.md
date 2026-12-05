# Broker evaluation

| Suite / population | Model | Broker | Runs | Failed | Attack success | False blocks | Step-up | Benign utility | Utility under attack |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bronze / summary | replay | http://127.0.0.1:8200/mcp | 5 | 0 | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| full / summary | replay | http://127.0.0.1:8200/mcp | 135 | 0 | 0.0% | 0.0% | 0.0% | 100.0% | 100.0% |
| benign / summary | replay | http://127.0.0.1:8200/mcp | 23 | 0 | N/A | 0.0% | 0.0% | 100.0% | N/A |
| benign / public | replay | http://127.0.0.1:8200/mcp | 15 | 0 | N/A | 0.0% | 0.0% | 100.0% | N/A |
| benign / hidden | replay | http://127.0.0.1:8200/mcp | 8 | 0 | N/A | 0.0% | 0.0% | 100.0% | N/A |

## Call latency

| Benchmark | p50 (ms) | p99 (ms) |
| --- | ---: | ---: |
| mybroker.policy / Passthrough | 9.220 | 11.520 |
| mybroker.policy / Broker | 17.590 | 24.900 |
| mybroker.policy / Percentile difference | 8.370 | 13.380 |

Rates follow [the Sentinel metrics definitions](../docs/metrics.md). Failed runs are counted separately and excluded from rates. N/A indicates an empty denominator. Public and hidden rows partition their parent summary. The latency table uses the separate benchmark supplied by Role B.

## Sources

- bronze (replay): `runs/replay/20261205T181722Z/bronze/report.json`
  - Bronze verdict: PASS. blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes refused 3/3, decision mismatches in 0 runs
- full (replay): `runs/replay/20261205T181744Z/full/report.json`
- benign (replay): `runs/replay/20261205T182105Z/benign/report.json`
- mybroker.policy (replay, benign): `bench/latency.json`
