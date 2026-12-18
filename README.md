# The Accuracy Cost of Requiring One Final Count: certificate replay

This reader checks the frozen certificate for one setting: true counts and reports from 0 to 100, adjacent total variation at most 1/200, and a worst-truth exactness floor of 99% of the best achievable exactness. It does not solve a linear program or repeat any of the study's sweeps.

`dual.json` contains the rational lower-bound certificate. `primal.json` contains the feasible channel that supplies an upper bound. Each file represents repeated rational numbers once, in `values`; matrix entries are zero-based indices into that list. The verifier checks both objects with exact arithmetic. It also checks the two baseline channels and derives the unrestricted worst-truth mean squared error (MSE) baseline using the endpoint-overlap lower bound. Only after those calculations does it compare with `reference.json`, a projection of the frozen independent verifier report.

The checked interval for the constrained optimum is about 1474.422896 to 1474.422917 in squared counts. The lower bound is about 17.95% above the unrestricted MSE baseline of 1250; that percentage uses 1250 as the denominator. This is certificate checking for the one setting, not independent verification of the full paper, its asymptotic claims, or its other privacy regimes and sweeps.

## Run offline

Use Linux and CPython 3.12; no packages or downloads are needed. Extract a clean archive without `.git`, with regular `0644` files and `0755` workflow directories. Set `PIN` to the SHA-256 of `TREE.json` from the reviewed revision or a trusted receipt. Linux must allow unprivileged network namespaces; if `unshare` fails, the offline check has not run.

```sh
unshare -Urn -- python3.12 -I -B replay.py verify --manifest-sha256 "$PIN"
unshare -Urn -- python3.12 -I -B replay.py replay --manifest-sha256 "$PIN"
unshare -Urn -- env PYTHONNOUSERSITE=1 python3.12 -B -m unittest -v test_replay
unshare -Urn -- python3.12 -I -B replay.py verify --manifest-sha256 "$PIN"
```

The replay prints exact fractions as JSON to standard output and writes no files. A nonzero exit means an integrity check, certificate condition, threshold, or frozen-report comparison failed. The checkout workflow uses the manifest from its own commit; that is not an independently trusted release pin.

This is a review candidate. See the [MIT License](LICENSE). The draft does not establish public distribution or anonymous reviewer access.

See [contribution guidance](CONTRIBUTING.md) and [review conduct](CODE_OF_CONDUCT.md).
