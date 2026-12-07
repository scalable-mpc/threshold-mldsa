# Threshold ML-DSA

Threshold ML-DSA-44 signatures with secure multi-party computation: Quorus
(Bienstock et al., "Quorus: Threshold ML-DSA", USENIX Security 2026, eprint
2025/1163). The parties hold Shamir shares of an ML-DSA-44 secret key over the
ML-DSA field `F_q`, `q = 8380417`. They make the key, prepare `B` signing
attempts for each of `S` messages, and make standard FIPS 204 signatures. Each
party checks each signature with RustCrypto `ml-dsa`, an independent FIPS 204
implementation.

The design, the protocol steps and their costs are in
[`docs/threshold_mldsa.md`](docs/threshold_mldsa.md). Only ML-DSA-44 is
implemented.

This implementation runs on the [velox](https://github.com/scalable-mpc/velox)
MPC engine, through its Planner. Other engines can also implement the
protocol. The code was in the velox repository as `apps/threshold_mldsa`
(velox issue 19) until 2026-12; this repository keeps its history.

## Engine version

`Cargo.toml` pins velox to one commit (`rev`), and `Cargo.lock` is committed.
To move to a newer engine, change `rev`, run `cargo update -p velox`, and run the
checks below.

### Use a local velox checkout

To build against a local velox, put this in `.cargo/config.toml` (do not commit
it):

```toml
[patch."https://github.com/scalable-mpc/velox.git"]
velox = { path = "../velox/velox" }
```

## Build

```bash
cargo build --release
cargo test --release
```

## Run on one machine

1. **Configuration files.** Build the velox `config` binary at the pinned commit,
   and generate the files for `n` parties. The scripts read them from
   `testdata/<n>/`. The command also writes `ip_file` in the current directory.

   ```bash
   cargo install --git https://github.com/scalable-mpc/velox.git --rev 83ab98bbb0f1d962ec55970152a92d76fa65c279 config
   mkdir -p testdata/4
   config --base_port 15000 --client_base_port 19000 --client_run_port 19500 --NumNodes 4 --blocksize 100 --delay 100 --target testdata/4/ --local true
   ```

2. **Run.** `scripts/test_threshold_mldsa.sh {num_parties} {comp} [attempts B] [messages S]`.
   `{comp}` must be at least 2; use 10. `B` is the number of signing attempts
   for each message (default 16), and `S` the number of messages (default 1).

   ```bash
   bash scripts/test_threshold_mldsa.sh 4 10 8
   bash scripts/test_threshold_mldsa.sh 4 10 8 2    # two signatures in one run
   ```

   `TESTDIR` (configuration folder) and `TYPE` (build profile, default
   `release`) change the defaults. Each party runs under `/usr/bin/time`, which
   writes its peak memory to `logs/rss-<i>-mldsa_n_<n>_<comp>.txt`.

3. **Results.** The syncer writes the phase latencies to
   `logs/syncer_mldsa_n_<n>_<comp>.log`. The run is done when this log shows
   `status {"output"}`. Each party writes `logs/party-<i>-mldsa_n_<n>_<comp>.log`
   with these lines:
   - `ThresholdMlDsa: public key of 1312 bytes, tr = …`, the same at every party;
   - for each message, `ThresholdMlDsa: message <i>: signature of 2420 bytes …
     RustCrypto ml-dsa accepts it: true`, or `message <i>: no signature: …` when
     none of its attempts passes the bound tests (a correct result);
   - `ThresholdMlDsa: <k> of <S> messages signed`.

Note: the memory grows with `n · S · B`. On a 16 GB laptop, `n = 4, B = 16`
needs more than 10 GB. Start small (`B = 4`).

Note: the generated `nodes-<i>.json` files set `"client_addr": "0.0.0.0:5000"`.
On macOS, the AirPlay Receiver also listens on port 5000, and the syncer then
cannot bind. Turn off the AirPlay Receiver, or change `client_addr` in each
`nodes-<i>.json` to a free port.

## MPC operations

The application gives the velox Planner one operation for each op-depth. All
`S·B` signing attempts run in parallel, so the number of op-depths does not
change with `S` or `B`. Widths are for `S = 1`, `B = 16`:

| op-depth | Planner operation | width | what it computes |
|---|---|---|---|
| 1 | `Mul` | 30,533 | `b0·b1` of each small-coefficient candidate |
| 2 | `Mul` | 30,533 | the reject bit `b2·(b0 + b1 − b0·b1)` |
| 3 | `Reveal` | 30,533 + 256 | the reject bits and the seed `ρ`; then `[s]`, `[e]`, `[e_w]`, `[t]`, `[y]`, `[w]` locally |
| 4 | `Reveal` | 1,024 | `t`; then the public key and `tr` |
| 5 | `CanonicalMod { d: 44 }` | 16,384 | `CanonicalMod { x, d }` gives `[x mod d]` for a shared `x` read as an integer in `[0, q)` and a public `d` that divides `q − 1`, exactly (Quorus `πMod-44`, with a final reduction): it opens `a = x + r` for a uniform mask `r`; it computes the wrap bit `[a < r]` with a carry tree, and the powers `y, y², …, y^{d−1}` of `y = g^r` for an element `g` of order `d`; then `x mod d` is a public linear combination of these powers, plus one product with the wrap bit (13 rounds and 94 multiplications for each element over `F_q` with `d = 44`). Here `x = −44·[w] + (q − 1)/2`, so the result is the high bits `[w1] = HighBits(w)` of all attempts; then `[w0] = [w] − 2γ2·[w1]` locally |
| 6 | `Reveal` | 16,384 | `w1`; then `μ`, `c̃`, `c`, `[z]` and `[w̄0]` of each attempt locally |
| 7 | `LessThanPub` | 32,768 | `LessThanPub { x, c }` gives `[x < c]` (a sharing of 0 or 1) for a shared `x` and a public `c`, both read as integers in `[0, q)`, exactly (the linear form of Rabbit, Makri et al., CRYPTO 2021): it opens `x + r` for a uniform mask `r` and compares bits with a carry tree (6 rounds over `F_q`). Here it is the bound test `‖v‖ < B` of each coefficient `v` of `z` (`B = γ1 − β`) and of `w̄0` (`B = γ2 − β`), as `(v + B − 1) mod q < 2B − 1`: the operands are `x = v + B − 1` and `c = 2B − 1` |
| 8 | `Mul` | 48 | the failure count of each attempt times 3 random sharings |
| 9 | `Reveal` | 48 | the verdicts of the attempts |
| output | — | 1,024 | `z` of the first attempt that passes, for each message |

Op-depths 1 to 4 are key generation (Quorus Protocol 5), 1 to 3 and 5 the
preprocessing (Protocol 8), and 6 to 9 and the output the signing (Protocols 4
and 5). The field is the ML-DSA field `F_q`, `q = 8380417`. The details are
in [`docs/threshold_mldsa.md`](docs/threshold_mldsa.md).

The engine runs these steps around the operations of every run:

- **Preprocessing:** random double sharings for the multiplications (made with
  ACSS and agreed with ACS), random wires and random bits, and the edaBits
  that `CanonicalMod` and `LessThanPub` use (49,152 at `B = 16`).
- **Verification:** at the end, the engine checks all multiplications and all
  reveals, before it opens any output.
- **Output:** the output wires are opened to every party.

## Benchmark

`scripts/bench_threshold_mldsa.py run` runs a grid of points (parties `n`,
messages `S`) at one number of attempts `B`, 3 runs each, and writes one CSV
row for each run. Before each point it predicts the memory of all parties from
the points already measured, and it skips a point at or above the memory budget
(`--memory-limit-gb`, default 10). During a run, a guard adds up the physical
footprint of all parties and stops the run above the budget.
`scripts/bench_threshold_mldsa.py report` prints the medians. The prediction
does not use `B`, so use one `--out` file for each `B`.

### Local results

Measured on 2026-12-07 on one Apple M5 laptop (10 cores, 16 GB, macOS), with
all parties and the syncer on this machine, `--comp 10`, `S = 1` message.
Engine: velox `83ab98b` (the pinned commit), rustc 1.97.1, release build.
Commands:

```bash
scripts/bench_threshold_mldsa.py run --reps 3 --parties 4,7,10 --signatures 1 --attempts 4 --out logs/bench_B4.csv
scripts/bench_threshold_mldsa.py run --reps 3 --parties 4,7 --signatures 1 --attempts 8 --out logs/bench_B8.csv
```

Each time is the median of 3 runs, in milliseconds. Preprocessing and total
are the syncer's phase latencies at the (n − t)-th party. Circuit is op-depths
1 to 9 with the edaBits; signing is op-depths 6 to 9 only (the median over the
parties). "Footprint, during run" is the largest sum of the physical
footprints of all parties during the run. "Footprint, sum of peaks" adds up
the peak of each party (from `/usr/bin/time`), an upper bound. "Signed" counts
the runs that gave a signature.

| B | n | random bits | edaBits | preprocessing | circuit | signing | verification | total | footprint, during run | footprint, sum of peaks | signed |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 4 | 4 | 285,752 | 12,288 | 772 | 364 | 171 | 505 | 1,652 | 2.6 GB | 3.0 GB | 3 of 3 |
| 4 | 7 | 285,752 | 12,288 | 1,237 | 521 | 234 | 952 | 2,796 | 4.9 GB | 5.5 GB | 3 of 3 |
| 4 | 10 | 285,752 | 12,288 | 1,921 | 709 | 313 | 2,210 | 4,889 | 6.5 GB | 7.0 GB | 2 of 3 |
| 8 | 4 | 570,584 | 24,576 | 1,529 | 673 | 342 | 976 | 3,193 | 4.2 GB | 5.6 GB | 2 of 3 |
| 8 | 7 | 570,584 | 24,576 | 2,484 | 918 | 443 | 1,828 | 5,309 | 6.8 GB | 9.5 GB | 3 of 3 |

- RustCrypto `ml-dsa` accepted every signature, at every party (0 rejections
  in 15 runs).
- A run without a signature is a correct result: none of its `B` attempts
  passed the bound tests. This occurred in 1 run at `B = 4, n = 10` and in
  1 run at `B = 8, n = 4`.
- In one run at `B = 4, n = 10`, 9 of the 10 parties logged their result
  before the benchmark stopped the run.
- `B = 8, n = 10` and `B = 16` were not run. The sum of peaks at `B = 8,
  n = 7` is 9.5 GB, so these points are above the 10 GB budget of this laptop.
- The number of engine depths (32) does not change with `B` or `n`: the
  attempts run in parallel.
