# Asymmetric validation

These checks complement (and never replace) `tests/run.sh`. Instead of
comparing against committed golden output, they generate programs, run the
built interpreter, and recompute the expected values independently.

## `spill.gawk`

Generates 1600 computed locals across 40 nested scopes, a 60k-iteration
spilled loop/recur, a spilled top-level form, and the closure-capture edge
cases. Values and invariants are computed in gawk; the script exits non-zero on
any mismatch or if the captured-spilled-local case does not fail cleanly.

```sh
swift build -c release
gawk -M -f tests/asymmetric/spill.gawk .build/release/pristine
```

`gawk -M` enables exact integer arithmetic. The program keeps all printed
values below 2^53, so a gawk build without `-M` also works.
