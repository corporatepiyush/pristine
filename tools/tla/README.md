# TLA+ tools

The model checker (`tla2tools.jar`) is **not** committed. Download the pinned
release into this directory before running `specs/tla/run.sh`.

| Field | Value |
|---|---|
| Release | TLA+ tools v1.7.4 |
| URL | https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar |
| SHA-256 | `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` |
| Size | 2,274,532 bytes (2.2 MiB) |
| TLC version string | `Version 2.19 of 08 August 2024` |
| Requires | Java 11+ (tested with OpenJDK 27) |

Install:

```sh
mkdir -p tools/tla
curl -sSL -o tools/tla/tla2tools.jar \
  https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
shasum -a 256 tools/tla/tla2tools.jar
# expected: 936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
```

Run the model:

```sh
specs/tla/run.sh
```

`specs/tla/run.sh` exits non-zero if TLC reports an invariant violation,
deadlock, or parse error. `.gitignore` in this directory keeps the jar and
TLC's temporary output (`states/`) out of git.
