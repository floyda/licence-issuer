# licence-issuer

> The program in this repository was written by an airlock worker, a model in a sandbox, from [the specification](https://github.com/floyda/licence-spec), and passed tests the worker never saw before a person reviewed and merged it as a pull request. The only commits made by hand set up the empty skeleton and the development image, and added this note. It is part of the worked example for [airlock](https://github.com/floyda/airlock), a software factory on one Mac in which a model codes each ticket in a sandbox and tests it never sees decide whether the work passes. The record of how it was built, with every run and figure, is in [airlock-lab](https://github.com/floyda/airlock-lab).

The service's program that issues licence files: each signed, bound to one device, valid for a period of time, and listing the device's entitlements.
The contract it meets is the licence specification, kept in the `licence-spec` repository and not here.
The code is written by airlock workers from tickets, each reviewed and merged by a person.
`PROJECT-CONTRACT.md` says what this project provides for airlock to build and test it.

## `licence-issue`

The command-line issuer of `SPEC.md` section 8.1:

    licence-issue --request <request.json> --signer-cmd <signer>

It checks the request (section 6.2), then has the signer command sign the licence (section 4).
It holds no private key.

## Commands

    sh build.sh                                # build; leaves the program at out/bin/licence-issue
    cargo test                                 # unit and end-to-end tests (one takes about 10 s: a signer that hangs)
    cargo fmt --check                          # check formatting (`cargo fmt` to apply it)
    cargo clippy --all-targets -- -D warnings  # lint
