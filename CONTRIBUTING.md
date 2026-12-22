# Contributing

Tenun is a small, early project, so replies may take a while.

- **Bugs:** open an issue with the command you ran, what happened, what you expected, and your `tenun --version` and `git --version`.
- **Larger changes:** open an issue before you write the code.
- **Pull requests:** add a test for the behavior you change, then run:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Contributions are licensed under [Apache 2.0](LICENSE).
