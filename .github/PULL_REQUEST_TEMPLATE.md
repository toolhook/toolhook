## Summary

<!-- Briefly describe what this PR changes and why. -->

## Verification Checklist

- [ ] Commits are signed off under [DCO 1.1](https://developercertificate.org/) (`git commit -s` / `Signed-off-by:`)
- [ ] `cargo fmt --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass cleanly
- [ ] `cargo test --workspace` passes (including negative unit tests for any SQL, PII, path-sandbox, or wire-frame changes)
- [ ] Zero OpenSSL / `native-tls` or copyleft dependencies introduced (`cargo deny check` clean)
- [ ] Preserves local guardrail floor (cloud policy overlays may only tighten, never weaken, local rules)
