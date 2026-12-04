# Contributing

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

Thanks for helping. The most useful contributions right now:

1. **Scanner reports.** Run `kyberpunk scan` on a repository you know and tell us what it missed or got wrong: open a "Missed finding" or "False positive" issue with the line of code (or a minimal snippet).
2. **New languages.** Detection rules are short tables plus a tree-sitter walk, one file per language in `crates/kyberpunk-scan/src/`. Open a "New language" issue first with the crypto APIs that matter.
3. **Design review.** If you work on cryptography, please review the wire formats and hybrid constructions in `docs/FORMAT.md`.

Security issues: never in public issues. See [SECURITY.md](SECURITY.md).

## Workflow

- Fork, branch, open a PR against `main`. CI must pass (Rust, Python, corpus, OpenSSL interop, fuzzing, the GitHub Action self-test).
- Keep commits small and focused. Explain the why in the commit message.
- Scanner changes: add a fixture test, run `python3 corpus/run.py`, and commit `corpus/RESULTS.md` if it changed, stating why.
- Docs: plain language; only describe what exists; label anything else "Planned".

Build and test commands: [AGENTS.md](AGENTS.md#build-and-test). By contributing you agree your work is licensed under Apache-2.0.
