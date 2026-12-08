# Contributing to alplab-vitrin

Thank you for your interest in contributing to `alplab-vitrin`, an open-source
collection of offline-first, Strict-CSP3 micro-product showcases and deterministic
RFC 6962 / RFC 8785 verification utilities.

## Guidelines

1. **Zero external runtime dependencies**: Static HTML showcases must run offline
   with a Strict Content-Security-Policy (no `unsafe-inline` or `unsafe-eval`).
2. **Deterministic verification**: Any code or manifest change should include
   reproducible SHA-256 checksums and pass under `python3 -O -W error`.
3. **Small, focused pull requests**: Keep each pull request scoped to a single
   improvement or bug fix, and open it as a draft until local checks pass.
4. **Licensing**: All contributions are licensed under the MIT License (`LICENSE`).

## Opening a Pull Request

1. Fork the repository and create a feature branch from `main`.
2. Make your changes and verify all static HTML and manifest files locally.
3. Open a pull request describing the change and the verification commands run.
