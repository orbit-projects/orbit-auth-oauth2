# Changelog

Notable user-facing changes are recorded here.

## Unreleased

- Remove manifest/source-path inventories and keep the architecture guide focused on flow and trust boundaries.

- Remove current distribution-status wording and a registry-specific installation command.
- Remove outdated local test and build results from release guidance.
- Install the built wheel and source distribution into isolated targets and import the installed
  package in CI.
- Remove checkout-specific installation examples from user documentation.
- Add provider-neutral authorization-code flow orchestration with single-use state, S256 PKCE,
  optional OIDC nonce and claim binding, and an externally supplied atomic transaction store.
- Require a high-entropy session binding for callbacks and refuse OIDC identity unless a configured
  verifier validates the ID token. Provider transport, key distribution, persistence, and revocation
  remain adapter or application responsibilities.
- Document the supported CPython 3.11–3.14 runtime range.
