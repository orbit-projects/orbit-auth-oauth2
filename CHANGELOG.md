# Changelog

Notable user-facing changes are recorded here.

## Unreleased

- Remove outdated local test and build results from release guidance.
- Install the built wheel and source distribution into isolated targets and import the installed
  package in CI.
- Document local workspace installation for the unpublished OAuth2 adapter.
- Add provider-neutral authorization-code flow orchestration with single-use state, S256 PKCE,
  optional OIDC nonce and claim binding, and an externally supplied atomic transaction store.
- Require a high-entropy session binding for callbacks and refuse OIDC identity unless a configured
  verifier validates the ID token. Provider transport, key distribution, persistence, and revocation
  remain adapter or application responsibilities.
- Document the supported CPython 3.11–3.14 runtime range.
