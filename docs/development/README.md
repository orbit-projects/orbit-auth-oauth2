# Orbit Auth OAuth 2.0 and OpenID Connect: development

This package declares support for `>=3.11,<3.15` in `pyproject.toml`. That declaration is distinct from evidence that hosted CI ran.

Use the checks for each language manifest present in this repository:

### Python package

```bash
python -m pip install -e '.[dev]' build
pip-audit --skip-editable --progress-spinner off
pytest
ruff check src tests
ruff format --check src tests
mypy
```

Optional SDKs and live-service tests are described by the package README. Do not run an opt-in live test against a shared or production service unless its own documentation explicitly supports that use.

No current test, build, type-check, or dependency-audit result is recorded in this guide. Run the
commands above against the revision under review. Editable Core and Auth distributions are skipped
by pip-audit and are audited in their own repositories. Local protocol and callback tests do not
verify a live authorization server, client registration, or provider-specific consent and logout
behavior.

## Release readiness

The CI workflow installs the wheel and source distribution into separate temporary targets without
resolving dependencies and verifies imports from both archives. Those checks do not establish
installation against separately released Auth/Core dependencies or release provenance.

Before a first release:

- Review the declared CPython range, Orbit Auth dependency bound, and packaged README.
- Require the hosted CPython 3.11–3.14 matrix, dependency audit, and wheel/source builds on the exact
  release commit.
- Install and exercise both built distributions in a clean environment against released Orbit Auth
  and Core dependencies. Inspect artifact contents and Python/dependency metadata.
- Review the callback trust boundary: single-use state, S256 PKCE, session binding, redirect URI
  policy, configured ID-token verification and nonce/claim handling, and the external transaction
  store's atomicity and retention guarantees. Use controlled fake transports for default CI; verify
  any provider-specific behavior separately without using production identities.
- Review release permissions and artifact provenance through the project's release process.

## Contribution expectations

Add focused regression coverage for behavior changes. Update the README and relevant guide when a contract, configuration option, security property, lifecycle rule, or operational assumption changes. Report the exact versions and services exercised; local checks do not imply hosted CI or release validation.
