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

The current local quality matrix passes on CPython 3.11, 3.12, 3.13, and 3.14: all 31 tests, Ruff
lint and format checks, strict mypy, dependency audits, and wheel/sdist builds pass on each
interpreter. Editable Core and Auth distributions are skipped by pip-audit and are audited in their
own repositories. It exercises deterministic local protocol and callback cases; it does not verify a
live authorization server, client registration, or provider-specific consent and logout behavior.

## Release readiness

Orbit Auth OAuth2 is an unpublished `0.1.0` alpha package. The upstream repository has no version
tag or GitHub release. CI installs the wheel and source distribution into separate temporary
targets without resolving dependencies and verifies imports from both archives. It has no
package-publishing job; archive installation checks do not establish installation against separately
released Auth/Core versions or release provenance.

Before a first release:

- Update the project version and replace the `Unreleased` changelog heading with a dated entry.
  Review the CPython range, Orbit Auth dependency bound, and packaged README.
- Require the hosted CPython 3.11–3.14 matrix, dependency audit, and wheel/source builds on the exact
  release commit.
- Install and exercise both built distributions in a clean environment against released Orbit Auth
  and Core dependencies. Inspect artifact contents and Python/dependency metadata.
- Review the callback trust boundary: single-use state, S256 PKCE, session binding, redirect URI
  policy, configured ID-token verification and nonce/claim handling, and the external transaction
  store's atomicity and retention guarantees. Use controlled fake transports for default CI; verify
  any provider-specific behavior separately without using production identities.
- Add and review a protected publishing workflow with build provenance and short-lived credentials,
  such as trusted publishing with OIDC where the registry supports it. Verify registry ownership and
  release permissions before enabling publication.

Until those gates and the publishing workflow are in place, do not publish from a local checkout or
describe this package as a published release.

## Contribution expectations

Add focused regression coverage for behavior changes. Update the README and relevant guide when a contract, configuration option, security property, lifecycle rule, or operational assumption changes. Report the exact versions and services exercised; local checks do not imply hosted CI or release validation.
