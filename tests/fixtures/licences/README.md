# Licence fixtures

- `development.lic`: the development licence of core.md §9.5. Kind `development`, no limits, valid to 2099, signed with the test key
  `dev-test-2026`. It lists only the modules built at the current milestone (none at M1). Accepted only by builds compiled with the
  development licence key (every configuration except Release).
- `development-signing.key`: the **test** signing key (Ed25519, base64). It signs only test licences and is trusted only by development
  builds; a release build does not know its public key. It is not a secret of any real installation.

Regenerate with `Lepide.LicenceIssuer issue --key development-signing.key --key-id dev-test-2026 ...` in the change that starts a milestone
that adds a module (07-BUILD-ORDER.md).
