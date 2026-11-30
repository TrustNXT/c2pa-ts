---
'@trustnxt/c2pa-ts': minor
---


Adds support for **creating** CAWG identity assertions (`cawg.identity`, spec v1.2) signed with an Identity Claims Aggregation (ICA) credential. Targets `feature/chain-certificates`.

- New `cawg` module, exported as `@trustnxt/c2pa-ts/cawg`:
  - CAWG types, constants and helpers (`types.ts`, `utils.ts`)
  - `IdentityClaimsAggregation`: builds the ICA verifiable credential (VC 1.1 / 2.0) and signs it as COSE_Sign1
  - `IdentitySigner` interface and `LocalIdentitySigner` (private key based, derives a default `did:jwk` issuer)
- `IdentityAssertion` (`src/manifest/assertions`):
  - Reads and writes `cawg.identity` assertions (`signer_payload`, `signature`, `pad1`, `pad2`)
  - `IdentityAssertion.create()` adds the hard binding and one or more identity assertions, reserves space, and fills in the ICA signature; the caller then calls `manifest.sign()` once
- `AssertionStore` creates `IdentityAssertion` for the `cawg.identity` label and exposes `getIdentityAssertions()`
- `ValidationStatusCode`: added the `cawg.identity.*` and `cawg.ica.*` codes defined by the spec
- `CBORBox`: key `3` (content type) is now mapped to an integer
- Tests: `identity-signing.test.ts`, `IdentityAssertion.test.ts`, and identity test certificates/helpers
