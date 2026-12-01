---
'@trustnxt/c2pa-ts': minor
---

Adds validation of CAWG identity assertions (cawg.identity, spec v1.2) that are signed with an Identity Claims Aggregation (ICA) credential.

- `cawg` module:
  - `CawgValidator`: runs the identity assertion validation and the ICA validation and merges the results
  - `IdentityAssertionValidator`: structure checks per spec section 7 (required fields, `pad1`/`pad2`, `sig_type`, duplicate references, referenced assertions, hard binding reference, `expected_partial_claim`, `expected_claim_generator`, `expected_countersigners`)
    - `validateExpectedCountersigners` is not fully implemented: it matches the other identity assertions by `partial_signer_payload` and reports unexpected or missing countersigners, but does not verify `expected_credentials` (reported as informational `IdentityExpectedCountersignerUnsupported`). `expected_partial_claim` combined with `expected_countersigners` is also reported as unsupported.
  - `IdentityClaimsAggregationValidator`: parses the `COSE_Sign1`, checks the protected headers, parses and checks the verifiable credential, resolves the issuer DID, verifies the issuer against a trust list, verifies the COSE signature, validates the RFC 3161 timestamp (`sigTst2`), checks validity dates, and compares `c2paAsset` with the `signer_payload`
  - DID resolution via `did-resolver` with `did:web`, `did:key` and a local `did:jwk` resolver (`jwk-did-resolver.ts`)
  - New types and helpers: `CawgTrustConfiguration`, `CawgValidationOptions`, `DecodedCoseSign1`, supported DID methods / verification methods / COSE algorithms, hashing and comparison utilities
- `IdentityAssertion.validate()` and manifest validation hook the identity assertion validation into the manifest validation flow
- New `CawgValidationOptions` interface extends `ValidationOptions` with an optional `cawg` field (`CawgTrustConfiguration`) containing `trustAnchors`, `trustedIcaIssuers`, and `validationTime`
- `cose/Signature`: `validateCertificate()` and `verifySignedDataSignature()` are now `public static` (`@internal`) so they can be reused to validate the timestamp certificates
- Tests:
  - `tests/identity/asset-reading.test.ts`: validation of the CAWG test files in `tests/fixtures/identity/image`
  - `tests/identity/did.test.ts`: DID resolution and issuer trust
  - `identity-signing.test.ts`: extra case for `IdentityExpectedClaimGeneratorMismatch`
  - Updated identity test certificates and helpers
