---
'@trustnxt/c2pa-ts': minor
---


Validate the signing certificate chain against trust anchors - ⚠️ Breaking behavior change

**Breaking:** The global `TrustList.trustAnchors`, `TrustList.timestampTrustAnchors`, `TrustList.setTrustAnchors()` and `TrustList.setTimestampTrustAnchors()` have been removed. Pass `trustAnchors` and `timestampTrustAnchors` in the `ValidationOptions` argument of `validate()` instead. Without them, nothing is trusted.

**Breaking:** Signing credentials are now reported as trusted only if a chain can be built to a configured trust anchor (C2PA 2.1 §15.7). Previously, `signingCredential.trusted` was set after structural checks alone.

- If no trust anchors are passed, `validate()` reports `signingCredential.untrusted` and `isValid` is `false`.
- Time-stamps are checked against `timestampTrustAnchors`, which defaults to empty. Manifests whose signing certificate has expired since signing will fail unless `timestampTrustAnchors` is set.

To migrate, pass both lists: `manifests.validate(asset, { trustAnchors, timestampTrustAnchors })`. Each entry can be a PEM string, DER bytes or an `X509Certificate` instance.