import * as fs from 'node:fs/promises';
import { X509Certificate } from '@peculiar/x509';
import { TrustListUtils } from '../../src/manifest';

// Test-only trust anchors: trust-list.pem holds the C2PA test root plus the signing roots of the signed sample
// assets (Truepic, Amazon, TrustNXT); timestamp-trust-list.pem holds TSA root/intermediate CAs of C2PA members.
// trust-list-wrong.pem intentionally lacks the roots of those assets, to test the untrusted path.
export const DEFAULT_TRUST_LIST_PATH = 'tests/fixtures/trust-list.pem';
export const DEFAULT_TIMESTAMP_TRUST_LIST_PATH = 'tests/fixtures/timestamp-trust-list.pem';

export async function getTrustAnchors(trustListFile: string = DEFAULT_TRUST_LIST_PATH): Promise<X509Certificate[]> {
    const trustListData = (await fs.readFile(trustListFile)).toString();
    return TrustListUtils.parseTrustAnchors([trustListData]);
}

export async function getTimestampTrustAnchors(
    timestampTrustListFile: string = DEFAULT_TIMESTAMP_TRUST_LIST_PATH,
): Promise<X509Certificate[]> {
    const trustListData = (await fs.readFile(timestampTrustListFile)).toString();
    return TrustListUtils.parseTrustAnchors([trustListData]);
}
