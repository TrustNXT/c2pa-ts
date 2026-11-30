import * as fs from 'node:fs/promises';
import { X509Certificate } from '@peculiar/x509';
import { CoseAlgorithmIdentifier, LocalSigner, Signer, ValidationOptions } from '../../src/cose';
import { ValidationStatusCode } from '../../src/manifest';
import { LocalTimestampProvider } from '../../src/rfc3161';
import { DEFAULT_TRUST_LIST_PATH, getTrustAnchors } from './set-trust-list';

export interface TestCertificate {
    name: string;
    certificateFile: string;
    privateKeyFile: string;
    algorithm: CoseAlgorithmIdentifier;
    trustListFile?: string;
    timestampCertificateFile?: string;
    timestampPrivateKeyFile?: string;
    timestampChainCertificateFiles?: string[];
}

export const TEST_CERTIFICATES: TestCertificate[] = [
    {
        name: 'ES256 sample certificate',
        certificateFile: 'tests/fixtures/sample_es256.pem',
        privateKeyFile: 'tests/fixtures/sample_es256.key',
        algorithm: CoseAlgorithmIdentifier.ES256,
        timestampCertificateFile: 'tests/fixtures/sample_es256_tsa.pem',
        timestampPrivateKeyFile: 'tests/fixtures/sample_es256.key',
        timestampChainCertificateFiles: ['tests/fixtures/sample_es256_tsa_root.pem'],
    },
    {
        name: 'Ed25519 sample certificate',
        certificateFile: 'tests/fixtures/sample_ed25519.pem',
        privateKeyFile: 'tests/fixtures/sample_ed25519.key',
        algorithm: CoseAlgorithmIdentifier.Ed25519,
        timestampCertificateFile: 'tests/fixtures/sample_ed25519_tsa.pem',
        timestampPrivateKeyFile: 'tests/fixtures/sample_ed25519.key',
        timestampChainCertificateFiles: ['tests/fixtures/sample_es256_tsa_root.pem'],
    },
];

export interface LoadedCertificate {
    signer: Signer;
    timestampProvider: LocalTimestampProvider;
    validationOptions: ValidationOptions;
}

export async function loadTestValidationOptions(certificateInfo: TestCertificate): Promise<ValidationOptions> {
    const trustAnchors = await getTrustAnchors(certificateInfo.trustListFile ?? DEFAULT_TRUST_LIST_PATH);

    const timestampCertificate = new X509Certificate(
        await fs.readFile(certificateInfo.timestampCertificateFile ?? certificateInfo.certificateFile),
    );
    const timestampChainCertificates = await Promise.all(
        (certificateInfo.timestampChainCertificateFiles ?? []).map(
            async file => new X509Certificate(await fs.readFile(file)),
        ),
    );
    return {
        trustAnchors,
        timestampTrustAnchors: timestampChainCertificates.length ? timestampChainCertificates : [timestampCertificate],
    };
}

export async function loadTestCertificate(certificateInfo: TestCertificate): Promise<LoadedCertificate> {
    // Load the certificate
    const x509Certificate = new X509Certificate(await fs.readFile(certificateInfo.certificateFile));

    // Load and parse the private key
    const privateKeyData = await fs.readFile(certificateInfo.privateKeyFile);
    const base64 = privateKeyData
        .toString()
        .replace(/-{5}(BEGIN|END) .*-{5}/gm, '') // Remove PEM headers
        .replace(/\s/gm, ''); // Remove whitespace
    const privateKey = new Uint8Array(Buffer.from(base64, 'base64'));

    // Create timestamp provider with a certificate dedicated to timestamping.
    const timestampCertificateData = await fs.readFile(
        certificateInfo.timestampCertificateFile ?? certificateInfo.certificateFile,
    );
    const timestampCertificatePem = new X509Certificate(timestampCertificateData);
    const timestampCertificate = new X509Certificate(timestampCertificatePem.rawData);
    const timestampPrivateKeyData =
        certificateInfo.timestampPrivateKeyFile ?
            await fs.readFile(certificateInfo.timestampPrivateKeyFile)
        :   privateKeyData;
    const timestampPrivateKeyBase64 = timestampPrivateKeyData
        .toString()
        .replace(/-{5}(BEGIN|END) .*-{5}/gm, '')
        .replace(/\s/gm, '');
    const timestampPrivateKey = new Uint8Array(Buffer.from(timestampPrivateKeyBase64, 'base64'));
    const timestampChainCertificates = await Promise.all(
        (certificateInfo.timestampChainCertificateFiles ?? []).map(
            async file => new X509Certificate(await fs.readFile(file)),
        ),
    );
    const timestampProvider = new LocalTimestampProvider(
        timestampCertificate,
        timestampPrivateKey,
        timestampChainCertificates,
    );

    const signer = new LocalSigner(privateKey, certificateInfo.algorithm, x509Certificate);

    return { signer, timestampProvider, validationOptions: await loadTestValidationOptions(certificateInfo) };
}

// Helper function to generate expected validation status entries for signing tests
export function getExpectedValidationStatusEntries(manifestLabel: string | undefined) {
    return [
        {
            code: ValidationStatusCode.TimeStampValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.TimeStampTrusted,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.ClaimSignatureInsideValidity,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.SigningCredentialTrusted,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.ClaimSignatureValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.AssertionHashedURIMatch,
            explanation: undefined,
            url: 'self#jumbf=c2pa.assertions/c2pa.hash.data',
            success: true,
        },
        {
            code: ValidationStatusCode.AssertionDataHashMatch,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.assertions/c2pa.hash.data`,
            success: true,
        },
    ];
}

export function getExpectedValidationStatusEntriesInvalid(manifestLabel: string | undefined) {
    return [
        {
            code: ValidationStatusCode.TimeStampValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.TimeStampTrusted,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.ClaimSignatureInsideValidity,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.SigningCredentialInvalid,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: false,
        },
        {
            code: ValidationStatusCode.ClaimSignatureValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.AssertionHashedURIMatch,
            explanation: undefined,
            url: 'self#jumbf=c2pa.assertions/c2pa.hash.data',
            success: true,
        },
    ];
}

export function getExpectedValidationStatusEntriesUntrusted(manifestLabel: string | undefined) {
    return [
        {
            code: ValidationStatusCode.TimeStampValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.TimeStampTrusted,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.ClaimSignatureInsideValidity,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.SigningCredentialUntrusted,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: false,
        },
        {
            code: ValidationStatusCode.ClaimSignatureValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.AssertionHashedURIMatch,
            explanation: undefined,
            url: 'self#jumbf=c2pa.assertions/c2pa.hash.data',
            success: true,
        },
    ];
}

export function getExpectedValidationStatusEntriesUntrustedTimeStamp(manifestLabel: string | undefined) {
    return [
        {
            code: ValidationStatusCode.TimeStampValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.TimeStampUntrusted,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.SigningCredentialTrusted,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.ClaimSignatureValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.AssertionHashedURIMatch,
            explanation: undefined,
            url: 'self#jumbf=c2pa.assertions/c2pa.hash.data',
            success: true,
        },
        {
            code: ValidationStatusCode.AssertionDataHashMatch,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.assertions/c2pa.hash.data`,
            success: true,
        },
    ];
}

export function getExpectedValidationStatusEntriesWrongTimeStamp(manifestLabel: string | undefined) {
    return [
        {
            code: ValidationStatusCode.TimeStampValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.TimeStampOutsideValidity,
            explanation:
                "The signed time-stamp attribute in the signature was created outside the validity period of the TSA's certificate.",
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.SigningCredentialExpired,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: false,
        },
        {
            code: ValidationStatusCode.ClaimSignatureValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.AssertionHashedURIMatch,
            explanation: undefined,
            url: 'self#jumbf=c2pa.assertions/c2pa.hash.data',
            success: true,
        },
    ];
}

export function getExpectedValidationStatusEntriesClaimSignatureOutsideValidity(manifestLabel: string | undefined) {
    return [
        {
            code: ValidationStatusCode.TimeStampValidated,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.TimeStampTrusted,
            explanation: undefined,
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: true,
        },
        {
            code: ValidationStatusCode.ClaimSignatureOutsideValidity,
            explanation:
                'The claim signature referenced in the claim was created outside the validity period of the signing credential.',
            url: `self#jumbf=/c2pa/${manifestLabel}/c2pa.signature`,
            success: false,
        },
        {
            code: ValidationStatusCode.AssertionHashedURIMatch,
            explanation: undefined,
            url: 'self#jumbf=c2pa.assertions/c2pa.hash.data',
            success: true,
        },
    ];
}
