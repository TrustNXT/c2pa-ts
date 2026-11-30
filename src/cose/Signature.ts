import { AsnConvert } from '@peculiar/asn1-schema';
import { Certificate as ASN1Certificate, Version as ASN1Version, Name, NameConstraints } from '@peculiar/asn1-x509';
import {
    AuthorityKeyIdentifierExtension,
    BasicConstraintsExtension,
    ExtendedKeyUsage,
    ExtendedKeyUsageExtension,
    KeyUsageFlags,
    KeyUsagesExtension,
    SubjectKeyIdentifierExtension,
    X509Certificate,
} from '@peculiar/x509';
import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import { Crypto } from '../crypto';
import * as JUMBF from '../jumbf';
import { CBORBox } from '../jumbf';
import { ValidationError, ValidationResult, ValidationStatusCode } from '../manifest';
import { Timestamp, TimestampProvider } from '../rfc3161';
import { BinaryHelper, MalformedContentError } from '../util';
import { Algorithms, CoseAlgorithm } from './Algorithms';
import { Signer } from './Signer';
import { SigStructure } from './SigStructure';
import { TrustListUtils } from './TrustListUtils';
import {
    AdditionalEKU,
    CoseSignature,
    ProtectedBucket,
    TimestampToken,
    TimestampVersion,
    TrustList,
    TstContainer,
    UnprotectedBucket,
} from './types';

/**
 * Options for signature validation.
 *
 * Trust anchors are resolved independently per option. An option that is not provided trusts nothing, so
 * providing only `trustAnchors` does not make any timestamp authority trusted, and vice versa.
 */
export interface ValidationOptions {
    /**
     * Trust anchors (root certificates) to use for chain validation.
     * Accepts PEM strings, DER bytes, or X509Certificate instances.
     * When omitted, no signing certificate is trusted.
     */
    trustAnchors?: TrustList;

    /**
     * Dedicated trust anchors for timestamp authority chains.
     * When omitted, no timestamp authority is trusted.
     */
    timestampTrustAnchors?: TrustList;
}

export class Signature {
    public algorithm?: CoseAlgorithm;
    public certificate?: X509Certificate;
    public chainCertificates: X509Certificate[] = [];
    public rawProtectedBucket?: Uint8Array;
    public signature?: Uint8Array;
    public timestampTokens: TimestampToken[] = [];
    public paddingLength = 0;

    private validatedTimestamp: Date | undefined;

    /**
     * Gets the validated timestamp or falls back to unverified timestamp
     * @returns Date object representing the timestamp, or undefined if no timestamp exists
     */
    public get timestamp() {
        return this.validatedTimestamp ?? this.getTimestampWithoutVerification();
    }

    /**
     * Reads a signature from JUMBF data
     * @param content - The JUMBF content to parse
     * @returns A new Signature instance
     * @throws MalformedContentError if content is malformed
     * @throws ValidationError if algorithm is unsupported
     */
    public static readFromJUMBFData(content: unknown) {
        const signature = new Signature();
        const rawContent = content as CoseSignature;

        let protectedBucket: ProtectedBucket | undefined;
        try {
            protectedBucket = JUMBF.CBORBox.decoder.decode(rawContent[0]) as ProtectedBucket;
        } catch {
            /* empty */
        }
        if (!protectedBucket) throw new MalformedContentError('Malformed protected bucket');
        signature.rawProtectedBucket = rawContent[0];

        const unprotectedBucket = rawContent[1];
        if (!unprotectedBucket) throw new MalformedContentError('Malformed unprotected bucket');

        if (unprotectedBucket.pad) {
            if (unprotectedBucket.pad.some(e => e !== 0)) throw new MalformedContentError('Malformed padding');
            signature.paddingLength = unprotectedBucket.pad.length;
        }

        const algorithm = protectedBucket['1'] ? Algorithms.getAlgorithm(protectedBucket['1']) : undefined;
        if (!algorithm) throw new ValidationError(ValidationStatusCode.AlgorithmUnsupported);
        signature.algorithm = algorithm;

        // Certificates may be stored using either the standardized label 33 or the string x5chain, and they
        // may be in either the protected or the unprotected header – but only one of those
        const x5chainCandidates = [
            protectedBucket['33'],
            protectedBucket.x5chain,
            unprotectedBucket['33'],
            unprotectedBucket.x5chain,
        ].filter(c => c !== undefined);

        if (x5chainCandidates.length !== 1) throw new MalformedContentError('Malformed credentials');
        // eslint-disable-next-line @typescript-eslint/no-unnecessary-type-assertion
        let x5chain = x5chainCandidates[0]!;
        if (!Array.isArray(x5chain)) x5chain = [x5chain];

        try {
            signature.certificate = new X509Certificate(x5chain[0] as Uint8Array<ArrayBuffer>);
            if (x5chain.length > 1) {
                signature.chainCertificates = x5chain
                    .slice(1)
                    .map(c => new X509Certificate(c as Uint8Array<ArrayBuffer>));
            } else {
                signature.chainCertificates = [];
            }
        } catch {
            throw new MalformedContentError('Malformed credentials');
        }

        signature.signature = rawContent[3];

        signature.timestampTokens.push(
            ...Signature.readTimestamps(protectedBucket.sigTst ?? unprotectedBucket.sigTst, TimestampVersion.V1),
        );
        signature.timestampTokens.push(
            ...Signature.readTimestamps(protectedBucket.sigTst2 ?? unprotectedBucket.sigTst2, TimestampVersion.V2),
        );

        return signature;
    }

    private static *readTimestamps(container: TstContainer | undefined, version: TimestampVersion) {
        if (!container?.tstTokens?.length) return;

        for (const timestampToken of container.tstTokens) {
            // Try reading the content as a TimeStampResp structure (V1 timestamps)
            try {
                const timeStampResp = pkijs.TimeStampResp.fromBER(timestampToken.val as Uint8Array<ArrayBuffer>);
                yield {
                    version,
                    status: timeStampResp.status,
                    response: timeStampResp.timeStampToken!,
                };
            } catch {
                // If this fails, try reading it as ContentInfo (V2 timestamps)
                try {
                    yield {
                        version,
                        response: pkijs.ContentInfo.fromBER(timestampToken.val as Uint8Array<ArrayBuffer>),
                    };
                } catch {
                    // If this also fails, the timestamp is malformed
                    throw new MalformedContentError('Malformed timestamp');
                }
            }
        }
    }

    /**
     * Writes the signature data to JUMBF format
     * @returns CoseSignature array containing the signature data
     * @throws Error if certificate or algorithm is missing
     */
    public writeJUMBFData(): CoseSignature {
        if (!this.certificate) throw new Error('Signature is missing certificate');
        if (!this.algorithm) throw new Error('Signature is missing algorithm');

        // Build the protected bucket containing alg identifier and certificates
        const protectedBucket: ProtectedBucket = {
            '1': this.algorithm.coseIdentifier,
            '33': [
                new Uint8Array(this.certificate.rawData),
                ...this.chainCertificates.map(cert => new Uint8Array(cert.rawData)),
            ],
        };
        this.rawProtectedBucket = JUMBF.CBORBox.encoder.encode(protectedBucket);

        // Build the unprotected bucket containing padding and timestamps
        const unprotectedBucket: UnprotectedBucket = { pad: new Uint8Array(this.paddingLength) };

        const timestampTokensV1 = this.timestampTokens.filter(token => token.version === TimestampVersion.V1);
        if (timestampTokensV1.length) {
            unprotectedBucket.sigTst = {
                tstTokens: timestampTokensV1.map(tst => {
                    const timeStampResp = new pkijs.TimeStampResp();
                    timeStampResp.status = tst.status!;
                    timeStampResp.timeStampToken = tst.response;
                    return { val: new Uint8Array(timeStampResp.toSchema().toBER()) };
                }),
            };
        }
        const timestampTokensV2 = this.timestampTokens.filter(token => token.version === TimestampVersion.V2);
        if (timestampTokensV2.length) {
            unprotectedBucket.sigTst2 = {
                tstTokens: timestampTokensV2.map(tst => ({ val: new Uint8Array(tst.response.toSchema().toBER()) })),
            };
        }

        return [
            this.rawProtectedBucket,
            unprotectedBucket,
            null, // External data
            this.signature ?? new Uint8Array(), // Signature
        ];
    }

    /**
     * Signs the provided payload and optionally adds a timestamp
     * @param signer – Signer implementation providing the signature
     * @param payload - Data to be signed
     * @param timestampProvider - Optional provider for RFC3161 timestamp
     * @throws Error if protected bucket, algorithm or certificate is missing, or if a timestamp provider is given but does not grant a timestamp
     */
    public async sign(
        signer: Signer,
        payload: Uint8Array,
        timestampProvider?: TimestampProvider,
        timestampVersion: TimestampVersion = TimestampVersion.V2,
    ): Promise<void> {
        if (!this.rawProtectedBucket) throw new Error('Signature is missing protected bucket');
        if (!this.algorithm || !this.certificate) throw new Error('Signature is missing algorithm');

        const toBeSigned = new SigStructure('Signature1', this.rawProtectedBucket, payload).encode();
        this.signature = await signer.sign(toBeSigned);

        this.timestampTokens = [];
        if (timestampProvider) {
            const timestampResponse = await Timestamp.getTimestamp(
                timestampProvider,
                new SigStructure(
                    'CounterSignature',
                    this.rawProtectedBucket,
                    timestampVersion === TimestampVersion.V1 ? payload : CBORBox.encoder.encode(this.signature),
                ).encode(),
            );
            if (
                !timestampResponse?.timeStampToken ||
                (timestampResponse.status?.status !== pkijs.PKIStatus.granted &&
                    timestampResponse.status?.status !== pkijs.PKIStatus.grantedWithMods)
            ) {
                throw new Error('Timestamp authority did not grant a timestamp');
            }
            this.timestampTokens.push({
                version: timestampVersion,
                status: timestampResponse.status,
                response: timestampResponse.timeStampToken,
            });
        }
    }

    private async validateTimestamp(
        v1Payload: Uint8Array,
        v2Payload: Uint8Array,
        sourceBox?: JUMBF.IBox,
        validationOptions?: ValidationOptions,
    ): Promise<ValidationResult> {
        this.validatedTimestamp = undefined;

        const result = new ValidationResult();
        if (!this.timestampTokens.length || !this.rawProtectedBucket) return result;

        // Validate single timestamp requirement per spec v2.1
        if (this.timestampTokens.length > 1) {
            result.addInformational(
                ValidationStatusCode.TimeStampMalformed,
                sourceBox,
                'Multiple timestamps are not allowed',
            );
            return result;
        }

        const timestampTrustAnchors = TrustListUtils.parseTrustAnchors(validationOptions?.timestampTrustAnchors);

        for (const timestamp of this.timestampTokens) {
            if (
                timestamp.version === TimestampVersion.V1 &&
                timestamp.status?.status !== pkijs.PKIStatus.granted &&
                timestamp.status?.status !== pkijs.PKIStatus.grantedWithMods
            )
                continue;

            try {
                const signedData = new pkijs.SignedData({ schema: timestamp.response.content });
                const rawTstInfo = signedData.encapContentInfo.eContent!.getValue();
                const tstInfo = pkijs.TSTInfo.fromBER(rawTstInfo);

                const hashAlgorithm = Crypto.getHashAlgorithmByOID(tstInfo.messageImprint.hashAlgorithm.algorithmId);
                if (!hashAlgorithm) {
                    result.addInformational(
                        ValidationStatusCode.AlgorithmUnsupported,
                        sourceBox,
                        'Unsupported timestamp hash algorithm',
                    );
                    continue;
                }

                const toBeSigned = new SigStructure(
                    'CounterSignature',
                    this.rawProtectedBucket,
                    timestamp.version === TimestampVersion.V1 ? v1Payload : v2Payload,
                ).encode();

                if (
                    !BinaryHelper.bufEqual(
                        await Crypto.digest(toBeSigned, hashAlgorithm),
                        new Uint8Array(tstInfo.messageImprint.hashedMessage.getValue()),
                    )
                ) {
                    result.addInformational(ValidationStatusCode.TimeStampMismatch, sourceBox);
                    continue;
                }

                if (!(await Signature.verifySignedDataSignature(signedData))) {
                    result.addInformational(ValidationStatusCode.TimeStampMismatch, sourceBox);
                    continue;
                }

                const trust = await this.validateTimestampSignerTrust(
                    signedData,
                    tstInfo.genTime,
                    timestampTrustAnchors,
                );
                result.addInformational(ValidationStatusCode.TimeStampValidated, sourceBox);
                if (trust === ValidationStatusCode.TimeStampOutsideValidity) {
                    result.addInformational(
                        trust,
                        sourceBox,
                        "The signed time-stamp attribute in the signature was created outside the validity period of the TSA's certificate.",
                    );
                    continue;
                }
                if (trust === ValidationStatusCode.TimeStampUntrusted) {
                    result.addInformational(trust, sourceBox);
                    continue;
                }

                this.validatedTimestamp = tstInfo.genTime;
                result.addInformational(trust, sourceBox);

                // The trusted time must fall within the signing credential's validity period (spec 15.8)
                if (
                    this.certificate &&
                    (tstInfo.genTime < this.certificate.notBefore || tstInfo.genTime > this.certificate.notAfter)
                ) {
                    result.addError(
                        ValidationStatusCode.ClaimSignatureOutsideValidity,
                        sourceBox,
                        'The claim signature referenced in the claim was created outside the validity period of the signing credential.',
                    );
                } else {
                    result.addInformational(ValidationStatusCode.ClaimSignatureInsideValidity, sourceBox);
                }
                break;
            } catch {
                result.addInformational(ValidationStatusCode.TimeStampMalformed, sourceBox);
                continue;
            }
        }

        return result;
    }

    private static async verifySignedDataSignature(signedData: pkijs.SignedData): Promise<boolean> {
        const certificate = Signature.getSignedDataSignerCertificate(signedData);
        if (!(certificate instanceof pkijs.Certificate)) return false;

        const signerInfo = signedData.signerInfos[0];

        const signerHashAlgorithm = Crypto.getHashAlgorithmByOID(signerInfo.digestAlgorithm.algorithmId);
        if (!signerHashAlgorithm) return false;

        let payload = signedData.encapContentInfo.eContent?.getValue();
        if (!payload) return false;

        // If there are signedAttrs, they are signed and not the payload itself...
        if (signerInfo.signedAttrs) {
            // ...but the messageDigest attribute in the signedAttrs needs to match the payload
            const messageDigest = signerInfo.signedAttrs.attributes.find(attr => attr.type === '1.2.840.113549.1.9.4')
                ?.values?.[0] as asn1js.OctetString;

            if (
                !messageDigest?.valueBlock?.valueHexView?.length ||
                !BinaryHelper.bufEqual(
                    new Uint8Array(messageDigest.getValue()),
                    await Crypto.digest(new Uint8Array(payload), signerHashAlgorithm),
                )
            ) {
                return false;
            }

            payload = Signature.encodeSignedAttributes(signerInfo.signedAttrs.attributes);
        }

        let namedCurveOID: string | undefined = undefined;
        if (
            certificate.subjectPublicKeyInfo.algorithm.algorithmParams &&
            'getValue' in certificate.subjectPublicKeyInfo.algorithm.algorithmParams
        ) {
            namedCurveOID = (
                certificate.subjectPublicKeyInfo.algorithm.algorithmParams as asn1js.ObjectIdentifier
            ).getValue();
        }

        const signingAlgorithm = Crypto.getSigningAlgorithmByOID(
            certificate.subjectPublicKeyInfo.algorithm.algorithmId,
            signerHashAlgorithm,
            namedCurveOID,
        );
        if (!signingAlgorithm) return false;

        return Crypto.verifySignature(
            new Uint8Array(payload),
            new Uint8Array(signerInfo.signature.getValue()),
            new Uint8Array(certificate.subjectPublicKeyInfo.toSchema().toBER()),
            signingAlgorithm,
        );
    }

    private static getSignedDataSignerCertificate(signedData: pkijs.SignedData): pkijs.Certificate | undefined {
        if (!signedData.signerInfos.length) return undefined;

        const signerInfo = signedData.signerInfos[0];
        const certificates = (signedData.certificates ?? []).filter(
            (cert): cert is pkijs.Certificate => cert instanceof pkijs.Certificate,
        );
        let certificate: pkijs.Certificate | undefined = certificates[0];

        if (signerInfo.sid instanceof pkijs.IssuerAndSerialNumber) {
            const sid = signerInfo.sid;
            certificate = certificates.find(
                cert => cert.issuer.isEqual(sid.issuer) && cert.serialNumber.isEqual(sid.serialNumber),
            );
        }

        return certificate instanceof pkijs.Certificate ? certificate : undefined;
    }

    private async validateTimestampSignerTrust(
        signedData: pkijs.SignedData,
        timestamp: Date,
        timestampTrustAnchors: X509Certificate[],
    ): Promise<
        | ValidationStatusCode.TimeStampOutsideValidity
        | ValidationStatusCode.TimeStampUntrusted
        | ValidationStatusCode.TimeStampTrusted
    > {
        const signerCertificate = Signature.getSignedDataSignerCertificate(signedData);
        if (!signerCertificate) {
            return ValidationStatusCode.TimeStampUntrusted;
        }

        const signerX509Certificate = new X509Certificate(signerCertificate.toSchema().toBER());

        if (timestamp < signerX509Certificate.notBefore || timestamp > signerX509Certificate.notAfter) {
            return ValidationStatusCode.TimeStampOutsideValidity;
        }

        const signerCertificateValidation = this.validateTimestampSignerCertificate(signerX509Certificate, timestamp);
        if (signerCertificateValidation !== ValidationStatusCode.SigningCredentialTrusted) {
            return ValidationStatusCode.TimeStampUntrusted;
        }

        const intermediateCertificates = (signedData.certificates ?? [])
            .filter(
                (cert): cert is pkijs.Certificate => cert instanceof pkijs.Certificate && cert !== signerCertificate,
            )
            .map(cert => new X509Certificate(cert.toSchema().toBER()));

        const chainValidation = await this.validateChain(
            signerX509Certificate,
            timestamp,
            intermediateCertificates,
            timestampTrustAnchors,
        );
        return chainValidation === ValidationStatusCode.SigningCredentialTrusted ?
                ValidationStatusCode.TimeStampTrusted
            :   ValidationStatusCode.TimeStampUntrusted;
    }

    private validateTimestampSignerCertificate(
        certificate: X509Certificate,
        validityTimestamp: Date,
    ): ValidationStatusCode {
        const basicConstraints = certificate.getExtension(BasicConstraintsExtension);
        const keyUsages = certificate.getExtension(KeyUsagesExtension);
        const extendedKeyUsages = certificate.getExtension(ExtendedKeyUsageExtension);

        if (basicConstraints?.ca) return ValidationStatusCode.SigningCredentialInvalid;
        if (!keyUsages?.critical || !(keyUsages.usages & KeyUsageFlags.digitalSignature)) {
            return ValidationStatusCode.SigningCredentialInvalid;
        }
        if (
            !extendedKeyUsages?.critical ||
            extendedKeyUsages.usages.length !== 1 ||
            !extendedKeyUsages.usages.includes(ExtendedKeyUsage.timeStamping)
        ) {
            return ValidationStatusCode.SigningCredentialInvalid;
        }

        return this.validateCertificate(certificate, validityTimestamp, false);
    }

    private getTimestampWithoutVerification(): Date | undefined {
        for (const timestamp of this.timestampTokens) {
            if (
                timestamp.version === TimestampVersion.V1 &&
                timestamp.status?.status !== pkijs.PKIStatus.granted &&
                timestamp.status?.status !== pkijs.PKIStatus.grantedWithMods
            )
                continue;
            try {
                const signedData = new pkijs.SignedData({
                    schema: timestamp.response.content as unknown,
                });
                const tstInfo = pkijs.TSTInfo.fromBER(signedData.encapContentInfo.eContent!.getValue());
                return tstInfo.genTime;
            } catch {
                return undefined;
            }
        }
        return undefined;
    }

    /**
     * Encodes a set of CMS signed attributes according to DER encoding rules as specified in RFC 5652 section 5.4.
     * @param attributes – set of attributes
     * @returns DER encoded SignedAttributes structure
     */
    public static encodeSignedAttributes(attributes: pkijs.Attribute[]): ArrayBuffer {
        // In DER encoding, attributes need to be ordered by their encoded value
        const attributesWithEncodedValue = attributes.map(attr => ({
            attribute: attr,
            encodedValue: new Uint8Array(attr.toSchema().toBER()),
        }));

        attributesWithEncodedValue.sort((a, b) => {
            const aBytes = a.encodedValue;
            const bBytes = b.encodedValue;

            // 1. Compare bytes up to the shortest length
            const len = Math.min(aBytes.length, bBytes.length);
            for (let i = 0; i < len; i++) {
                if (aBytes[i] !== bBytes[i]) {
                    return aBytes[i] - bBytes[i];
                }
            }

            // 2. If one is a prefix of the other, the shorter one comes first
            return aBytes.length - bBytes.length;
        });

        // Create a new temporary SignedAndUnsignedAttributes structure with the sorted attributes
        const signedAttrs = new pkijs.SignedAndUnsignedAttributes({
            attributes: attributesWithEncodedValue.map(attr => attr.attribute),
            type: 0,
        });

        // Usually, the SignedAttributes schema has a context-specific tag of [0], however for message digest
        // calculation, this needs to be changed to the default universal SET tag.
        const asnSequence = signedAttrs.toSchema();
        asnSequence.idBlock.tagClass = 1;
        asnSequence.idBlock.tagNumber = 17;
        return asnSequence.toBER();
    }

    /**
     * Validates the signature against a payload
     * @param payload - The payload to validate against
     * @param sourceBox - Optional JUMBF box for error context
     * @param validationOptions - Optional validation options including trust anchors
     * @returns Promise resolving to ValidationResult
     */
    public async validate(
        payload: Uint8Array,
        sourceBox?: JUMBF.IBox,
        validationOptions?: ValidationOptions,
    ): Promise<ValidationResult> {
        if (!this.certificate || !this.rawProtectedBucket || !this.signature || !this.algorithm) {
            return ValidationResult.error(ValidationStatusCode.SigningCredentialInvalid, sourceBox);
        }

        const result = new ValidationResult();

        result.merge(
            await this.validateTimestamp(payload, CBORBox.encoder.encode(this.signature), sourceBox, validationOptions),
        );
        if (result.statusEntries.some(e => e.code === ValidationStatusCode.ClaimSignatureOutsideValidity)) {
            return result;
        }
        const timestamp = this.validatedTimestamp ?? new Date();

        const trustAnchors = TrustListUtils.parseTrustAnchors(validationOptions?.trustAnchors);

        let code = this.validateCertificate(this.certificate, timestamp, true);
        if (code === ValidationStatusCode.SigningCredentialTrusted) {
            code = await this.validateChain(this.certificate, timestamp, this.chainCertificates, trustAnchors);
        }
        if (code === ValidationStatusCode.SigningCredentialTrusted) result.addInformational(code, sourceBox);
        else result.addError(code, sourceBox);

        try {
            const toBeSigned = new SigStructure('Signature1', this.rawProtectedBucket, payload).encode();

            if (
                await Crypto.verifySignature(
                    toBeSigned,
                    this.signature,
                    new Uint8Array(this.certificate.publicKey.rawData),
                    Algorithms.getCryptoAlgorithm(this.algorithm, this.certificate)!,
                )
            ) {
                result.addInformational(ValidationStatusCode.ClaimSignatureValidated, sourceBox);
            } else {
                result.addError(ValidationStatusCode.ClaimSignatureMismatch, sourceBox);
            }
        } catch {
            result.addError(ValidationStatusCode.ClaimSignatureMismatch, sourceBox);
        }

        return result;
    }

    private validateCertificate(
        certificate: X509Certificate,
        validityTimestamp: Date,
        isUsedForManifestSigning: boolean,
    ): ValidationStatusCode {
        const rawCertificate = AsnConvert.parse(certificate.rawData, ASN1Certificate).tbsCertificate;

        // TODO verify OCSP

        // Check various fields required by the C2PA specification
        if (rawCertificate.version !== ASN1Version.v3) return ValidationStatusCode.SigningCredentialInvalid;
        if (rawCertificate.issuerUniqueID !== undefined || rawCertificate.subjectUniqueID !== undefined)
            return ValidationStatusCode.SigningCredentialInvalid;

        if (!Signature.validateCriticalExtensions(certificate)) return ValidationStatusCode.SigningCredentialInvalid;

        if (certificate.subject === certificate.issuer) {
            // If self signed, disallow for manifest signing
            if (isUsedForManifestSigning) return ValidationStatusCode.SigningCredentialInvalid;
        } else {
            // If not self signed, the authority key identifier extension must be present
            if (!certificate.getExtension(AuthorityKeyIdentifierExtension))
                return ValidationStatusCode.SigningCredentialInvalid;
        }

        // Check key usage extensions
        const keyUsageError = Signature.validateCertificateKeyUsage(certificate, isUsedForManifestSigning);
        if (keyUsageError) return keyUsageError;

        if (isUsedForManifestSigning) {
            // Check for allowed signature algorithm
            const algorithmError = Signature.validateCertificateAlgorithm(certificate);
            if (algorithmError) return algorithmError;
        }

        // Check timestamp
        if (certificate.notBefore >= validityTimestamp || certificate.notAfter <= validityTimestamp)
            return ValidationStatusCode.SigningCredentialExpired;

        return ValidationStatusCode.SigningCredentialTrusted;
    }

    private static validateCertificateKeyUsage(
        certificate: X509Certificate,
        isUsedForManifestSigning: boolean,
    ): ValidationStatusCode | undefined {
        const basicConstraints = certificate.getExtension(BasicConstraintsExtension);
        const keyUsages = certificate.getExtension(KeyUsagesExtension);
        const extendedKeyUsages = certificate.getExtension(ExtendedKeyUsageExtension);

        // Key usage extension must be present and marked as critical
        if (!keyUsages?.critical) return ValidationStatusCode.SigningCredentialInvalid;

        // If this certificate is used for claim signatures it needs to have the proper key usage flag
        if (isUsedForManifestSigning && !(keyUsages.usages & KeyUsageFlags.digitalSignature))
            return ValidationStatusCode.SigningCredentialInvalid;

        // The certificate signing key usage may only be present for CA certificates
        if (keyUsages.usages & KeyUsageFlags.keyCertSign && !basicConstraints?.ca)
            return ValidationStatusCode.SigningCredentialInvalid;

        if (!basicConstraints?.ca) {
            // Non-CA certificates have extended key usage (EKU) requirements
            if (!extendedKeyUsages) return ValidationStatusCode.SigningCredentialInvalid;

            // EKU type "any" is not allowed
            if (extendedKeyUsages?.usages.includes(AdditionalEKU.any))
                return ValidationStatusCode.SigningCredentialInvalid;

            // Certificates that are used for claim signatures need to have certain EKUs
            if (isUsedForManifestSigning) {
                // TODO Configuration store EKU validation currently not implemented
                if (
                    !extendedKeyUsages.usages.includes(ExtendedKeyUsage.emailProtection) &&
                    !extendedKeyUsages.usages.includes(AdditionalEKU.documentSigning)
                ) {
                    return ValidationStatusCode.SigningCredentialInvalid;
                }
            }

            // Certificates that have the time stamping or OCSP signing EKU must not be valid for any other usage
            if (
                extendedKeyUsages.usages.includes(ExtendedKeyUsage.timeStamping) &&
                extendedKeyUsages.usages.length !== 1
            )
                return ValidationStatusCode.SigningCredentialInvalid;
            if (
                extendedKeyUsages.usages.includes(ExtendedKeyUsage.ocspSigning) &&
                extendedKeyUsages.usages.length !== 1
            )
                return ValidationStatusCode.SigningCredentialInvalid;
        } else {
            // CA certificates must have the Subject Key Identifier extension
            if (!certificate.getExtension(SubjectKeyIdentifierExtension))
                return ValidationStatusCode.SigningCredentialInvalid;
        }

        return undefined;
    }

    private static validateCriticalExtensions(certificate: X509Certificate): boolean {
        const supportedExtensions = new Set([
            '2.5.29.14', // subjectKeyIdentifier
            '2.5.29.15', // keyUsage
            '2.5.29.17', // subjectAltName
            '2.5.29.19', // basicConstraints
            '2.5.29.30', // nameConstraints
            '2.5.29.35', // authorityKeyIdentifier
            '2.5.29.37', // extendedKeyUsage
        ]);

        return certificate.extensions.every(
            extension => !extension.critical || supportedExtensions.has(extension.type),
        );
    }

    private static validateCertificateAlgorithm(certificate: X509Certificate): ValidationStatusCode | undefined {
        const signatureAlgorithm = certificate.signatureAlgorithm;
        if (
            signatureAlgorithm.name !== 'RSASSA-PKCS1-v1_5' &&
            signatureAlgorithm.name !== 'RSA-PSS' &&
            signatureAlgorithm.name !== 'ECDSA' &&
            signatureAlgorithm.name !== 'Ed25519'
        ) {
            return ValidationStatusCode.AlgorithmUnsupported;
        }

        // All signature algorithms except Ed25519 require specific hash algorithms
        if (
            signatureAlgorithm.name !== 'Ed25519' &&
            signatureAlgorithm.hash.name !== 'SHA-256' &&
            signatureAlgorithm.hash.name !== 'SHA-384' &&
            signatureAlgorithm.hash.name !== 'SHA-512'
        ) {
            return ValidationStatusCode.AlgorithmUnsupported;
        }

        // Check parameters for specific public key algorithms
        const pubKeyAlgorithm = certificate.publicKey.algorithm;

        if (pubKeyAlgorithm.name === 'RSASSA-PKCS1-v1_5' || pubKeyAlgorithm.name === 'RSA-PSS') {
            // RSA keys require minimum modulus length
            if ((pubKeyAlgorithm as RsaHashedKeyAlgorithm).modulusLength < 2048) {
                return ValidationStatusCode.SigningCredentialInvalid;
            }
        } else if (pubKeyAlgorithm.name === 'ECDSA') {
            // ECDSA keys require specific curves
            const curve = (pubKeyAlgorithm as EcKeyAlgorithm).namedCurve;
            if (curve !== 'P-256' && curve !== 'P-384' && curve !== 'P-521') {
                return ValidationStatusCode.SigningCredentialInvalid;
            }
        }
        // Any other public key algorithms are valid as certificates but will fail when used for signature
        // creation/validation as there aren't any matching allowed COSE algorithms

        return undefined;
    }

    private static keyIdsMatch(cert: X509Certificate, issuer: X509Certificate): boolean {
        if (cert.issuer !== issuer.subject) return false;

        const aki = cert.getExtension(AuthorityKeyIdentifierExtension)?.keyId;
        const ski = issuer.getExtension(SubjectKeyIdentifierExtension)?.keyId;
        if (!aki || !ski) return false;

        const normalizeHex = (value: string): string => value.replace(/^0x/i, '').toLowerCase();

        return normalizeHex(aki) === normalizeHex(ski);
    }

    private static canIssueCertificates(issuer: X509Certificate, intermediatesBelow: number): boolean {
        const basicConstraints = issuer.getExtension(BasicConstraintsExtension);
        const keyUsages = issuer.getExtension(KeyUsagesExtension);

        if (!basicConstraints?.ca) return false;
        if (!keyUsages || !(keyUsages.usages & KeyUsageFlags.keyCertSign)) return false;

        return basicConstraints.pathLength === undefined || intermediatesBelow <= basicConstraints.pathLength;
    }

    private static async verifySignature(cert: X509Certificate, issuer: X509Certificate): Promise<boolean> {
        try {
            return await cert.verify({
                publicKey: issuer.publicKey,
                signatureOnly: true,
            });
        } catch {
            // Handle RangeError or other errors during signature verification
            // This can occur with malformed ECDSA signatures
            return false;
        }
    }

    private static validateNameConstraints(issuer: X509Certificate, subject: X509Certificate): boolean {
        const extension = issuer.extensions.find(extension => extension.type === '2.5.29.30');
        if (!extension) return true;

        let constraints: NameConstraints;
        try {
            constraints = AsnConvert.parse(extension.value, NameConstraints);
        } catch {
            return false;
        }

        const subjectName = new Uint8Array(AsnConvert.serialize(subject.subjectName));
        const matches = (subtree: { base: { directoryName?: Name } }): boolean => {
            if (!subtree.base.directoryName) return false;
            return BinaryHelper.bufEqual(new Uint8Array(AsnConvert.serialize(subtree.base.directoryName)), subjectName);
        };

        if (constraints.excludedSubtrees?.some(matches)) return false;
        if (constraints.permittedSubtrees && !constraints.permittedSubtrees.some(matches)) return false;
        return true;
    }

    /**
     * Validates a certificate chain from a leaf certificate to a trusted root.
     * Traverses the certificate chain by finding issuers in the intermediates list,
     * validating each certificate's signature and timestamp. Returns a status indicating
     * whether the chain terminates in a trusted root certificate.
     * @param leaf - The leaf certificate to validate
     * @param timestamp - The timestamp to validate certificates against
     * @param intermediates - Array of intermediate certificates to use for chain building
     * @param trustedRoots - Array of trusted root certificates
     * @returns Promise resolving to a ValidationStatusCode indicating if the chain is trusted
     * @throws Does not throw; errors are returned as validation status codes
     */
    private async validateChain(
        leaf: X509Certificate,
        timestamp: Date,
        intermediates: X509Certificate[],
        trustedRoots: X509Certificate[],
    ): Promise<ValidationStatusCode> {
        let current = leaf;
        const seen = new Set<X509Certificate>();

        while (true) {
            // Check if current certificate is directly trusted
            const currentRawData = new Uint8Array(current.rawData);
            const found = trustedRoots.some(root =>
                BinaryHelper.bufEqual(new Uint8Array(root.rawData), currentRawData),
            );
            if (found) {
                return ValidationStatusCode.SigningCredentialTrusted;
            }

            // Only verify signatures against roots whose key identifier matches; without an AKI key id, try all roots
            const hasAuthorityKeyId = !!current.getExtension(AuthorityKeyIdentifierExtension)?.keyId;
            const candidateRoots =
                hasAuthorityKeyId ? trustedRoots.filter(root => Signature.keyIdsMatch(current, root)) : trustedRoots;
            for (const trustedRoot of candidateRoots) {
                if (await this.validateChainCertificate(current, trustedRoot, timestamp, seen.size)) {
                    return ValidationStatusCode.SigningCredentialTrusted;
                }
            }

            // Search all matching issuers because multiple certificates may share an SKI.
            const candidateIntermediates = (intermediates || []).filter(intermediate =>
                Signature.keyIdsMatch(current, intermediate),
            );

            let issuer: X509Certificate | undefined;
            for (const candidate of candidateIntermediates) {
                if (await this.validateChainCertificate(current, candidate, timestamp, seen.size)) {
                    issuer = candidate;
                    break;
                }
            }

            if (!issuer) {
                return ValidationStatusCode.SigningCredentialUntrusted;
            }

            // Loop detection
            if (seen.has(issuer)) {
                return ValidationStatusCode.SigningCredentialUntrusted;
            }
            seen.add(issuer);
            current = issuer;
        }
    }

    /**
     * Validates a single link in a certificate chain.
     * @param current - The current certificate in the chain to be validated
     * @param issuer - The issuer certificate used to verify the current certificate's signature
     * @param timestamp - The timestamp at which the certificate should be valid
     * @param intermediatesBelow - Number of intermediate CA certificates between `current` and the leaf
     * @returns A promise that resolves to `true` if all of the following hold, `false` otherwise:
     * 1. The issuer is a CA (basicConstraints cA, keyCertSign) and `intermediatesBelow` respects its pathLenConstraint
     * 2. The current certificate is properly signed by the issuer certificate
     * 3. The issuer certificate is valid at the given timestamp
     */
    private async validateChainCertificate(
        current: X509Certificate,
        issuer: X509Certificate,
        timestamp: Date,
        intermediatesBelow: number,
    ): Promise<boolean> {
        if (!Signature.canIssueCertificates(issuer, intermediatesBelow)) {
            return false;
        }

        if (!Signature.validateNameConstraints(issuer, current)) {
            return false;
        }

        // Signature check
        const verifySignature = await Signature.verifySignature(current, issuer);
        if (!verifySignature) {
            return false;
        }

        // Validate certificate and timestamp for the issuer
        const validateCertificate = this.validateCertificate(issuer, timestamp, false);
        if (validateCertificate !== ValidationStatusCode.SigningCredentialTrusted) {
            return false;
        }

        return true;
    }
}
