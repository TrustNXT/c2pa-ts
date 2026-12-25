import assert from 'node:assert/strict';
import { describe, it } from 'bun:test';
import { createAsset, PDF } from '../src/asset';
import { SuperBox } from '../src/jumbf';
import {
    DataHashAssertion,
    ManifestStore,
    TrainingAndDataMiningAssertion,
    TrainingAndDataMiningChoice,
    ValidationStatusCode,
} from '../src/manifest';
import { getExpectedValidationStatusEntries, loadTestCertificate, TEST_CERTIFICATES } from './utils/testCertificates';

/**
 * Generates a minimal valid ISO 32000 PDF 1.7 document in memory for testing.
 */
function createMinimalPdf(): Uint8Array {
    const encoder = new TextEncoder();
    const parts: string[] = [];
    const offsets: number[] = [0];
    let length = 0;

    const push = (str: string) => {
        parts.push(str);
        length += str.length;
    };

    push('%PDF-1.7\n');

    offsets.push(length);
    push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

    offsets.push(length);
    push('2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n');

    offsets.push(length);
    push('3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n');

    const xrefOffset = length;
    push('xref\n');
    push('0 4\n');
    push('0000000000 65535 f \n');
    for (let i = 1; i <= 3; i++) {
        push(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
    }
    push(`trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`);

    return encoder.encode(parts.join(''));
}

describe('PDF Asset & Functional Signing Tests', function () {
    it('detects PDF via PDF.canRead and createAsset', async function () {
        const pdfBytes = createMinimalPdf();
        assert.ok(await PDF.canRead(pdfBytes));
        assert.ok(!(await PDF.canRead(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))));

        const asset = await createAsset(pdfBytes);
        assert.equal(asset.mimeType, 'application/pdf');
        assert.equal(await asset.getManifestJUMBF(), undefined);
    });

    it('supports Blob input via BaseAsset streaming reader', async function () {
        const blob = new Blob([new Uint8Array(createMinimalPdf())], { type: 'application/pdf' });
        assert.ok(await PDF.canRead(blob));
        const asset = await createAsset(blob);
        assert.equal(asset.mimeType, 'application/pdf');
    });

    for (const certificate of TEST_CERTIFICATES) {
        describe(`using ${certificate.name}`, function () {
            it('signs, embeds via incremental update, validates, and detects tampering in a PDF', async function () {
                const { signer, timestampProvider } = await loadTestCertificate(certificate);
                const sourcePdf = createMinimalPdf();

                const asset = await PDF.create(sourcePdf);
                const manifestStore = new ManifestStore();
                const manifest = manifestStore.createManifest({
                    assetFormat: 'application/pdf',
                    instanceID: 'urn:uuid:pdf-test-instance-1',
                    defaultHashAlgorithm: 'SHA-256',
                    signer,
                });

                const tdmAssertion = new TrainingAndDataMiningAssertion(true);
                tdmAssertion.entries['cawg.ai_generative_training'] = {
                    choice: TrainingAndDataMiningChoice.NotAllowed,
                };
                manifest.addAssertion(tdmAssertion);

                const dataHashAssertion = DataHashAssertion.create('SHA-256');
                manifest.addAssertion(dataHashAssertion);

                await asset.ensureManifestSpace(manifestStore.measureSize());
                await dataHashAssertion.updateWithAsset(asset);
                await manifest.sign(signer, timestampProvider);
                await asset.writeManifestJUMBF(manifestStore.getBytes());

                const signedBytes = await asset.getDataRange();

                // Re-read from scratch and validate
                const readAsset = await createAsset(signedBytes);
                assert.equal(readAsset.mimeType, 'application/pdf');

                const jumbf = await readAsset.getManifestJUMBF();
                assert.ok(jumbf, 'no JUMBF found in signed PDF');

                const superBox = SuperBox.fromBuffer(jumbf);
                const readStore = ManifestStore.read(superBox);
                const validationResult = await readStore.validate(readAsset);

                assert.deepEqual(validationResult.statusEntries, getExpectedValidationStatusEntries(manifest.label));
                assert.ok(validationResult.isValid, 'Signed PDF validation should succeed');

                // Tamper with 1 byte in the original PDF body and verify validation fails
                const tamperedBytes = new Uint8Array(signedBytes);
                tamperedBytes[15] ^= 0xff;
                const tamperedAsset = await PDF.create(tamperedBytes);
                const tamperedJumbf = await tamperedAsset.getManifestJUMBF();
                assert.ok(tamperedJumbf);
                const tamperedStore = ManifestStore.read(SuperBox.fromBuffer(tamperedJumbf));
                const tamperedResult = await tamperedStore.validate(tamperedAsset);

                assert.equal(tamperedResult.isValid, false);
                assert.ok(
                    tamperedResult.statusEntries.some(e => e.code === ValidationStatusCode.AssertionDataHashMismatch),
                    'Tampered PDF must fail with assertion.dataHash.mismatch',
                );
            });
        });
    }
});
