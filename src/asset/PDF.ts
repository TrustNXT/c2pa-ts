import { BinaryHelper } from '../util/BinaryHelper';
import { BaseAsset } from './BaseAsset';
import { AssemblePart } from './reader/AssetDataReader';
import { createReader } from './reader/createReader';
import { Asset, AssetSource } from './types';

interface PdfObjectEntry {
    id: number;
    gen: number;
    offset: number;
    dictText: string;
    streamStart?: number;
    streamLength?: number;
}

interface ManifestStreamLocation {
    start: number;
    length: number;
    filtered: boolean;
}

const PDF_SIGNATURE = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d]); // "%PDF-"
const MAX_HEADER_SCAN = 1024;
const STREAM_KEYWORD = new Uint8Array([0x73, 0x74, 0x72, 0x65, 0x61, 0x6d]); // "stream"
const ENDSTREAM_KEYWORD = new Uint8Array([0x65, 0x6e, 0x64, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d]); // "endstream"
const ENDOBJ_KEYWORD = new Uint8Array([0x65, 0x6e, 0x64, 0x6f, 0x62, 0x6a]); // "endobj"

function indexOfBytes(haystack: Uint8Array, needle: Uint8Array, fromIndex = 0, limit?: number): number {
    const end = Math.min(haystack.length, limit ?? haystack.length) - needle.length;
    for (let i = Math.max(0, fromIndex); i <= end; i++) {
        let match = true;
        for (let j = 0; j < needle.length; j++) {
            if (haystack[i + j] !== needle[j]) {
                match = false;
                break;
            }
        }
        if (match) return i;
    }
    return -1;
}

function decodeLatin1(bytes: Uint8Array): string {
    let out = '';
    const chunk = 8192;
    for (let i = 0; i < bytes.length; i += chunk) {
        const sub = bytes.subarray(i, Math.min(i + chunk, bytes.length));
        out += String.fromCharCode(...sub);
    }
    return out;
}

function encodeAscii(str: string): Uint8Array {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
        out[i] = str.charCodeAt(i) & 0xff;
    }
    return out;
}

function findPdfHeaderOffset(buf: Uint8Array): number {
    return indexOfBytes(buf, PDF_SIGNATURE, 0, Math.min(buf.length, MAX_HEADER_SCAN));
}

function formatXrefOffset(offset: number): string {
    return String(offset).padStart(10, '0');
}

async function inflateDeflate(bytes: Uint8Array): Promise<Uint8Array> {
    if (typeof DecompressionStream !== 'undefined') {
        const ds = new DecompressionStream('deflate');
        const writer = ds.writable.getWriter();
        const copy = new Uint8Array(bytes.byteLength);
        copy.set(bytes);
        await writer.write(copy);
        await writer.close();
        const chunks: Uint8Array[] = [];
        const reader = ds.readable.getReader();
        let total = 0;
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
                chunks.push(value);
                total += value.length;
            }
        }
        const out = new Uint8Array(total);
        let pos = 0;
        for (const c of chunks) {
            out.set(c, pos);
            pos += c.length;
        }
        return out;
    }
    throw new Error('FlateDecode decompression requires DecompressionStream');
}

/**
 * PDF asset handler supporting C2PA 2.1/2.2 manifest stores embedded as
 * ISO 32000 Associated Files (`/AF` with `/AFRelationship /C2PA_Manifest`
 * and `EmbeddedFile` subtype `application/c2pa` or `application/x-c2pa-manifest-store`).
 */
export class PDF extends BaseAsset implements Asset {
    public readonly mimeType = 'application/pdf';

    private objects = new Map<number, PdfObjectEntry>();
    private rootObjId: number | undefined;
    private trailerSize = 0;
    private prevStartXref: number | undefined;
    private manifestLocation: ManifestStreamLocation | undefined;

    private constructor(source: AssetSource) {
        super(source);
    }

    public static async create(source: AssetSource): Promise<PDF> {
        const asset = new PDF(source);
        const header = await asset.reader.getDataRange(0, Math.min(asset.reader.getDataLength(), MAX_HEADER_SCAN));
        if (findPdfHeaderOffset(header) === -1) throw new Error('Not a PDF file');
        await asset.parse();
        return asset;
    }

    public static async canRead(source: AssetSource): Promise<boolean> {
        const reader = createReader(source);
        const len = Math.min(reader.getDataLength(), MAX_HEADER_SCAN);
        if (len < PDF_SIGNATURE.length) return false;
        const header = await reader.getDataRange(0, len);
        return findPdfHeaderOffset(header) !== -1;
    }

    public dumpInfo(): string {
        const lines = [
            `PDF file (${this.getDataLength()} bytes, objects: ${this.objects.size}, root: ${this.rootObjId ?? 'unknown'})`,
        ];
        if (this.manifestLocation) {
            lines.push(
                `C2PA manifest stream at offset ${this.manifestLocation.start} (length: ${this.manifestLocation.length}, filtered: ${this.manifestLocation.filtered})`,
            );
        } else {
            lines.push('No C2PA manifest found');
        }
        return lines.join('\n');
    }

    private async parse(): Promise<void> {
        const data = await this.reader.getDataRange();
        this.objects.clear();
        this.rootObjId = undefined;
        this.trailerSize = 0;
        this.prevStartXref = undefined;
        this.manifestLocation = undefined;

        this.parseObjectsAndTrailers(data);
        this.locateManifestStream();
    }

    private parseObjectsAndTrailers(data: Uint8Array): void {
        const latin = decodeLatin1(data);

        this.parseTrailers(latin);

        const objRegex = /(?:^|[\r\n])(\d+)\s+(\d+)\s+obj(?:\s|<<|\[|\(|\/)/g;
        const objStarts: { id: number; gen: number; offset: number; headerEnd: number }[] = [];
        for (const m of latin.matchAll(objRegex)) {
            const matchIdx = m.index ?? 0;
            const startsWithNewline = latin[matchIdx] === '\r' || latin[matchIdx] === '\n';
            const offset = startsWithNewline ? matchIdx + 1 : matchIdx;
            objStarts.push({
                id: Number(m[1]),
                gen: Number(m[2]),
                offset,
                headerEnd: matchIdx + m[0].length - (m[0].endsWith('<<') ? 2 : 1),
            });
        }

        for (let i = 0; i < objStarts.length; i++) {
            const cur = objStarts[i];
            const nextOffset = i + 1 < objStarts.length ? objStarts[i + 1].offset : data.length;
            this.parseSingleObject(data, cur, nextOffset);
        }

        this.resolveIndirectLengthsAndCatalog();
    }

    private parseTrailers(latin: string): void {
        const startXrefMatches = [...latin.matchAll(/startxref\s+(\d+)/g)];
        if (startXrefMatches.length > 0) {
            this.prevStartXref = Number(startXrefMatches[startXrefMatches.length - 1][1]);
        }

        const trailerRegex = /trailer\s*<<([\s\S]*?)>>/g;
        for (const m of latin.matchAll(trailerRegex)) {
            this.extractRootAndSize(m[1]);
        }
    }

    private extractRootAndSize(dictText: string): void {
        const rootMatch = /\/Root\s+(\d+)\s+\d+\s+R/.exec(dictText);
        if (rootMatch) this.rootObjId = Number(rootMatch[1]);
        const sizeMatch = /\/Size\s+(\d+)/.exec(dictText);
        if (sizeMatch) this.trailerSize = Math.max(this.trailerSize, Number(sizeMatch[1]));
    }

    private parseSingleObject(
        data: Uint8Array,
        cur: { id: number; gen: number; offset: number; headerEnd: number },
        nextOffset: number,
    ): void {
        const endObjIdx = indexOfBytes(data, ENDOBJ_KEYWORD, cur.headerEnd, nextOffset);
        const objEnd = endObjIdx !== -1 ? endObjIdx : nextOffset;
        const streamKwIdx = indexOfBytes(data, STREAM_KEYWORD, cur.headerEnd, Math.min(objEnd, cur.headerEnd + 8192));
        const dictEnd = streamKwIdx !== -1 ? streamKwIdx : Math.min(objEnd, cur.headerEnd + 8192);
        const dictText = decodeLatin1(data.subarray(cur.headerEnd, dictEnd));

        if (/\/Type\s*\/XRef\b/.test(dictText)) {
            this.extractRootAndSize(dictText);
        }

        const { streamStart, streamLength } =
            streamKwIdx !== -1 ?
                this.parseStreamBounds(data, streamKwIdx, objEnd, dictText)
            :   { streamStart: undefined, streamLength: undefined };

        this.objects.set(cur.id, {
            id: cur.id,
            gen: cur.gen,
            offset: cur.offset,
            dictText,
            streamStart,
            streamLength,
        });
        if (cur.id + 1 > this.trailerSize) {
            this.trailerSize = cur.id + 1;
        }
    }

    private parseStreamBounds(
        data: Uint8Array,
        streamKwIdx: number,
        objEnd: number,
        dictText: string,
    ): { streamStart?: number; streamLength?: number } {
        const afterKw = streamKwIdx + STREAM_KEYWORD.length;
        let streamStart: number | undefined;
        if (data[afterKw] === 0x0d && data[afterKw + 1] === 0x0a) {
            streamStart = afterKw + 2;
        } else if (data[afterKw] === 0x0a) {
            streamStart = afterKw + 1;
        }
        if (streamStart === undefined) return {};

        const directLen = /\/Length\s+(\d+)(?!\s+\d+\s+R)/.exec(dictText);
        if (directLen) {
            return { streamStart, streamLength: Number(directLen[1]) };
        }

        const endStreamIdx = indexOfBytes(data, ENDSTREAM_KEYWORD, streamStart, objEnd);
        if (endStreamIdx === -1) return { streamStart };

        let len = endStreamIdx - streamStart;
        if (len >= 2 && data[streamStart + len - 2] === 0x0d && data[streamStart + len - 1] === 0x0a) {
            len -= 2;
        } else if (len >= 1 && (data[streamStart + len - 1] === 0x0a || data[streamStart + len - 1] === 0x0d)) {
            len -= 1;
        }
        return { streamStart, streamLength: Math.max(0, len) };
    }

    private resolveIndirectLengthsAndCatalog(): void {
        for (const obj of this.objects.values()) {
            if (obj.streamStart !== undefined && obj.streamLength === undefined) {
                const refMatch = /\/Length\s+(\d+)\s+\d+\s+R/.exec(obj.dictText);
                if (refMatch) {
                    const lenObj = this.objects.get(Number(refMatch[1]));
                    const numMatch = lenObj ? /^\s*(\d+)/.exec(lenObj.dictText) : null;
                    if (numMatch) obj.streamLength = Number(numMatch[1]);
                }
            }
        }

        if (this.rootObjId === undefined) {
            for (const obj of this.objects.values()) {
                if (/\/Type\s*\/Catalog\b/.test(obj.dictText)) {
                    this.rootObjId = obj.id;
                }
            }
        }
    }

    private isC2paSubtype(dictText: string): boolean {
        return /\/Subtype\s*\/application(?:#2[fF]|\/)(?:c2pa|x-c2pa-manifest-store)\b/i.test(dictText);
    }

    private resolveStreamFromFilespec(specObj: PdfObjectEntry): ManifestStreamLocation | undefined {
        const efMatch = /\/EF\s*<<[\s\S]*?\/(?:UF|F)\s+(\d+)\s+\d+\s+R/.exec(specObj.dictText);
        if (!efMatch) return undefined;
        const streamObj = this.objects.get(Number(efMatch[1]));
        if (streamObj?.streamStart === undefined || streamObj.streamLength === undefined) return undefined;
        return {
            start: streamObj.streamStart,
            length: streamObj.streamLength,
            filtered: /\/Filter\b/.test(streamObj.dictText),
        };
    }

    private locateManifestStream(): void {
        // 1. Check Catalog /AF array for /AFRelationship /C2PA_Manifest
        if (this.rootObjId !== undefined) {
            const catalog = this.objects.get(this.rootObjId);
            if (catalog) {
                const afMatch = /\/AF\s*\[([\s\S]*?)\]/.exec(catalog.dictText);
                if (afMatch) {
                    const refs = [...afMatch[1].matchAll(/(\d+)\s+\d+\s+R/g)].map(m => Number(m[1]));
                    // Iterate backwards so the most recent incremental /AF entry wins
                    for (let i = refs.length - 1; i >= 0; i--) {
                        const spec = this.objects.get(refs[i]);
                        if (spec && /\/AFRelationship\s*\/C2PA_Manifest\b/.test(spec.dictText)) {
                            const loc = this.resolveStreamFromFilespec(spec);
                            if (loc) {
                                this.manifestLocation = loc;
                                return;
                            }
                        }
                    }
                }
            }
        }

        // 2. Check any Filespec object with /AFRelationship /C2PA_Manifest (covers NameTree & annotations)
        let candidate: ManifestStreamLocation | undefined;
        for (const obj of this.objects.values()) {
            if (/\/AFRelationship\s*\/C2PA_Manifest\b/.test(obj.dictText)) {
                const loc = this.resolveStreamFromFilespec(obj);
                if (loc) candidate = loc;
            }
        }
        if (candidate) {
            this.manifestLocation = candidate;
            return;
        }

        // 3. Direct EmbeddedFile fallback with /Subtype /application#2Fc2pa
        for (const obj of this.objects.values()) {
            if (obj.streamStart !== undefined && obj.streamLength !== undefined && this.isC2paSubtype(obj.dictText)) {
                this.manifestLocation = {
                    start: obj.streamStart,
                    length: obj.streamLength,
                    filtered: /\/Filter\b/.test(obj.dictText),
                };
            }
        }
    }

    public async getManifestJUMBF(): Promise<Uint8Array | undefined> {
        if (!this.manifestLocation) return undefined;
        const raw = await this.getDataRange(this.manifestLocation.start, this.manifestLocation.length);
        if (!this.manifestLocation.filtered) return raw;
        return inflateDeflate(raw);
    }

    public async ensureManifestSpace(length: number): Promise<void> {
        // Fast path: reuse existing uncompressed manifest stream if length matches
        if (this.manifestLocation && !this.manifestLocation.filtered && this.manifestLocation.length === length) {
            return;
        }

        if (this.rootObjId === undefined) {
            throw new Error('Cannot embed C2PA manifest: PDF Catalog (/Root) not found');
        }
        const catalogObj = this.objects.get(this.rootObjId);
        if (!catalogObj) {
            throw new Error(`Cannot embed C2PA manifest: PDF Catalog object ${this.rootObjId} not found`);
        }

        const origLength = this.getDataLength();
        const embedObjId = Math.max(this.trailerSize, 1);
        const filespecObjId = embedObjId + 1;
        const newSize = filespecObjId + 1;

        // Build updated Catalog dictionary preserving existing keys and adding/replacing /AF
        const catalogDictMatch = /<<([\s\S]*)>>/.exec(catalogObj.dictText);
        const existingBody = catalogDictMatch ? catalogDictMatch[1].trim() : '/Type /Catalog';
        let updatedBody: string;
        if (/\/AF\s*\[[\s\S]*?\]/.test(existingBody)) {
            updatedBody = existingBody.replace(/\/AF\s*\[[\s\S]*?\]/, `/AF [${filespecObjId} 0 R]`);
        } else {
            updatedBody = `${existingBody} /AF [${filespecObjId} 0 R]`;
        }

        const prefixNewline = '\n';
        const embedHeader = `${embedObjId} 0 obj\n<< /Type /EmbeddedFile /Subtype /application#2Fc2pa /Length ${length} >>\nstream\n`;
        const embedFooter = `\nendstream\nendobj\n`;
        const filespecStr = `${filespecObjId} 0 obj\n<< /Type /Filespec /F (manifest.c2pa) /UF (manifest.c2pa) /AFRelationship /C2PA_Manifest /EF << /F ${embedObjId} 0 R >> >>\nendobj\n`;
        const catalogStr = `${this.rootObjId} 0 obj\n<< ${updatedBody} >>\nendobj\n`;

        const embedObjOffset = origLength + prefixNewline.length;
        const streamContentStart = embedObjOffset + embedHeader.length;
        const filespecObjOffset = streamContentStart + length + embedFooter.length;
        const catalogObjOffset = filespecObjOffset + filespecStr.length;
        const xrefOffset = catalogObjOffset + catalogStr.length;

        const xrefEntries = [
            { id: this.rootObjId, offset: catalogObjOffset },
            { id: embedObjId, offset: embedObjOffset },
            { id: filespecObjId, offset: filespecObjOffset },
        ].sort((a, b) => a.id - b.id);

        const xrefLines = ['xref'];
        for (const entry of xrefEntries) {
            xrefLines.push(`${entry.id} 1`);
            xrefLines.push(`${formatXrefOffset(entry.offset)} 00000 n `);
        }

        const prevPart = this.prevStartXref !== undefined ? ` /Prev ${this.prevStartXref}` : '';
        const trailerStr =
            `${xrefLines.join('\n')}\n` +
            `trailer\n<< /Size ${newSize} /Root ${this.rootObjId} 0 R${prevPart} >>\n` +
            `startxref\n${xrefOffset}\n%%EOF\n`;

        const preStreamBytes = encodeAscii(prefixNewline + embedHeader);
        const placeholderBytes = new Uint8Array(length);
        const postStreamBytes = encodeAscii(embedFooter + filespecStr + catalogStr + trailerStr);

        const parts: AssemblePart[] = [
            this.sourceRef(0, 0, origLength),
            { position: origLength, data: preStreamBytes },
            { position: streamContentStart, data: placeholderBytes },
            { position: streamContentStart + length, data: postStreamBytes },
        ];

        this.assembleAsset(parts);
        this.prevStartXref = xrefOffset;
        this.trailerSize = newSize;
        this.manifestLocation = {
            start: streamContentStart,
            length,
            filtered: false,
        };
    }

    public getHashExclusionRange(): { start: number; length: number } {
        if (!this.manifestLocation) throw new Error('No manifest storage reserved');
        return {
            start: this.manifestLocation.start,
            length: this.manifestLocation.length,
        };
    }

    public async writeManifestJUMBF(jumbf: Uint8Array): Promise<void> {
        if (!this.manifestLocation || this.manifestLocation.filtered || this.manifestLocation.length !== jumbf.length) {
            throw new Error('Wrong amount of space in asset');
        }
        if (BinaryHelper.bufEqual(jumbf, new Uint8Array(0))) {
            throw new Error('Cannot write empty JUMBF manifest');
        }
        this.replaceRange(this.manifestLocation.start, jumbf);
    }
}
