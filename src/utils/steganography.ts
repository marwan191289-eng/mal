export interface ImageMetadataReport {
  fileName: string;
  fileSizeBytes: number;
  formattedSize: string;
  declaredMime: string;
  detectedSignature: 'PNG' | 'JPEG' | 'GIF' | 'WEBP' | 'PDF' | 'PE/EXE' | 'UNKNOWN';
  magicBytesHex: string;
  extensionSpoofSuspected: boolean;
  width: number;
  height: number;
  sha256: string;
  metadataNotes: string[];
  pngChunks: { type: string; length: number }[];
  maxStegoCapacityBytes: number;
}

export interface StegoExtractResult {
  found: boolean;
  message: string;
  byteLength: number;
  error?: string;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export async function computeSha256(buffer: ArrayBuffer): Promise<string> {
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function inspectMagicBytes(bytes: Uint8Array): {
  signature: ImageMetadataReport['detectedSignature'];
  hex: string;
} {
  const head = Array.from(bytes.slice(0, 8));
  const hex = head.map((b) => b.toString(16).toUpperCase().padStart(2, '0')).join(' ');

  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return { signature: 'PNG', hex };
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { signature: 'JPEG', hex };
  }
  if (bytes.length >= 4 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) {
    return { signature: 'GIF', hex };
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return { signature: 'WEBP', hex };
  }
  if (bytes.length >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return { signature: 'PDF', hex };
  }
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return { signature: 'PE/EXE', hex };
  }
  return { signature: 'UNKNOWN', hex };
}

export function inspectPngChunks(bytes: Uint8Array): {
  chunks: { type: string; length: number }[];
  notes: string[];
} {
  const chunks: { type: string; length: number }[] = [];
  const notes: string[] = [];
  if (bytes.length < 8) return { chunks, notes };

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 8;

  while (offset + 12 <= bytes.length && chunks.length < 64) {
    const length = view.getUint32(offset, false);
    const typeBytes = bytes.slice(offset + 4, offset + 8);
    const type = String.fromCharCode(...typeBytes);
    chunks.push({ type, length });

    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > bytes.length) {
      notes.push(`Truncated chunk detected (${type})`);
      break;
    }

    if (type === 'tEXt' && length > 0 && length < 2048) {
      const slice = bytes.slice(dataStart, dataEnd);
      const text = new TextDecoder('latin1').decode(slice).replace(/\0/g, ': ');
      notes.push(`PNG tEXt chunk: ${text.slice(0, 120)}`);
    } else if (type === 'iTXt' && length > 0) {
      notes.push(`PNG iTXt international text metadata chunk (${length} bytes)`);
    } else if (type === 'eXIf') {
      notes.push(`Embedded EXIF metadata chunk inside PNG (${length} bytes)`);
    }

    offset = dataEnd + 4;
    if (type === 'IEND') break;
  }

  return { chunks, notes };
}

export function inspectJpegMarkers(bytes: Uint8Array): string[] {
  const notes: string[] = [];
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return notes;

  let offset = 2;
  let guard = 0;
  while (offset + 4 < bytes.length && guard < 128) {
    guard++;
    if (bytes[offset] !== 0xff) break;
    const marker = bytes[offset + 1];
    if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
    if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7)) {
      offset += 2;
      continue;
    }
    const segLength = (bytes[offset + 2] << 8) | bytes[offset + 3];
    if (segLength < 2 || offset + 2 + segLength > bytes.length) break;

    if (marker === 0xe1) {
      const header = new TextDecoder('latin1').decode(bytes.slice(offset + 4, Math.min(offset + 10, bytes.length)));
      if (header.startsWith('Exif')) {
        notes.push(`JPEG APP1 segment contains EXIF metadata (${segLength} bytes)`);
      } else {
        notes.push(`JPEG APP1 segment (possible XMP metadata, ${segLength} bytes)`);
      }
    } else if (marker === 0xfe) {
      const comment = new TextDecoder('utf-8', { fatal: false })
        .decode(bytes.slice(offset + 4, offset + 2 + segLength))
        .slice(0, 100);
      notes.push(`JPEG Comment (COM) marker: "${comment}"`);
    }
    offset += 2 + segLength;
  }

  return notes;
}

export function loadImageDimensionsFromFile(file: File): Promise<{ width: number; height: number; dataUrl: string }> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Failed to read image file locally.'));
    reader.onload = () => {
      const dataUrl = String(reader.result || '');
      const img = new Image();
      img.onload = () => {
        resolve({ width: img.naturalWidth, height: img.naturalHeight, dataUrl });
      };
      img.onerror = () => reject(new Error('Browser could not decode image dimensions. File may be malformed or not a valid PNG/JPG.'));
      img.src = dataUrl;
    };
    reader.readAsDataURL(file);
  });
}

export async function analyzeImageFile(file: File): Promise<{
  report: ImageMetadataReport;
  dataUrl: string;
}> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const sha256 = await computeSha256(buffer);
  const { signature, hex } = inspectMagicBytes(bytes);

  const lowerName = file.name.toLowerCase();
  const extIsPng = lowerName.endsWith('.png');
  const extIsJpg = lowerName.endsWith('.jpg') || lowerName.endsWith('.jpeg');
  const extensionSpoofSuspected =
    (extIsPng && signature !== 'PNG') ||
    (extIsJpg && signature !== 'JPEG') ||
    /\.(pdf|docx?|xlsx?|txt)\.(png|jpe?g|exe)$/i.test(lowerName) ||
    signature === 'PE/EXE';

  let width = 0;
  let height = 0;
  let dataUrl = '';

  const imgInfo = await loadImageDimensionsFromFile(file);
  width = imgInfo.width;
  height = imgInfo.height;
  dataUrl = imgInfo.dataUrl;

  let pngChunks: { type: string; length: number }[] = [];
  let metadataNotes: string[] = [];

  if (signature === 'PNG') {
    const pngInfo = inspectPngChunks(bytes);
    pngChunks = pngInfo.chunks;
    metadataNotes = pngInfo.notes;
  } else if (signature === 'JPEG') {
    metadataNotes = inspectJpegMarkers(bytes);
  }

  if (extensionSpoofSuspected) {
    metadataNotes.unshift(`Warning: File extension does not match actual binary signature (${signature}).`);
  }

  const maxStegoCapacityBytes = Math.max(0, Math.floor((width * height * 3) / 8) - 8);

  return {
    dataUrl,
    report: {
      fileName: file.name,
      fileSizeBytes: file.size,
      formattedSize: formatBytes(file.size),
      declaredMime: file.type || 'unknown',
      detectedSignature: signature,
      magicBytesHex: hex,
      extensionSpoofSuspected,
      width,
      height,
      sha256,
      metadataNotes,
      pngChunks,
      maxStegoCapacityBytes,
    },
  };
}

const STEGO_MAGIC = [0x43, 0x4c, 0x58, 0x31]; // "CLX1"

export function encodeLsbMessageToImageData(imageData: ImageData, message: string): ImageData {
  const encoder = new TextEncoder();
  const payload = encoder.encode(message);

  if (payload.length === 0) {
    throw new Error('Please enter a non-empty text message to embed.');
  }

  const totalBytes = 8 + payload.length;
  const pixelCount = imageData.width * imageData.height;
  const capacityBytes = Math.floor((pixelCount * 3) / 8);

  if (totalBytes > capacityBytes) {
    throw new Error(`Message too large (${totalBytes} bytes). Maximum capacity for this image is ${capacityBytes} bytes.`);
  }

  const packet = new Uint8Array(totalBytes);
  packet.set(STEGO_MAGIC, 0);
  packet[4] = (payload.length >>> 24) & 0xff;
  packet[5] = (payload.length >>> 16) & 0xff;
  packet[6] = (payload.length >>> 8) & 0xff;
  packet[7] = payload.length & 0xff;
  packet.set(payload, 8);

  const output = new ImageData(new Uint8ClampedArray(imageData.data), imageData.width, imageData.height);
  const data = output.data;

  // Ensure alpha is 255 across the image so browser PNG premultiplication cannot alter RGB LSBs
  for (let i = 3; i < data.length; i += 4) {
    data[i] = 255;
  }

  let bitIndex = 0;
  const totalBits = totalBytes * 8;

  for (let p = 0; p < pixelCount && bitIndex < totalBits; p++) {
    const base = p * 4;
    for (let c = 0; c < 3 && bitIndex < totalBits; c++) {
      const bytePos = bitIndex >> 3;
      const bitPos = 7 - (bitIndex & 7);
      const bit = (packet[bytePos] >>> bitPos) & 1;
      data[base + c] = (data[base + c] & 0xfe) | bit;
      bitIndex++;
    }
  }

  return output;
}

export function decodeLsbMessageFromImageData(imageData: ImageData): StegoExtractResult {
  const data = imageData.data;
  const pixelCount = imageData.width * imageData.height;
  const capacityBytes = Math.floor((pixelCount * 3) / 8);

  if (capacityBytes < 8) {
    return { found: false, message: '', byteLength: 0, error: 'Image is too small to contain hidden steganographic data.' };
  }

  const readBytes = (count: number, startByte = 0): Uint8Array => {
    const out = new Uint8Array(count);
    const startBit = startByte * 8;
    const endBit = (startByte + count) * 8;

    for (let bitIdx = startBit; bitIdx < endBit; bitIdx++) {
      const channelIndex = bitIdx % 3;
      const pixelIndex = Math.floor(bitIdx / 3);
      const bit = data[pixelIndex * 4 + channelIndex] & 1;

      const relBit = bitIdx - startBit;
      const outByte = relBit >> 3;
      const outBitPos = 7 - (relBit & 7);
      out[outByte] |= bit << outBitPos;
    }
    return out;
  };

  const header = readBytes(8, 0);
  const magicMatch =
    header[0] === STEGO_MAGIC[0] &&
    header[1] === STEGO_MAGIC[1] &&
    header[2] === STEGO_MAGIC[2] &&
    header[3] === STEGO_MAGIC[3];

  if (!magicMatch) {
    return {
      found: false,
      message: '',
      byteLength: 0,
      error: 'No CYBER LAB X LSB payload signature ("CLX1") detected in this image.',
    };
  }

  const payloadLength =
    ((header[4] << 24) >>> 0) | (header[5] << 16) | (header[6] << 8) | header[7];

  if (payloadLength <= 0 || payloadLength + 8 > capacityBytes) {
    return {
      found: false,
      message: '',
      byteLength: 0,
      error: 'Corrupted or truncated LSB length header detected (possibly re-encoded with lossy JPEG compression).',
    };
  }

  const payloadBytes = readBytes(payloadLength, 8);
  const message = new TextDecoder('utf-8', { fatal: false }).decode(payloadBytes);
  return { found: true, message, byteLength: payloadLength };
}

export async function encodeMessageIntoPngDataUrl(
  sourceDataUrl: string,
  message: string
): Promise<{ stegoDataUrl: string; width: number; height: number; payloadBytes: number }> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      try {
        const canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth;
        canvas.height = img.naturalHeight;
        const ctx = canvas.getContext('2d');
        if (!ctx) throw new Error('Canvas 2D context unavailable.');
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const encoded = encodeLsbMessageToImageData(imageData, message);
        ctx.putImageData(encoded, 0, 0);
        const stegoDataUrl = canvas.toDataURL('image/png');
        resolve({
          stegoDataUrl,
          width: canvas.width,
          height: canvas.height,
          payloadBytes: new TextEncoder().encode(message).length,
        });
      } catch (err) {
        reject(err instanceof Error ? err : new Error('Failed to encode steganography message.'));
      }
    };
    img.onerror = () => reject(new Error('Could not load source image for steganography.'));
    img.src = sourceDataUrl;
  });
}

export async function decodeMessageFromPngDataUrl(sourceDataUrl: string): Promise<StegoExtractResult> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      try {
        const canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth;
        canvas.height = img.naturalHeight;
        const ctx = canvas.getContext('2d');
        if (!ctx) throw new Error('Canvas 2D context unavailable.');
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        resolve(decodeLsbMessageFromImageData(imageData));
      } catch (err) {
        reject(err instanceof Error ? err : new Error('Failed to decode image data.'));
      }
    };
    img.onerror = () => reject(new Error('Could not load image for extraction.'));
    img.src = sourceDataUrl;
  });
}

export function generateSamplePngFile(variant: 'badge' | 'schematic'): Promise<File> {
  return new Promise((resolve, reject) => {
    const canvas = document.createElement('canvas');
    canvas.width = 640;
    canvas.height = 400;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      reject(new Error('Canvas context unavailable'));
      return;
    }

    // Opaque deep dark canvas
    ctx.fillStyle = '#070d14';
    ctx.fillRect(0, 0, 640, 400);

    // Subtle grid
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.12)';
    ctx.lineWidth = 1;
    for (let x = 0; x <= 640; x += 32) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, 400);
      ctx.stroke();
    }
    for (let y = 0; y <= 400; y += 32) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(640, y);
      ctx.stroke();
    }

    if (variant === 'badge') {
      const grad = ctx.createLinearGradient(80, 60, 560, 340);
      grad.addColorStop(0, '#0f2933');
      grad.addColorStop(1, '#09201a');
      ctx.fillStyle = grad;
      ctx.fillRect(64, 56, 512, 288);
      ctx.strokeStyle = '#10b981';
      ctx.lineWidth = 2;
      ctx.strokeRect(64, 56, 512, 288);

      ctx.fillStyle = '#22d3ee';
      ctx.font = 'bold 24px monospace';
      ctx.fillText('CYBER LAB X // SAMPLE PNG', 96, 128);

      ctx.fillStyle = '#10b981';
      ctx.font = '16px monospace';
      ctx.fillText('Carrier Format: Lossless 24-bit RGB PNG', 96, 178);
      ctx.fillText('Resolution: 640 x 400 px (Opaque Alpha)', 96, 212);
      ctx.fillText('Purpose: Safe LSB Steganography Test Carrier', 96, 246);

      ctx.fillStyle = '#94a3b8';
      ctx.font = '14px monospace';
      ctx.fillText('LSB Capacity: ~95,992 bytes · Zero External Payload', 96, 296);
    } else {
      ctx.strokeStyle = '#22d3ee';
      ctx.lineWidth = 2;
      ctx.strokeRect(48, 48, 544, 304);

      // Nodes
      const nodes = [
        { x: 140, y: 200, label: 'INGEST', color: '#22d3ee' },
        { x: 320, y: 120, label: 'HASH', color: '#10b981' },
        { x: 320, y: 280, label: 'LSB RGB', color: '#10b981' },
        { x: 500, y: 200, label: 'VERIFY', color: '#22d3ee' },
      ];
      ctx.strokeStyle = '#1e3a4c';
      ctx.beginPath();
      ctx.moveTo(140, 200);
      ctx.lineTo(320, 120);
      ctx.lineTo(500, 200);
      ctx.moveTo(140, 200);
      ctx.lineTo(320, 280);
      ctx.lineTo(500, 200);
      ctx.stroke();

      for (const n of nodes) {
        ctx.fillStyle = '#0b1622';
        ctx.beginPath();
        ctx.arc(n.x, n.y, 42, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = n.color;
        ctx.stroke();
        ctx.fillStyle = '#e2e8f0';
        ctx.font = 'bold 13px monospace';
        ctx.textAlign = 'center';
        ctx.fillText(n.label, n.x, n.y + 5);
      }
      ctx.textAlign = 'left';
      ctx.fillStyle = '#94a3b8';
      ctx.font = '14px monospace';
      ctx.fillText('LOCAL PIXEL TELEMETRY SCHEMATIC · 640x400 PNG', 72, 86);
    }

    canvas.toBlob((blob) => {
      if (!blob) {
        reject(new Error('Could not generate sample PNG.'));
        return;
      }
      const filename = variant === 'badge' ? 'cyberlabx_carrier_badge.png' : 'cyberlabx_network_schematic.png';
      resolve(new File([blob], filename, { type: 'image/png' }));
    }, 'image/png');
  });
}

// Standard IEEE 802.3 CRC-32 for valid PNG chunk generation
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildPngChunk(type: string, data: Uint8Array): Uint8Array {
  const chunk = new Uint8Array(12 + data.length);
  const view = new DataView(chunk.buffer);
  view.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i++) {
    chunk[4 + i] = type.charCodeAt(i);
  }
  chunk.set(data, 8);
  const crcVal = crc32(chunk.slice(4, 8 + data.length));
  view.setUint32(8 + data.length, crcVal, false);
  return chunk;
}

export async function injectPngTextMetadata(
  file: File,
  keyword: string,
  textValue: string
): Promise<File> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const { signature } = inspectMagicBytes(bytes);
  if (signature !== 'PNG') {
    throw new Error('Metadata tEXt chunk injection requires a valid PNG binary file.');
  }

  const safeKey = keyword.replace(/[^\x20-\x7e]/g, '').slice(0, 40) || 'Comment';
  const safeVal = textValue.replace(/\0/g, '').slice(0, 500);
  if (!safeVal.trim()) {
    throw new Error('Please enter a non-empty metadata value.');
  }

  // PNG tEXt format: keyword (Latin1) + 0x00 + text
  const encoder = new TextEncoder();
  const keyBytes = encoder.encode(safeKey);
  const valBytes = encoder.encode(safeVal);
  const payload = new Uint8Array(keyBytes.length + 1 + valBytes.length);
  payload.set(keyBytes, 0);
  payload[keyBytes.length] = 0;
  payload.set(valBytes, keyBytes.length + 1);

  const newChunk = buildPngChunk('tEXt', payload);

  // Locate IEND chunk and insert right before it
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 8;
  let iendOffset = -1;
  while (offset + 12 <= bytes.length) {
    const len = view.getUint32(offset, false);
    const type = String.fromCharCode(bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7]);
    if (type === 'IEND') {
      iendOffset = offset;
      break;
    }
    offset += 12 + len;
  }

  if (iendOffset === -1) {
    throw new Error('Malformed PNG: IEND chunk not found.');
  }

  const out = new Uint8Array(bytes.length + newChunk.length);
  out.set(bytes.slice(0, iendOffset), 0);
  out.set(newChunk, iendOffset);
  out.set(bytes.slice(iendOffset), iendOffset + newChunk.length);

  const baseName = file.name.replace(/\.png$/i, '');
  return new File([out], `${baseName}_metadata.png`, { type: 'image/png' });
}

export async function stripPngMetadata(file: File): Promise<{ cleanedFile: File; removedChunks: string[] }> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const { signature } = inspectMagicBytes(bytes);
  if (signature !== 'PNG') {
    throw new Error('Metadata stripping works on PNG files.');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const keptParts: Uint8Array[] = [bytes.slice(0, 8)];
  const removedChunks: string[] = [];
  const removableTypes = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME']);

  let offset = 8;
  while (offset + 12 <= bytes.length) {
    const len = view.getUint32(offset, false);
    const type = String.fromCharCode(bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7]);
    const totalChunkLen = 12 + len;
    if (offset + totalChunkLen > bytes.length) break;

    if (removableTypes.has(type)) {
      removedChunks.push(type);
    } else {
      keptParts.push(bytes.slice(offset, offset + totalChunkLen));
    }

    offset += totalChunkLen;
    if (type === 'IEND') break;
  }

  const totalSize = keptParts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(totalSize);
  let cursor = 0;
  for (const part of keptParts) {
    out.set(part, cursor);
    cursor += part.length;
  }

  const baseName = file.name.replace(/\.png$/i, '');
  return {
    cleanedFile: new File([out], `${baseName}_sanitized.png`, { type: 'image/png' }),
    removedChunks,
  };
}

