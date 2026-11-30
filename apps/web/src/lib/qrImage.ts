/**
 * Reading a nostrconnect:// QR code out of a pasted or chosen image, for the connection form.
 * Everything happens in the browser: the image is never uploaded, stored or shown. A QR code can hold
 * anything (a screenshot of an nsec included), so only a nostrconnect:// text is ever handed on.
 */

export interface QrPixels {
  width: number;
  height: number;
  /** RGBA, four bytes per pixel. */
  data: Uint8ClampedArray;
}

export type QrFailure = 'unreadable' | 'no-code' | 'not-nostrconnect';
export type QrResult = { uri: string } | { failure: QrFailure };

/** Above this an image is scaled down first (the largest canvas iOS Safari will make). */
const MAX_DIMENSION = 4096;
const MAX_PIXELS = MAX_DIMENSION * MAX_DIMENSION;
/** How long the decoder may keep retrying a hard image. A readable code returns well before. */
const DECODE_TIME_LIMIT_MS = 2000;

/** The text of the first QR code in the pixels, or null when none can be read. */
export async function decodeQrPixels(pixels: QrPixels): Promise<string | null> {
  const { default: decodeQR } = await import('qr/decode.js');
  try {
    // A screenshot is decoded once, not 60 times a second like a camera frame: try everything.
    return decodeQR(pixels, { format: 'RGBA', effort: Infinity, timeLimit: DECODE_TIME_LIMIT_MS });
  } catch {
    return null;
  }
}

export function nostrconnectFrom(text: string): string | null {
  const uri = text.trim();
  return uri.startsWith('nostrconnect://') ? uri : null;
}

async function imagePixels(image: Blob): Promise<QrPixels> {
  const bitmap = await createImageBitmap(image);
  const canvas = document.createElement('canvas');
  try {
    const scale = Math.min(
      1,
      Math.sqrt(MAX_PIXELS / (bitmap.width * bitmap.height)),
      MAX_DIMENSION / bitmap.width,
      MAX_DIMENSION / bitmap.height,
    );
    const width = Math.max(1, Math.floor(bitmap.width * scale));
    const height = Math.max(1, Math.floor(bitmap.height * scale));
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    if (!context) throw new Error('no 2d canvas');
    // Transparent pixels read as black, which would swallow a black code on a transparent ground.
    context.fillStyle = '#ffffff';
    context.fillRect(0, 0, width, height);
    context.drawImage(bitmap, 0, 0, width, height);
    return context.getImageData(0, 0, width, height);
  } finally {
    bitmap.close();
    // Give the backing store up now rather than at the next garbage collection.
    canvas.width = 0;
    canvas.height = 0;
  }
}

export async function readNostrconnectQr(image: Blob): Promise<QrResult> {
  let text: string | null;
  try {
    text = await decodeQrPixels(await imagePixels(image));
  } catch {
    return { failure: 'unreadable' };
  }
  if (text === null) return { failure: 'no-code' };
  const uri = nostrconnectFrom(text);
  return uri ? { uri } : { failure: 'not-nostrconnect' };
}
