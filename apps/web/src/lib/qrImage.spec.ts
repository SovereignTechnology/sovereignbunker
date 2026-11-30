import { randomUUID } from 'node:crypto';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { create } from 'qrcode';
import { decodeQrPixels, nostrconnectFrom, readNostrconnectQr, type QrPixels } from './qrImage';

// The codes are drawn from `qrcode` (an encoder unrelated to the decoder) into plain pixel buffers,
// the way a screenshot holds them. The URI is shaped like a real client's, with made-up values.
const secret = randomUUID();
const URI =
  `nostrconnect://${'b'.repeat(64)}?relay=${encodeURIComponent('wss://relay.one.example')}` +
  `&relay=${encodeURIComponent('wss://relay.two.example/nostr')}&secret=${secret}` +
  `&perms=${encodeURIComponent('sign_event:1,sign_event:7,nip44_encrypt')}` +
  `&name=Example%20Client&url=${encodeURIComponent('https://client.example')}`;

const BLACK = [0, 0, 0] as const;
const WHITE = [255, 255, 255] as const;
type Colour = readonly [number, number, number];

function blank(width: number, height: number, colour: Colour = WHITE): QrPixels {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < data.length; i += 4) data.set([...colour, 255], i);
  return { width, height, data };
}

function fill(p: QrPixels, x: number, y: number, w: number, h: number, colour: Colour) {
  for (let row = y; row < y + h; row++) {
    for (let col = x; col < x + w; col++) p.data.set([...colour, 255], (row * p.width + col) * 4);
  }
}

/** A screenshot with some text-like clutter and the code off-centre in it. */
function screenshot(text: string, { styled = false, scale = 4 } = {}): QrPixels {
  const { modules } = create(text, { errorCorrectionLevel: 'H' });
  const side = modules.size * scale;
  const shot = blank(1600, 900);
  for (let line = 0; line < 12; line++) fill(shot, 60, 80 + line * 40, 300 + line * 17, 9, BLACK);
  const left = 900;
  const top = 180;
  const inFinder = (row: number, col: number) =>
    (row < 7 && (col < 7 || col >= modules.size - 7)) || (row >= modules.size - 7 && col < 7);
  for (let row = 0; row < modules.size; row++) {
    for (let col = 0; col < modules.size; col++) {
      if (!modules.get(row, col)) continue;
      if (!styled || inFinder(row, col)) {
        fill(shot, left + col * scale, top + row * scale, scale, scale, BLACK);
        continue;
      }
      // Round dots, as styled codes draw their data modules.
      const centre = (scale - 1) / 2;
      for (let y = 0; y < scale; y++) {
        for (let x = 0; x < scale; x++) {
          if (Math.hypot(x - centre, y - centre) <= scale / 2) {
            fill(shot, left + col * scale + x, top + row * scale + y, 1, 1, BLACK);
          }
        }
      }
    }
  }
  if (styled) {
    // A logo over the middle.
    const logo = Math.round(side * 0.18);
    const at = Math.round((side - logo) / 2);
    fill(shot, left + at, top + at, logo, logo, [120, 40, 200]);
  }
  return shot;
}

function inverted(p: QrPixels): QrPixels {
  const data = p.data.map((v, i) => (i % 4 === 3 ? v : 255 - v));
  return { ...p, data };
}

describe('decodeQrPixels', () => {
  it('reads a code that sits somewhere in a larger screenshot', async () => {
    expect(await decodeQrPixels(screenshot(URI))).toBe(URI);
  });

  it('reads a dark-theme code (light on dark)', async () => {
    expect(await decodeQrPixels(inverted(screenshot(URI)))).toBe(URI);
  });

  it('reads a styled code with round dots and a logo', async () => {
    expect(await decodeQrPixels(screenshot(URI, { styled: true, scale: 6 }))).toBe(URI);
  });

  it('gives null for an image without a code', async () => {
    expect(await decodeQrPixels(blank(800, 600))).toBeNull();
  });
});

describe('nostrconnectFrom', () => {
  it('takes only a nostrconnect:// text, trimmed', () => {
    expect(nostrconnectFrom(`  ${URI}\n`)).toBe(URI);
    expect(nostrconnectFrom('an unrelated QR payload')).toBeNull();
    expect(nostrconnectFrom('bunker://example')).toBeNull();
    expect(nostrconnectFrom('https://client.example/?u=nostrconnect://x')).toBeNull();
  });
});

// jsdom has neither createImageBitmap nor a 2D canvas, so both are stood in for here. The real ones
// are covered by the Playwright test.
describe('readNostrconnectQr', () => {
  const close = vi.fn();
  let drawn: { width: number; height: number } | undefined;

  function stubImage(shot: QrPixels, size = { width: shot.width, height: shot.height }) {
    vi.stubGlobal('createImageBitmap', vi.fn().mockResolvedValue({ ...size, close }));
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(function (
      this: HTMLCanvasElement,
    ) {
      drawn = { width: this.width, height: this.height };
      return {
        fillRect: vi.fn(),
        drawImage: vi.fn(),
        getImageData: () => shot,
      } as unknown as CanvasRenderingContext2D;
    } as never);
  }

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    close.mockReset();
    drawn = undefined;
  });

  const image = () => new Blob(['x'], { type: 'image/png' });

  it('returns the URI and releases the bitmap', async () => {
    stubImage(screenshot(URI));
    expect(await readNostrconnectQr(image())).toEqual({ uri: URI });
    expect(drawn).toEqual({ width: 1600, height: 900 });
    expect(close).toHaveBeenCalled();
  });

  it('never hands on a code that holds something else', async () => {
    stubImage(screenshot('an unrelated QR payload'));
    expect(await readNostrconnectQr(image())).toEqual({ failure: 'not-nostrconnect' });
  });

  it('says when there is no code', async () => {
    stubImage(blank(400, 300));
    expect(await readNostrconnectQr(image())).toEqual({ failure: 'no-code' });
  });

  it('says when the image cannot be read', async () => {
    vi.stubGlobal('createImageBitmap', vi.fn().mockRejectedValue(new Error('not an image')));
    expect(await readNostrconnectQr(image())).toEqual({ failure: 'unreadable' });
  });

  it.each([
    { width: 8000, height: 6000 },
    { width: 8192, height: 1024 },
    { width: 1024, height: 8192 },
  ])('scales a $width by $height image down before reading it', async ({ width, height }) => {
    stubImage(blank(40, 30), { width, height });
    await readNostrconnectQr(image());
    expect(drawn!.width).toBeLessThanOrEqual(4096);
    expect(drawn!.height).toBeLessThanOrEqual(4096);
    expect(drawn!.width / drawn!.height).toBeCloseTo(width / height, 2);
  });
});
