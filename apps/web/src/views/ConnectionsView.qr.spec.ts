import { randomUUID } from 'node:crypto';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises, enableAutoUnmount, type VueWrapper } from '@vue/test-utils';
import { DEFAULT_CONNECTION_PERMISSIONS } from '@bunker46/shared-types';
import type * as QrImage from '@/lib/qrImage';

type QrResult = QrImage.QrResult;

const apiGet = vi.fn();
const apiPost = vi.fn();
const readQr = vi.fn<(image: Blob) => Promise<QrResult>>();
vi.mock('@/lib/api', () => ({
  api: { get: (...a: unknown[]) => apiGet(...a), post: (...a: unknown[]) => apiPost(...a) },
}));
vi.mock('vue-router', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useRoute: () => ({ query: {}, path: '/connections' }),
}));
vi.mock('@/composables/useActivityStream', () => ({ useActivityStream: () => undefined }));
// Reading the image is tested in lib/qrImage.spec.ts; here it is only what comes out of it.
vi.mock('@/lib/qrImage', async (importOriginal) => ({
  ...(await importOriginal<typeof QrImage>()),
  readNostrconnectQr: (image: Blob) => readQr(image),
}));

import ConnectionsView from './ConnectionsView.vue';
import { $approvalsCanAsk } from '@/stores/approvals';

enableAutoUnmount(afterEach);

const secret = randomUUID();
const uri = (name: string, perms?: string) =>
  `nostrconnect://${'b'.repeat(64)}?relay=${encodeURIComponent('wss://relay.example.com')}` +
  `&secret=${secret}&name=${name}` +
  (perms === undefined ? '' : `&perms=${encodeURIComponent(perms)}`);
const FIRST = uri('First', 'sign_event:1,sign_event,nip44_decrypt');
const SECOND = uri('Second');
const defaults = DEFAULT_CONNECTION_PERMISSIONS.map((p) => `${p.method}:${p.kind}`);

const png = () => new File(['x'], 'shot.png', { type: 'image/png' });

/** What the browser fires on Ctrl+V; jsdom has no ClipboardEvent. */
function paste({ text = '', image }: { text?: string; image?: File }, target: Node = document) {
  const event = new Event('paste', { bubbles: true, cancelable: true });
  Object.defineProperty(event, 'clipboardData', {
    value: {
      getData: (type: string) => (type === 'text/plain' ? text : ''),
      items: image ? [{ kind: 'file', type: image.type, getAsFile: () => image }] : [],
    },
  });
  target.dispatchEvent(event);
  return event;
}

function deferred<T = QrResult>() {
  let resolve!: (result: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}

const button = (w: VueWrapper, text: string) =>
  w.findAll('button').find((b) => b.text().includes(text));
const field = (w: VueWrapper, placeholder: string) =>
  w.get(`input[placeholder="${placeholder}"]`).element as HTMLInputElement;
const uriValue = (w: VueWrapper) => field(w, 'nostrconnect://...').value;
const nameValue = (w: VueWrapper) => field(w, 'e.g. My App').value;
const chips = (w: VueWrapper) =>
  w.findAll('[data-testid="perm-chip"]').map((c) => c.text().replace('×', '').trim());

async function openImport() {
  const w = mount(ConnectionsView, {
    global: { stubs: { PubkeyDisplay: true, RouterLink: true, 'router-link': true } },
  });
  await flushPromises();
  await button(w, 'Use Nostrconnect URI')!.trigger('click');
  return w;
}

async function pasteCode(result: QrResult) {
  readQr.mockResolvedValueOnce(result);
  const event = paste({ image: png() });
  await flushPromises();
  return event;
}

describe('ConnectionsView: a screenshot of a nostrconnect:// QR code', () => {
  beforeEach(() => {
    apiGet.mockReset();
    apiGet.mockImplementation(async () => []);
    apiPost.mockReset();
    readQr.mockReset();
    $approvalsCanAsk.set(true);
  });
  afterEach(() => {
    Reflect.deleteProperty(navigator, 'clipboard');
  });

  it('fills the form from a pasted image and creates nothing by itself', async () => {
    const w = await openImport();
    const event = await pasteCode({ uri: FIRST });
    expect(event.defaultPrevented).toBe(true);
    expect(uriValue(w)).toBe(FIRST);
    expect(nameValue(w)).toBe('First');
    expect(chips(w)).toEqual(['sign_event:1']);
    expect(w.get('[data-testid="uri-flagged"]').text()).toContain('nip44_decrypt');
    expect(apiPost).not.toHaveBeenCalled();
  });

  it('a second code leaves nothing of the first app behind', async () => {
    const w = await openImport();
    await pasteCode({ uri: FIRST });
    await pasteCode({ uri: SECOND });
    expect(uriValue(w)).toBe(SECOND);
    expect(nameValue(w)).toBe('Second');
    expect(chips(w)).toEqual(defaults);
    expect(w.find('[data-testid="uri-flagged"]').exists()).toBe(false);
  });

  it('the same code again fills the form again', async () => {
    const w = await openImport();
    await pasteCode({ uri: FIRST });
    await pasteCode({ uri: FIRST });
    expect(uriValue(w)).toBe(FIRST);
    expect(nameValue(w)).toBe('First');
    expect(chips(w)).toEqual(['sign_event:1']);
  });

  it('keeps a name the operator typed', async () => {
    const w = await openImport();
    await w.get('input[placeholder="e.g. My App"]').setValue('My phone');
    await pasteCode({ uri: FIRST });
    expect(nameValue(w)).toBe('My phone');
  });

  it('keeps the operator name when it matches a previous URI name', async () => {
    const w = await openImport();
    await pasteCode({ uri: FIRST });
    const name = w.get('input[placeholder="e.g. My App"]');
    await name.setValue('Edited');
    await name.setValue('First');
    await pasteCode({ uri: SECOND });
    expect(uriValue(w)).toBe(SECOND);
    expect(nameValue(w)).toBe('First');
  });

  it('a code it cannot use empties the earlier client and says why', async () => {
    const w = await openImport();
    await pasteCode({ uri: FIRST });
    await pasteCode({ failure: 'not-nostrconnect' });
    expect(uriValue(w)).toBe('');
    expect(nameValue(w)).toBe('');
    expect(w.get('[data-testid="qr-error"]').text()).toContain('not a nostrconnect://');
    expect(button(w, 'Create Connection')!.attributes('disabled')).toBeDefined();
  });

  it('only the newest image fills the form', async () => {
    const w = await openImport();
    const slow = deferred();
    readQr.mockReturnValueOnce(slow.promise);
    paste({ image: png() });
    await flushPromises();
    await pasteCode({ uri: SECOND });
    slow.resolve({ uri: FIRST });
    await flushPromises();
    expect(uriValue(w)).toBe(SECOND);
  });

  it('leaves a URI the operator typed while the image was being read', async () => {
    const w = await openImport();
    const slow = deferred();
    readQr.mockReturnValueOnce(slow.promise);
    paste({ image: png() });
    await flushPromises();
    await w.get('input[placeholder="nostrconnect://..."]').setValue(SECOND);
    slow.resolve({ uri: FIRST });
    await flushPromises();
    expect(uriValue(w)).toBe(SECOND);
  });

  it('a read that finishes after Cancel does not reach the next form', async () => {
    const w = await openImport();
    const slow = deferred();
    readQr.mockReturnValueOnce(slow.promise);
    paste({ image: png() });
    await flushPromises();
    await button(w, 'Cancel')!.trigger('click');
    await button(w, 'Use Nostrconnect URI')!.trigger('click');
    slow.resolve({ uri: FIRST });
    await flushPromises();
    expect(uriValue(w)).toBe('');
  });

  it('leaves text pastes alone', async () => {
    await openImport();
    expect(paste({ text: FIRST }).defaultPrevented).toBe(false);
    expect(paste({ text: FIRST, image: png() }).defaultPrevented).toBe(false);
    expect(paste({ text: 'just some words' }).defaultPrevented).toBe(false);
    expect(readQr).not.toHaveBeenCalled();
  });

  it('leaves text pasted into a field alone, even with a picture beside it', async () => {
    const w = mount(ConnectionsView, {
      attachTo: document.body,
      global: { stubs: { PubkeyDisplay: true, RouterLink: true, 'router-link': true } },
    });
    await flushPromises();
    await button(w, 'Use Nostrconnect URI')!.trigger('click');
    const name = field(w, 'e.g. My App');
    expect(paste({ text: 'Kitchen tablet', image: png() }, name).defaultPrevented).toBe(false);
    expect(readQr).not.toHaveBeenCalled();
    // A screenshot alone is read wherever the cursor is.
    readQr.mockResolvedValueOnce({ uri: SECOND });
    expect(paste({ image: png() }, name).defaultPrevented).toBe(true);
    await flushPromises();
    expect(uriValue(w)).toBe(SECOND);
  });

  it('reads a screenshot with incidental clipboard text outside a field', async () => {
    const w = await openImport();
    const image = png();
    readQr.mockResolvedValueOnce({ uri: SECOND });
    expect(paste({ text: 'Screenshot', image }).defaultPrevented).toBe(true);
    await flushPromises();
    expect(readQr).toHaveBeenCalledWith(image);
    expect(uriValue(w)).toBe(SECOND);
  });

  it('stops listening when the form closes', async () => {
    const w = await openImport();
    await button(w, 'Cancel')!.trigger('click');
    expect(paste({ image: png() }).defaultPrevented).toBe(false);
    expect(readQr).not.toHaveBeenCalled();
  });

  it('reads a chosen image file', async () => {
    const w = await openImport();
    readQr.mockResolvedValueOnce({ uri: SECOND });
    const input = w.get('[data-testid="qr-file"]');
    const file = png();
    Object.defineProperty(input.element, 'files', { value: [file], configurable: true });
    await input.trigger('change');
    await flushPromises();
    expect(readQr).toHaveBeenCalledWith(file);
    expect(uriValue(w)).toBe(SECOND);
  });

  it('has no paste button where the browser cannot read the clipboard', async () => {
    const w = await openImport();
    expect(button(w, 'Paste image')).toBeUndefined();
  });

  const clipboard = (read: () => Promise<unknown>) =>
    Object.defineProperty(navigator, 'clipboard', { value: { read }, configurable: true });

  it('reads the image on the clipboard with the paste button', async () => {
    const image = png();
    clipboard(async () => [{ types: ['image/png'], getType: async () => image }]);
    const w = await openImport();
    readQr.mockResolvedValueOnce({ uri: SECOND });
    await button(w, 'Paste image')!.trigger('click');
    await flushPromises();
    expect(readQr).toHaveBeenCalledWith(image);
    expect(uriValue(w)).toBe(SECOND);
  });

  it('finishes scanning an image when the paste button finds only text', async () => {
    clipboard(async () => [{ types: ['text/plain'] }]);
    const w = await openImport();
    const slow = deferred();
    readQr.mockReturnValueOnce(slow.promise);
    paste({ image: png() });
    await flushPromises();

    await button(w, 'Paste image')!.trigger('click');
    await flushPromises();
    expect(w.get('[role="status"]').text()).toContain('Reading the image');

    slow.resolve({ uri: FIRST });
    await flushPromises();
    expect(uriValue(w)).toBe(FIRST);
    expect(w.get('[data-testid="qr-error"]').text()).toContain('no image');
  });

  it.each(['read', 'getType'] as const)(
    'discards a stale clipboard result during %s',
    async (step) => {
      const pending = deferred<void>();
      const image = png();
      clipboard(async () => {
        if (step === 'read') await pending.promise;
        return [
          {
            types: ['image/png'],
            getType: async () => {
              if (step === 'getType') await pending.promise;
              return image;
            },
          },
        ];
      });
      const w = await openImport();
      await button(w, 'Paste image')!.trigger('click');
      await flushPromises();
      await pasteCode({ uri: SECOND });

      readQr.mockResolvedValueOnce({ uri: FIRST });
      pending.resolve();
      await flushPromises();
      expect(readQr).toHaveBeenCalledTimes(1);
      expect(uriValue(w)).toBe(SECOND);
    },
  );

  it('says so when the clipboard holds no image, or the browser refuses', async () => {
    const read = vi.fn<() => Promise<unknown>>();
    read.mockResolvedValueOnce([{ types: ['text/plain'] }]);
    read.mockRejectedValueOnce(new DOMException('denied', 'NotAllowedError'));
    clipboard(read);
    const w = await openImport();
    await button(w, 'Paste image')!.trigger('click');
    await flushPromises();
    expect(w.get('[data-testid="qr-error"]').text()).toContain('no image');
    await button(w, 'Paste image')!.trigger('click');
    await flushPromises();
    expect(w.get('[data-testid="qr-error"]').text()).toContain('Ctrl+V');
    expect(readQr).not.toHaveBeenCalled();
  });
});
