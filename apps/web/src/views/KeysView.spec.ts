import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils';

const apiGet = vi.fn();
const apiPost = vi.fn();
vi.mock('@/lib/api', () => ({
  api: { get: (...a: unknown[]) => apiGet(...a), post: (...a: unknown[]) => apiPost(...a) },
}));

import KeysView from './KeysView.vue';

const KEYS = ['key-1', 'key-2'].map((id) => ({
  id,
  publicKey: 'a'.repeat(64),
  label: id,
  createdAt: '2026-11-01T00:00:00Z',
}));

async function mountView(status: { enabled: boolean; needsCode: boolean } | Error) {
  apiGet.mockImplementation(async (path: string) => {
    if (path !== '/key-export') return KEYS;
    if (status instanceof Error) throw status;
    return status;
  });
  const w = mount(KeysView, { global: { stubs: { PubkeyDisplay: true, AlertDialog: true } } });
  await flushPromises();
  return w;
}

const exportButtons = (w: VueWrapper) =>
  w.findAll('button').filter((b) => b.text().trim() === 'Export');
const submit = (w: VueWrapper) => w.get('[data-testid="export"]');
const disabled = (w: VueWrapper) => submit(w).attributes('disabled') !== undefined;
const type = (w: VueWrapper, id: string, value: string) =>
  w.get(`[data-testid="${id}"]`).setValue(value);
const pick = (w: VueWrapper, format: string) => w.get(`input[value="${format}"]`).setValue();

describe('KeysView: taking a key out', () => {
  beforeEach(() => {
    apiGet.mockReset();
    apiPost.mockReset();
  });

  it('offers nothing when the server does not allow it, or did not say', async () => {
    for (const status of [{ enabled: false, needsCode: true }, new Error('404')]) {
      const w = await mountView(status);
      expect(w.text()).toContain('key-1');
      expect(exportButtons(w)).toHaveLength(0);
    }
  });

  it('says that a key never leaves the server only where that is so', async () => {
    for (const enabled of [false, true]) {
      const w = await mountView({ enabled, needsCode: false });
      await w
        .findAll('button')
        .find((b) => b.text().trim() === 'Import Key')!
        .trigger('click');
      expect(w.text()).toContain('encrypted at rest');
      expect(w.text().includes('never leaves the server')).toBe(!enabled);
    }
  });

  it('exports encrypted by default, once everything it needs is there', async () => {
    const w = await mountView({ enabled: true, needsCode: true });
    await exportButtons(w)[1]!.trigger('click');
    expect(disabled(w)).toBe(true);
    await type(w, 'login-password', 'login pw');
    await type(w, 'code', '123456');
    await type(w, 'file-password', 'elevenchars');
    expect(disabled(w)).toBe(true);
    await type(w, 'file-password', 'twelve chars');
    expect(disabled(w)).toBe(false);

    apiPost.mockResolvedValue({ format: 'ncryptsec', key: 'the-encrypted-key' });
    await submit(w).trigger('click');
    await flushPromises();
    expect(apiPost).toHaveBeenCalledTimes(1);
    expect(apiPost).toHaveBeenCalledWith('/key-export/key-2', {
      format: 'ncryptsec',
      password: 'login pw',
      code: '123456',
      filePassword: 'twelve chars',
    });
    expect(w.get('[data-testid="exported-key"]').text()).toBe('the-encrypted-key');
    // Browsers write what is in form fields to disk, to restore a tab that was closed.
    for (const field of w.findAll('input, textarea')) {
      expect((field.element as HTMLInputElement).value).not.toContain('the-encrypted-key');
    }
  });

  it('does not send the login password as the password of the backup', async () => {
    const w = await mountView({ enabled: true, needsCode: false });
    await exportButtons(w)[0]!.trigger('click');
    await type(w, 'login-password', 'one and the same');
    await type(w, 'file-password', 'one and the same');
    expect(w.find('[data-testid="same-password"]').exists()).toBe(true);
    expect(disabled(w)).toBe(true);
  });

  it('shows the raw key only after it was picked and confirmed', async () => {
    const w = await mountView({ enabled: true, needsCode: false });
    await exportButtons(w)[0]!.trigger('click');
    expect(w.find('[data-testid="code"]').exists()).toBe(false);
    await type(w, 'login-password', 'login pw');
    await pick(w, 'nsec');
    expect(disabled(w)).toBe(true);
    await submit(w).trigger('click');
    expect(apiPost).not.toHaveBeenCalled();

    await w.get('[data-testid="confirm-raw"]').setValue(true);
    apiPost.mockResolvedValue({ format: 'nsec', key: 'the-raw-key' });
    await submit(w).trigger('click');
    await flushPromises();
    expect(apiPost).toHaveBeenCalledWith('/key-export/key-1', {
      format: 'nsec',
      password: 'login pw',
      confirmRaw: true,
    });
  });

  it('asks for the password and the code again after a refusal, and says why', async () => {
    const w = await mountView({ enabled: true, needsCode: true });
    await exportButtons(w)[0]!.trigger('click');
    await type(w, 'login-password', 'wrong');
    await type(w, 'code', '123456');
    await type(w, 'file-password', 'twelve chars');
    apiPost.mockRejectedValue(new Error('Password or code is wrong'));
    await submit(w).trigger('click');
    await flushPromises();
    expect(w.get('[role="alert"]').text()).toBe('Password or code is wrong');
    for (const id of ['login-password', 'code']) {
      expect((w.get(`[data-testid="${id}"]`).element as HTMLInputElement).value).toBe('');
    }
    expect(disabled(w)).toBe(true);
  });

  it('takes the key off the page when it is closed, and opens empty for the next', async () => {
    const w = await mountView({ enabled: true, needsCode: false });
    await exportButtons(w)[0]!.trigger('click');
    await type(w, 'login-password', 'login pw');
    await type(w, 'file-password', 'twelve chars');
    apiPost.mockResolvedValue({ format: 'ncryptsec', key: 'the-encrypted-key' });
    await submit(w).trigger('click');
    await flushPromises();
    await w
      .findAll('button')
      .find((b) => b.text().trim() === 'Close')!
      .trigger('click');
    expect(w.find('[data-testid="key-export"]').exists()).toBe(false);

    await exportButtons(w)[0]!.trigger('click');
    expect(w.find('[data-testid="exported-key"]').exists()).toBe(false);
    expect((w.get('[data-testid="file-password"]').element as HTMLInputElement).value).toBe('');
  });
});
