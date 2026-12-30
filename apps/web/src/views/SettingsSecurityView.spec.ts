import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';

const apiGet = vi.fn();
const apiPost = vi.fn();
const push = vi.fn();
let mayLeave: () => boolean = () => true;
vi.mock('@/lib/api', () => ({
  api: { get: (...a: unknown[]) => apiGet(...a), post: (...a: unknown[]) => apiPost(...a) },
}));
vi.mock('vue-router', () => ({
  useRouter: () => ({ push }),
  onBeforeRouteLeave: (guard: () => boolean) => (mayLeave = guard),
}));

import SettingsSecurityView from './SettingsSecurityView.vue';
import { useAuthStore } from '@/stores/auth';

const auth = useAuthStore();
const codes = ['AAAAA-BBBBB', 'CCCCC-DDDDD'];

async function mountView(totpEnabled: boolean) {
  auth.setTokens('at');
  auth.setUser({ id: 'u', username: 'alice', totpEnabled, passkeysCount: 0, createdAt: '' });
  const w = mount(SettingsSecurityView);
  await flushPromises();
  const click = async (label: string) => {
    await w
      .findAll('button')
      .find((b) => b.text() === label)!
      .trigger('click');
    await flushPromises();
  };
  return { w, click };
}

const unload = () => {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
};

describe('SettingsSecurityView: recovery codes', () => {
  beforeEach(() => {
    push.mockReset();
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === '/auth/totp/recovery-codes') return Promise.resolve({ left: 2 });
      return Promise.resolve([]);
    });
    apiPost.mockReset();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}')));
    vi.stubGlobal('confirm', vi.fn().mockReturnValue(false));
  });

  it('keeps the codes on the page after turning TOTP on ended the session', async () => {
    const { w, click } = await mountView(false);
    apiPost.mockResolvedValueOnce({ secret: 'S', qrCodeDataUrl: 'data:,', otpauthUrl: '' });
    await click('Set Up TOTP');
    apiPost.mockResolvedValueOnce({ success: true, requireReauth: true, recoveryCodes: codes });
    await click('Verify');

    // Signed out at once, so that nothing in the background finds the ended session and navigates.
    expect(auth.isAuthenticated).toBe(false);
    expect(push).not.toHaveBeenCalled();
    expect(w.findAll('[data-testid="recovery-code"]').map((c) => c.text())).toEqual(codes);
    expect(w.text()).not.toContain('Disabled');

    await click('I have saved them');
    expect(push).toHaveBeenCalledWith({ path: '/login', query: { totpEnabled: '1' } });
    expect(mayLeave()).toBe(true);
    w.unmount();
  });

  it('shows new codes, asks before leaving them unsaved, then counts again', async () => {
    const { w, click } = await mountView(true);
    expect(w.get('[data-testid="recovery-codes-left"]').text()).toContain('left: 2');
    expect(mayLeave()).toBe(true);
    expect(unload()).toBe(false);

    apiPost.mockResolvedValueOnce({ recoveryCodes: codes });
    await click('New recovery codes');
    expect(w.findAll('[data-testid="recovery-code"]')).toHaveLength(2);
    expect(mayLeave()).toBe(false);
    expect(unload()).toBe(true);

    await click('I have saved them');
    expect(w.text()).not.toContain(codes[0]);
    expect(w.find('[data-testid="recovery-codes-left"]').exists()).toBe(true);
    expect(push).not.toHaveBeenCalled();
    expect(unload()).toBe(false);
    w.unmount();
  });
});
