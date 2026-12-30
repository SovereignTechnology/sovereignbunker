import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';

const apiPost = vi.fn();
const push = vi.fn();
let query: Record<string, string> = {};
vi.mock('@/lib/api', () => ({
  api: { get: () => Promise.resolve({}), post: (...a: unknown[]) => apiPost(...a) },
}));
vi.mock('vue-router', () => ({ useRouter: () => ({ push }), useRoute: () => ({ query }) }));
vi.mock('@/stores/auth', () => ({
  useAuthStore: () => ({ setTokens: vi.fn(), setUser: vi.fn() }),
}));
vi.mock('@/stores/settings', () => ({ useSettingsStore: () => ({ load: vi.fn() }) }));

import TotpVerifyView from './TotpVerifyView.vue';

const recoveryButton = 'button[type="button"]';

describe('TotpVerifyView', () => {
  beforeEach(() => {
    query = {};
    push.mockReset();
    apiPost.mockReset().mockResolvedValue({ accessToken: 'at' });
  });

  it('sends a code from the authenticator to the TOTP check', async () => {
    const w = mount(TotpVerifyView);
    await w.get('input').setValue('123456');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(apiPost).toHaveBeenCalledWith('/auth/totp/verify', { code: '123456' });
    expect(push).toHaveBeenCalledWith('/dashboard');
  });

  it('sends a recovery code to its own check, then opens the security settings', async () => {
    const w = mount(TotpVerifyView);
    await w.get('input').setValue('12');
    await w.get(recoveryButton).trigger('click');
    expect((w.get('input').element as HTMLInputElement).value).toBe('');
    await w.get('input').setValue('AAAAA-BBBBB');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(apiPost).toHaveBeenCalledWith('/auth/totp/recovery', { code: 'AAAAA-BBBBB' });
    expect(push).toHaveBeenCalledWith('/settings/security');
  });

  it('still goes where the user was heading, an approval link say', async () => {
    query = { redirect: '/approvals/tok' };
    const w = mount(TotpVerifyView);
    await w.get(recoveryButton).trigger('click');
    await w.get('input').setValue('AAAAA-BBBBB');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(push).toHaveBeenCalledWith('/approvals/tok');
  });

  it('shows a refusal and stays', async () => {
    apiPost.mockRejectedValue(new Error('Invalid recovery code'));
    const w = mount(TotpVerifyView);
    await w.get(recoveryButton).trigger('click');
    await w.get('input').setValue('nope');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(w.text()).toContain('Invalid recovery code');
    expect(push).not.toHaveBeenCalled();
  });
});
