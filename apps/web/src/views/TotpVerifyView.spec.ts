import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';

const apiGet = vi.fn();
const apiPost = vi.fn();
const push = vi.fn();
let query: Record<string, string> = {};
vi.mock('@/lib/api', () => ({
  api: { get: () => apiGet(), post: (...a: unknown[]) => apiPost(...a) },
}));
vi.mock('vue-router', () => ({ useRouter: () => ({ push }), useRoute: () => ({ query }) }));
vi.mock('@/stores/settings', () => ({ useSettingsStore: () => ({ load: vi.fn() }) }));

import TotpVerifyView from './TotpVerifyView.vue';
import { useAuthStore } from '@/stores/auth';

const mountView = () => mount(TotpVerifyView, { global: { stubs: { RouterLink: true } } });
const recoveryButton = 'button[type="button"]';

describe('TotpVerifyView', () => {
  beforeEach(() => {
    query = {};
    push.mockReset();
    apiGet.mockReset().mockResolvedValue({});
    useAuthStore().setRequiresTotp('partial');
    apiPost.mockReset().mockResolvedValue({ accessToken: 'at' });
  });

  it('sends a code from the authenticator to the TOTP check', async () => {
    const w = mountView();
    await w.get('input').setValue('123456');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(apiPost).toHaveBeenCalledWith('/auth/totp/verify', { code: '123456' });
    expect(push).toHaveBeenCalledWith('/dashboard');
  });

  it('sends a recovery code to its own check, then opens the security settings', async () => {
    const w = mountView();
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
    const w = mountView();
    await w.get(recoveryButton).trigger('click');
    await w.get('input').setValue('AAAAA-BBBBB');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(push).toHaveBeenCalledWith('/approvals/tok');
  });

  it('does not use up a second code when only the page after it failed to load', async () => {
    apiGet.mockRejectedValueOnce(new Error('Bad Gateway'));
    const w = mountView();
    await w.get(recoveryButton).trigger('click');
    await w.get('input').setValue('AAAAA-BBBBB');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(w.text()).toContain('Your code was accepted');
    expect(push).not.toHaveBeenCalled();
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(apiPost).toHaveBeenCalledTimes(1);
    expect(push).toHaveBeenCalledWith('/settings/security');
  });

  it('says that the sign-in timed out, and that the code is still good', async () => {
    apiPost.mockRejectedValue(new Error('Unauthorized'));
    const w = mountView();
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(w.text()).toContain('Your sign-in timed out');
    expect(w.text()).toContain('was not used');
  });

  it('shows a refusal and stays', async () => {
    apiPost.mockRejectedValue(new Error('Invalid recovery code'));
    const w = mountView();
    await w.get(recoveryButton).trigger('click');
    await w.get('input').setValue('nope');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(w.text()).toContain('Invalid recovery code');
    expect(push).not.toHaveBeenCalled();
  });
});
