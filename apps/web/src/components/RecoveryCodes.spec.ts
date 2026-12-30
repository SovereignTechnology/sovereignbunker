import { describe, it, expect, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import RecoveryCodes from './RecoveryCodes.vue';

const codes = ['AAAAA-BBBBB', 'CCCCC-DDDDD'];

function clipboard(writeText: (text: string) => Promise<void>) {
  vi.stubGlobal('navigator', { clipboard: { writeText } });
}

describe('RecoveryCodes', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows every code and goes on only when the user says they are saved', async () => {
    const w = mount(RecoveryCodes, { props: { codes } });
    expect(w.findAll('[data-testid="recovery-code"]').map((c) => c.text())).toEqual(codes);
    expect(w.emitted('saved')).toBeUndefined();
    await w.findAll('button')[1]!.trigger('click');
    expect(w.emitted('saved')).toHaveLength(1);
  });

  it('copies all codes, one per line', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    clipboard(writeText);
    const w = mount(RecoveryCodes, { props: { codes } });
    await w.findAll('button')[0]!.trigger('click');
    await flushPromises();
    expect(writeText).toHaveBeenCalledWith('AAAAA-BBBBB\nCCCCC-DDDDD');
    expect(w.get('[role="status"]').text()).toBe('Copied.');
  });

  it('says so when copying does not work, and keeps the codes on the page', async () => {
    clipboard(() => Promise.reject(new Error('denied')));
    const w = mount(RecoveryCodes, { props: { codes } });
    await w.findAll('button')[0]!.trigger('click');
    await flushPromises();
    expect(w.get('[role="status"]').text()).toContain('by hand');
    expect(w.findAll('[data-testid="recovery-code"]')).toHaveLength(2);
  });
});
