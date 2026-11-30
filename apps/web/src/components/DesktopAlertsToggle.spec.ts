import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';

const turnOn = vi.fn();
const turnOff = vi.fn();
vi.mock('@/stores/desktopAlerts', async () => {
  const { atom } = await import('nanostores');
  return {
    $alertsOn: atom(false),
    $alertsPermission: atom('default'),
    turnOnAlerts: () => turnOn(),
    turnOffAlerts: () => turnOff(),
  };
});

import DesktopAlertsToggle from './DesktopAlertsToggle.vue';
import * as alerts from '@/stores/desktopAlerts';

const set = (on: boolean, permission: string) => {
  (alerts.$alertsOn as unknown as { set: (v: boolean) => void }).set(on);
  (alerts.$alertsPermission as unknown as { set: (v: string) => void }).set(permission);
};

describe('DesktopAlertsToggle', () => {
  beforeEach(() => {
    turnOn.mockReset().mockResolvedValue('on');
    turnOff.mockReset();
    set(false, 'default');
  });

  it('is off by default, and turns on only from the click', async () => {
    const w = mount(DesktopAlertsToggle);
    expect(w.get('[data-testid="desktop-alerts-state"]').text()).toContain('off');
    expect(turnOn).not.toHaveBeenCalled();
    await w.get('[data-testid="desktop-alerts-on"]').trigger('click');
    expect(turnOn).toHaveBeenCalledTimes(1);
  });

  it('says when it is on, that the tab has to stay open and stays signed in, and turns off', async () => {
    set(true, 'granted');
    const w = mount(DesktopAlertsToggle);
    expect(w.text()).toContain('Desktop alerts are on');
    expect(w.text()).toContain('open in a tab');
    expect(w.text()).toContain('stays signed in');
    await w.get('[data-testid="desktop-alerts-off"]').trigger('click');
    expect(turnOff).toHaveBeenCalledTimes(1);
  });

  it('says how to unblock it, with no button that could not work', () => {
    set(false, 'denied');
    const w = mount(DesktopAlertsToggle);
    expect(w.get('[data-testid="desktop-alerts-blocked"]').text()).toContain('site settings');
    expect(w.find('button').exists()).toBe(false);
  });

  it('says when the browser cannot do it', () => {
    set(false, 'unsupported');
    const w = mount(DesktopAlertsToggle);
    expect(w.text()).toContain('cannot show desktop alerts');
    expect(w.find('button').exists()).toBe(false);
  });

  it.each([
    ['dismissed', 'Choose Allow'],
    ['failed', 'stay off'],
  ])('explains a %s attempt', async (result, text) => {
    turnOn.mockResolvedValue(result);
    const w = mount(DesktopAlertsToggle);
    await w.get('[data-testid="desktop-alerts-on"]').trigger('click');
    await flushPromises();
    expect(w.get('[role="alert"]').text()).toContain(text);
  });
});
