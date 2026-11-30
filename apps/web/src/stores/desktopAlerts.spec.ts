import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type { PendingApprovalDto } from '@bunker46/shared-types';

const apiGet = vi.fn();
vi.mock('@/lib/api', () => ({ api: { get: (...a: unknown[]) => apiGet(...a) } }));
vi.mock('@/composables/useActivityStream', () => ({
  connectActivityStream: () => () => undefined,
}));

const renewIfDue = vi.fn();
vi.mock('./auth', () => ({ useAuthStore: () => ({ renewIfDue }) }));

import { $approvals } from './approvals';
import {
  $alertsOn,
  $alertsPermission,
  $alertsWanted,
  startDesktopAlerts,
  stopDesktopAlerts,
  turnOffAlerts,
  turnOnAlerts,
} from './desktopAlerts';

const STORAGE_KEY = 'bunker46-desktop-alerts';

class FakeNotification {
  static permission: NotificationPermission = 'granted';
  static answer: NotificationPermission = 'granted';
  static refuse = false;
  static all: FakeNotification[] = [];
  static requestPermission = vi.fn(async () => {
    FakeNotification.permission = FakeNotification.answer;
    return FakeNotification.permission;
  });
  onclick: ((e: { preventDefault: () => void }) => void) | null = null;
  onclose: (() => void) | null = null;
  closed = false;
  constructor(
    public title: string,
    public options: NotificationOptions,
  ) {
    if (FakeNotification.refuse) throw new TypeError('Illegal constructor');
    FakeNotification.all.push(this);
  }
  close() {
    this.closed = true;
    this.onclose?.();
  }
  click() {
    this.onclick?.({ preventDefault: () => undefined });
  }
}
const shown = () => FakeNotification.all;
const open = () => FakeNotification.all.filter((n) => !n.closed);
const last = () => {
  const n = FakeNotification.all.at(-1);
  if (!n) throw new Error('no alert was shown');
  return n;
};

const item = (token: string, over: Partial<PendingApprovalDto> = {}): PendingApprovalDto => ({
  token,
  connectionId: 'c1',
  connectionName: 'BIES',
  clientPubkey: 'a'.repeat(64),
  method: 'sign_event',
  kind: 27235,
  preview: { content: 'PRIVATE CONTENT' },
  createdAt: '2026-11-30T12:00:00.000Z',
  expiresAt: '2026-11-30T12:01:40.000Z',
  ...over,
});

const hooks = { open: vi.fn(), looking: vi.fn(() => false), signedOut: vi.fn() };

function startOn() {
  localStorage.setItem(STORAGE_KEY, '1');
  startDesktopAlerts(hooks);
}

describe('desktop alerts', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('Notification', FakeNotification);
    vi.spyOn(window, 'focus').mockImplementation(() => undefined);
    FakeNotification.permission = 'granted';
    FakeNotification.answer = 'granted';
    FakeNotification.refuse = false;
    FakeNotification.all = [];
    FakeNotification.requestPermission.mockClear();
    localStorage.clear();
    $alertsWanted.set(false);
    $alertsPermission.set('granted');
    $approvals.set([]);
    hooks.open.mockReset();
    hooks.looking.mockReset().mockReturnValue(false);
    hooks.signedOut.mockReset();
    renewIfDue.mockReset().mockResolvedValue('not-due');
    apiGet.mockReset().mockResolvedValue({ approvals: [], canAsk: true });
  });
  afterEach(() => {
    stopDesktopAlerts();
    $approvals.set([]);
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  describe('turning it on and off', () => {
    it('is off until turned on, and shows nothing while off', () => {
      startDesktopAlerts(hooks);
      $approvals.set([item('a')]);
      expect($alertsOn.get()).toBe(false);
      expect(shown()).toHaveLength(0);
    });

    it('asks for permission, proves it with an alert, and remembers the choice', async () => {
      FakeNotification.permission = 'default';
      await expect(turnOnAlerts()).resolves.toBe('on');
      expect(FakeNotification.requestPermission).toHaveBeenCalledTimes(1);
      expect(last().title).toBe('Desktop alerts are on');
      expect(localStorage.getItem(STORAGE_KEY)).toBe('1');
      expect($alertsOn.get()).toBe(true);
    });

    it('does not ask again when the browser already allows it', async () => {
      await expect(turnOnAlerts()).resolves.toBe('on');
      expect(FakeNotification.requestPermission).not.toHaveBeenCalled();
    });

    it.each([
      ['denied', 'blocked'],
      ['default', 'dismissed'],
    ] as const)('stays off when the answer is %s', async (answer, result) => {
      FakeNotification.permission = 'default';
      FakeNotification.answer = answer;
      await expect(turnOnAlerts()).resolves.toBe(result);
      expect($alertsOn.get()).toBe(false);
      expect($alertsPermission.get()).toBe(answer);
      expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
      expect(shown()).toHaveLength(0);
    });

    it('stays off when the browser throws on showing one (phones)', async () => {
      FakeNotification.refuse = true;
      await expect(turnOnAlerts()).resolves.toBe('failed');
      expect($alertsOn.get()).toBe(false);
      expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
    });

    it('stays off in a browser without alerts', async () => {
      vi.stubGlobal('Notification', undefined);
      await expect(turnOnAlerts()).resolves.toBe('failed');
      expect($alertsPermission.get()).toBe('unsupported');
      expect($alertsOn.get()).toBe(false);
    });

    it('alerts about what already waits when turned on, and closes it when turned off', async () => {
      startDesktopAlerts(hooks);
      $approvals.set([item('a')]);
      await turnOnAlerts();
      expect(last().title).toBe('A request is waiting for you');
      const alert = last();
      turnOffAlerts();
      expect(alert.closed).toBe(true);
      expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
      $approvals.set([item('a'), item('b')]);
      expect(open().filter((n) => n.title.includes('waiting'))).toHaveLength(0);
    });

    it('follows a choice made in another tab', () => {
      startDesktopAlerts(hooks);
      $approvals.set([item('a')]);
      expect(shown()).toHaveLength(0);
      localStorage.setItem(STORAGE_KEY, '1');
      window.dispatchEvent(new StorageEvent('storage', { key: STORAGE_KEY }));
      expect(shown()).toHaveLength(1);
      localStorage.clear();
      window.dispatchEvent(new StorageEvent('storage', { key: null }));
      expect(open()).toHaveLength(0);
    });

    it('still works in the tab when storage is blocked', async () => {
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new Error('blocked');
      });
      startDesktopAlerts(hooks);
      await expect(turnOnAlerts()).resolves.toBe('on');
      $approvals.set([item('a')]);
      expect(last().title).toBe('A request is waiting for you');
    });
  });

  describe('what it shows', () => {
    it('says who asks and for what, and nothing of the content', () => {
      startOn();
      $approvals.set([item('a')]);
      expect(shown()).toHaveLength(1);
      expect(last().title).toBe('A request is waiting for you');
      expect(last().options.body).toBe('BIES: Sign in to a website (HTTP auth)');
      expect(last().options.requireInteraction).toBe(true);
      expect(JSON.stringify(last().options)).not.toContain('PRIVATE');
    });

    it('shows an app name as one short line of visible characters', () => {
      startOn();
      $approvals.set([item('a', { connectionName: `  Evil\n‮app\u0007${'x'.repeat(200)}` })]);
      const name = last().options.body?.split(':')[0] ?? '';
      expect(name).toBe(`Evil app ${'x'.repeat(51)}…`);
    });

    it('has a name for an app that has none', () => {
      startOn();
      $approvals.set([item('a', { connectionName: '​ \n' })]);
      expect(last().options.body).toMatch(/^An app: /);
    });

    it('alerts once per request, however often the list is refreshed', () => {
      startOn();
      $approvals.set([item('a')]);
      $approvals.set([item('a')]);
      $approvals.set([item('a')]);
      expect(shown()).toHaveLength(1);
    });

    it('keeps one alert for several requests, and alerts again for a new one', () => {
      startOn();
      $approvals.set([item('a')]);
      $approvals.set([item('a'), item('b', { connectionName: 'Other', kind: 1 })]);
      expect(shown()).toHaveLength(2);
      expect(open()).toHaveLength(1);
      expect(last().title).toBe('2 requests are waiting for you');
      expect(last().options.body).toBe('Newest: Other: Publish a note');
      expect(last().options.silent).toBeUndefined();
    });

    it('corrects the count without a sound when one of several ends', () => {
      startOn();
      $approvals.set([item('a'), item('b')]);
      $approvals.set([item('a')]);
      expect(last().title).toBe('A request is waiting for you');
      expect(last().options.silent).toBe(true);
    });

    it('does not bring back an alert the operator closed', () => {
      startOn();
      $approvals.set([item('a'), item('b')]);
      last().close();
      $approvals.set([item('a')]);
      expect(shown()).toHaveLength(1);
    });

    it('closes the alert when nothing waits any more', () => {
      startOn();
      $approvals.set([item('a')]);
      $approvals.set([]);
      expect(open()).toHaveLength(0);
    });

    it('stays quiet while the operator is on the Approvals page', () => {
      startOn();
      hooks.looking.mockReturnValue(true);
      $approvals.set([item('a')]);
      expect(shown()).toHaveLength(0);
      // Seen there: leaving the page does not alert about it.
      hooks.looking.mockReturnValue(false);
      $approvals.set([item('a')]);
      expect(shown()).toHaveLength(0);
      $approvals.set([item('a'), item('b')]);
      expect(shown()).toHaveLength(1);
    });

    it('closes the alert when the operator comes back to the Approvals page', () => {
      startOn();
      $approvals.set([item('a')]);
      hooks.looking.mockReturnValue(true);
      window.dispatchEvent(new Event('focus'));
      expect(open()).toHaveLength(0);
    });

    it('stops when the permission is taken away in the browser settings', () => {
      startOn();
      FakeNotification.permission = 'denied';
      window.dispatchEvent(new Event('focus'));
      expect($alertsOn.get()).toBe(false);
      $approvals.set([item('a')]);
      expect(shown()).toHaveLength(0);
    });
  });

  describe('clicking it', () => {
    it('goes to the request when it is the only one, and answers nothing by itself', () => {
      startOn();
      $approvals.set([item('tok/../en')]);
      const alert = last();
      alert.click();
      expect(window.focus).toHaveBeenCalled();
      expect(hooks.open).toHaveBeenCalledWith('/approvals/tok%2F..%2Fen');
      expect(alert.closed).toBe(true);
    });

    it('goes to the list when several wait', () => {
      startOn();
      $approvals.set([item('a'), item('b')]);
      last().click();
      expect(hooks.open).toHaveBeenCalledWith('/approvals');
    });
  });

  describe('signing out', () => {
    it('closes the alert, forgets what was seen and stops', () => {
      startOn();
      $approvals.set([item('a')]);
      const alert = last();
      stopDesktopAlerts();
      expect(alert.closed).toBe(true);
      $approvals.set([item('a'), item('b')]);
      expect(shown()).toHaveLength(1);
      vi.advanceTimersByTime(120_000);
      expect(renewIfDue).not.toHaveBeenCalled();
    });

    it('starting twice changes nothing', () => {
      startOn();
      startDesktopAlerts({ ...hooks });
      $approvals.set([item('a')]);
      expect(shown()).toHaveLength(1);
    });
  });

  describe('keeping the tab signed in', () => {
    it('renews only while alerts are on', async () => {
      startDesktopAlerts(hooks);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(renewIfDue).not.toHaveBeenCalled();
      await turnOnAlerts();
      expect(renewIfDue).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(renewIfDue).toHaveBeenCalledTimes(3);
      turnOffAlerts();
      await vi.advanceTimersByTimeAsync(60_000);
      expect(renewIfDue).toHaveBeenCalledTimes(3);
    });

    it('refreshes the list after a renewal', async () => {
      startOn();
      renewIfDue.mockResolvedValue('renewed');
      await vi.advanceTimersByTimeAsync(30_000);
      expect(apiGet).toHaveBeenCalledWith('/approvals');
    });

    it('keeps trying, quietly, while the server cannot be reached', async () => {
      startOn();
      renewIfDue.mockResolvedValue('unavailable');
      await vi.advanceTimersByTimeAsync(90_000);
      expect(renewIfDue).toHaveBeenCalledTimes(3);
      expect(shown()).toHaveLength(0);
      expect(hooks.signedOut).not.toHaveBeenCalled();
    });

    it('says so when the session is gone, even though signing out stopped it meanwhile', async () => {
      startOn();
      renewIfDue.mockImplementation(async () => {
        stopDesktopAlerts();
        return 'rejected';
      });
      await vi.advanceTimersByTimeAsync(30_000);
      const alert = last();
      expect(alert.title).toBe('Signed out of SovereignBunker');
      expect(hooks.signedOut).toHaveBeenCalledTimes(1);
      // Signed in again: it is no longer true.
      startDesktopAlerts(hooks);
      expect(alert.closed).toBe(true);
    });
  });
});
