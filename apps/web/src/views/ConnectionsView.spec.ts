import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils';
import { DEFAULT_CONNECTION_PERMISSIONS } from '@bunker46/shared-types';

const apiGet = vi.fn();
const apiPost = vi.fn();
vi.mock('@/lib/api', () => ({
  api: { get: (...a: unknown[]) => apiGet(...a), post: (...a: unknown[]) => apiPost(...a) },
}));
vi.mock('vue-router', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useRoute: () => ({ query: {}, path: '/connections' }),
}));
const stream = vi.hoisted(() => ({ onActivity: undefined as undefined | (() => void) }));
vi.mock('@/composables/useActivityStream', () => ({
  useActivityStream: (cb: () => void) => {
    stream.onActivity = cb;
  },
}));
vi.mock('qrcode', () => ({ toDataURL: vi.fn().mockResolvedValue('data:image/png;base64,AAAA') }));

import ConnectionsView from './ConnectionsView.vue';
import { $approvalsCanAsk } from '@/stores/approvals';
import { useUiStore } from '@/stores/ui';

const CLIENT = 'b'.repeat(64);
const KEY = {
  id: 'key-1',
  publicKey: 'a'.repeat(64),
  label: 'Main',
  createdAt: '2026-11-01T00:00:00Z',
};
const uri = (perms?: string) =>
  `nostrconnect://${CLIENT}?relay=${encodeURIComponent('wss://relay.example.com')}&secret=s3cret&name=BIES` +
  (perms === undefined ? '' : `&perms=${encodeURIComponent(perms)}`);

async function mountView(connections: unknown[] = []) {
  apiGet.mockImplementation(async (path: string) =>
    path === '/connections' ? connections : [KEY],
  );
  apiPost.mockImplementation(async (path: string) => {
    if (path === '/bunker/parse-uri') {
      return {
        type: 'nostrconnect',
        clientPubkey: CLIENT,
        relays: ['wss://relay.example.com'],
        secret: 's3cret',
        name: 'BIES',
      };
    }
    if (path === '/bunker/generate-bunker-uri') return { uri: 'bunker://x' };
    return {};
  });
  const w = mount(ConnectionsView, {
    global: { stubs: { PubkeyDisplay: true, RouterLink: true, 'router-link': true } },
  });
  await flushPromises();
  return w;
}
const button = (w: VueWrapper, text: string) =>
  w.findAll('button').find((b) => b.text().includes(text))!;
const chips = (w: VueWrapper) =>
  w.findAll('[data-testid="perm-chip"]').map((c) => c.text().replace('×', '').trim());
const connectionsPost = () => apiPost.mock.calls.find(([p]) => p === '/connections');

async function openImport(w: VueWrapper, perms?: string) {
  await button(w, 'Use Nostrconnect URI').trigger('click');
  await w.get('input[placeholder="nostrconnect://..."]').setValue(uri(perms));
  await w.get('select').setValue('key-1');
  await flushPromises();
}

describe('ConnectionsView: how a connection ended', () => {
  const row = (id: string, loggedOutAt: string | null) => ({
    id,
    name: id,
    status: 'REVOKED',
    loggedOutAt,
    clientPubkey: CLIENT,
    relays: [],
    loggingEnabled: false,
    createdAt: '2026-11-01T00:00:00Z',
    nsecKey: KEY,
    permissions: [],
    _count: { logs: 3 },
  });

  it('tells an app that logged out from one the operator revoked', async () => {
    const w = await mountView([row('left', '2026-12-30T10:00:00Z'), row('revoked', null)]);
    const [left, revoked] = ['left', 'revoked'].map((name) =>
      w
        .findAll('h3')
        .find((h) => h.text() === name)!
        .element.closest('.cursor-pointer')!,
    );
    expect(left!.textContent).toContain('LOGGED OUT');
    expect(left!.textContent).toContain('Logged out by the app');
    expect(left!.textContent).not.toContain('REVOKED');
    expect(left!.textContent).toContain('3 logs');
    expect(revoked!.textContent).toContain('REVOKED');
    expect(revoked!.textContent).not.toContain('ogged out');
  });
});

describe('ConnectionsView: importing a nostrconnect:// URI', () => {
  beforeEach(() => {
    apiGet.mockReset();
    apiPost.mockReset();
    $approvalsCanAsk.set(true);
  });

  it('pre-selects the ordinary kinds the URI asked for, and shows it before anything is granted', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1,sign_event:7');
    expect(chips(w)).toEqual(['sign_event:1', 'sign_event:7']);
    expect(w.find('[data-testid="uri-flagged"]').exists()).toBe(false);
  });

  it('does NOT tick a login, a profile or a relay auth a link asks for: it flags them as needing confirmation', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1,sign_event:27235,sign_event:0,sign_event:22242');
    expect(chips(w)).toEqual(['sign_event:1']);
    const note = w.get('[data-testid="uri-flagged"]').text();
    expect(note).toContain('sign_event:27235');
    expect(note).toContain('sign_event:0');
    expect(note).toContain('sign_event:22242');
    expect(note).toContain('need your confirmation');
  });

  it('a login the link asked for is still sent as "ask each time", not as a grant', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:27235');
    await button(w, 'Create Connection').trigger('click');
    await flushPromises();
    const [, body] = connectionsPost()! as [string, { permissions: unknown[] }];
    expect(body.permissions).not.toContainEqual({ method: 'sign_event', kind: 27235 });
    // Asking is on by default, so the login arrives as a request the operator answers each time.
    expect((body as Record<string, unknown>)['approvalMode']).toBe('ASK');
  });

  it('does not tick what a link asks for beyond kinds, but says it asked', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1,sign_event,nip44_decrypt');
    expect(chips(w)).toEqual(['sign_event:1']);
    const note = w.get('[data-testid="uri-flagged"]').text();
    expect(note).toContain('sign_event');
    expect(note).toContain('nip44_decrypt');
  });

  it('has no note when everything the link asked for is ticked', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1');
    expect(w.find('[data-testid="uri-flagged"]').exists()).toBe(false);
  });

  it('without a PUBLIC_BASE_URL on the server, asking is switched off and says why', async () => {
    $approvalsCanAsk.set(false);
    const w = await mountView();
    await openImport(w, 'sign_event:1');
    const box = w.get('[data-testid="ask-checkbox"]');
    expect((box.element as HTMLInputElement).checked).toBe(false);
    expect(box.attributes('disabled')).toBeDefined();
    expect(w.get('[data-testid="ask-unavailable"]').text()).toContain('PUBLIC_BASE_URL');
    await button(w, 'Create Connection').trigger('click');
    await flushPromises();
    expect((connectionsPost()![1] as Record<string, unknown>)['approvalMode']).toBe('DENY');
  });

  it('grants exactly what the operator left in the picker, after editing it', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1,sign_event:6,sign_event:7');

    // The operator drops the repost the app asked for.
    const repost = w
      .findAll('[data-testid="perm-chip"]')
      .find((c) => c.text().includes('sign_event:6'))!;
    await repost.get('button').trigger('click');
    expect(chips(w)).toEqual(['sign_event:1', 'sign_event:7']);

    await button(w, 'Create Connection').trigger('click');
    await flushPromises();

    const [, body] = connectionsPost()! as [string, Record<string, unknown>];
    expect(body['permissions']).toEqual([
      { method: 'sign_event', kind: 1 },
      { method: 'sign_event', kind: 7 },
    ]);
  });

  it('never sends the raw perms string from the URI', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1,nip04_decrypt');
    await button(w, 'Create Connection').trigger('click');
    await flushPromises();
    const [, body] = connectionsPost()! as [string, Record<string, unknown>];
    expect(body).not.toHaveProperty('perms');
  });

  it('starts in ask mode and sends it', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1');
    expect((w.get('[data-testid="ask-checkbox"]').element as HTMLInputElement).checked).toBe(true);
    await button(w, 'Create Connection').trigger('click');
    await flushPromises();
    expect((connectionsPost()![1] as Record<string, unknown>)['approvalMode']).toBe('ASK');
  });

  it('sends DENY when the operator turns asking off', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1');
    await w.get('[data-testid="ask-checkbox"]').setValue(false);
    await button(w, 'Create Connection').trigger('click');
    await flushPromises();
    expect((connectionsPost()![1] as Record<string, unknown>)['approvalMode']).toBe('DENY');
  });

  it('a URI that asks for nothing starts from the conservative defaults', async () => {
    const w = await mountView();
    await openImport(w);
    expect(chips(w)).toEqual(DEFAULT_CONNECTION_PERMISSIONS.map((p) => `${p.method}:${p.kind}`));
  });

  it('an operator who clears everything creates a connection that can do nothing', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1');
    await w.get('[data-testid="perm-chip"] button').trigger('click');
    expect(chips(w)).toEqual([]);
    await button(w, 'Create Connection').trigger('click');
    await flushPromises();
    expect((connectionsPost()![1] as Record<string, unknown>)['permissions']).toEqual([]);
  });

  it('choosing "Always allow" for the login preset grants kind 27235 in the request', async () => {
    const w = await mountView();
    await openImport(w, 'sign_event:1');
    await w.get('[data-testid="login-always"]').setValue(true);
    await button(w, 'Create Connection').trigger('click');
    await flushPromises();
    expect((connectionsPost()![1] as Record<string, unknown>)['permissions']).toEqual([
      { method: 'sign_event', kind: 1 },
      { method: 'sign_event', kind: 27235 },
    ]);
  });
});

describe('ConnectionsView: generating a bunker:// URI', () => {
  beforeEach(() => {
    apiGet.mockReset();
    apiPost.mockReset();
  });

  async function openGenerate(w: VueWrapper) {
    await button(w, 'Generate bunker:// URI').trigger('click');
    await w.get('select').setValue('key-1');
  }
  const generatePost = () => apiPost.mock.calls.find(([p]) => p === '/bunker/generate-bunker-uri');

  it('starts in ask mode, and sends it with the picked permissions', async () => {
    const w = await mountView();
    await openGenerate(w);
    expect((w.get('[data-testid="ask-checkbox"]').element as HTMLInputElement).checked).toBe(true);
    await button(w, 'Generate URI').trigger('click');
    await flushPromises();
    const [, body] = generatePost()! as [string, Record<string, unknown>];
    expect(body['permissions']).toEqual([...DEFAULT_CONNECTION_PERMISSIONS]);
    expect(body['approvalMode']).toBe('ASK');
  });

  it('sends DENY once the operator turns it off', async () => {
    const w = await mountView();
    await openGenerate(w);
    await w.get('[data-testid="ask-checkbox"]').setValue(false);
    await button(w, 'Generate URI').trigger('click');
    await flushPromises();
    expect((generatePost()![1] as Record<string, unknown>)['approvalMode']).toBe('DENY');
  });

  it('sends DENY when the server cannot ask', async () => {
    $approvalsCanAsk.set(false);
    try {
      const w = await mountView();
      await openGenerate(w);
      await button(w, 'Generate URI').trigger('click');
      await flushPromises();
      expect((generatePost()![1] as Record<string, unknown>)['approvalMode']).toBe('DENY');
    } finally {
      $approvalsCanAsk.set(true);
    }
  });
});

describe('ConnectionsView — key choice across background refreshes', () => {
  const OTHER = { ...KEY, id: 'key-2', label: 'Other' };
  let keys: (typeof KEY)[];

  beforeEach(() => {
    keys = [KEY, OTHER];
    apiGet.mockReset();
    apiGet.mockImplementation(async (path: string) => (path === '/connections' ? [] : keys));
    useUiStore().setDefaultKey(KEY.id);
  });

  const mountKeys = async () => {
    const w = mount(ConnectionsView, {
      global: { stubs: { PubkeyDisplay: true, RouterLink: true, 'router-link': true } },
    });
    await flushPromises();
    await button(w, 'Use Nostrconnect URI').trigger('click');
    return w;
  };
  const chosenKey = (w: VueWrapper) => (w.get('select').element as HTMLSelectElement).value;

  it('keeps the key the operator chose when the list refreshes in the background', async () => {
    const w = await mountKeys();
    expect(chosenKey(w)).toBe(KEY.id);
    await w.get('select').setValue(OTHER.id);
    stream.onActivity!();
    await flushPromises();
    expect(chosenKey(w)).toBe(OTHER.id);
    w.unmount();
  });

  it('ignores an older refresh that answers after a newer one', async () => {
    const w = await mountKeys();
    await w.get('select').setValue(OTHER.id);
    const pending: Array<(v: unknown) => void> = [];
    apiGet.mockImplementation((path: string) =>
      path === '/connections' ? Promise.resolve([]) : new Promise((r) => pending.push(r)),
    );
    stream.onActivity!();
    stream.onActivity!();
    await flushPromises();
    pending[1]!([KEY, OTHER]);
    await flushPromises();
    pending[0]!([KEY]); // the older answer, without the chosen key
    await flushPromises();
    expect(chosenKey(w)).toBe(OTHER.id);
    expect(w.findAll('option').map((o) => o.attributes('value'))).toContain(OTHER.id);
    w.unmount();
  });

  it('applies an older read that answers while a newer one is still pending', async () => {
    const w = await mountKeys();
    const THIRD = { ...KEY, id: 'key-3', label: 'Third' };
    const pending: Array<(v: unknown) => void> = [];
    apiGet.mockImplementation((path: string) =>
      path === '/connections' ? Promise.resolve([]) : new Promise((r) => pending.push(r)),
    );
    stream.onActivity!();
    stream.onActivity!();
    await flushPromises();
    pending[0]!([KEY, OTHER, THIRD]);
    await flushPromises();
    expect(w.findAll('option').map((o) => o.attributes('value'))).toContain(THIRD.id);
    pending[1]!([KEY, OTHER]);
    await flushPromises();
    expect(w.findAll('option').map((o) => o.attributes('value'))).not.toContain(THIRD.id);
    w.unmount();
  });

  it('does not put the default back after a vanished key cleared the choice', async () => {
    const w = await mountKeys();
    await w.get('select').setValue(OTHER.id);
    keys = [KEY];
    stream.onActivity!();
    await flushPromises();
    stream.onActivity!();
    await flushPromises();
    expect(chosenKey(w)).not.toBe(KEY.id);
    // A fresh pick is kept across later refreshes.
    await w.get('select').setValue(KEY.id);
    stream.onActivity!();
    await flushPromises();
    expect(chosenKey(w)).toBe(KEY.id);
    w.unmount();
  });

  it('asks for a fresh choice when the chosen key disappears', async () => {
    const w = await mountKeys();
    await w.get('select').setValue(OTHER.id);
    keys = [KEY];
    stream.onActivity!();
    await flushPromises();
    expect(chosenKey(w)).not.toBe(OTHER.id);
    expect(chosenKey(w)).not.toBe(KEY.id);
    w.unmount();
  });
});
