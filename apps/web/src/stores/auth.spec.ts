import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { useAuthStore, $auth } from './auth';

describe('AuthStore', () => {
  beforeEach(() => {
    $auth.set({ accessToken: null, user: null, requiresTotp: false });
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ ok: true, json: () => Promise.resolve({}) }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('should start unauthenticated', () => {
    const store = useAuthStore();
    expect(store.isAuthenticated).toBe(false);
    expect(store.accessToken).toBeNull();
  });

  it('should set the access token and become authenticated', () => {
    const store = useAuthStore();
    store.setTokens('test-access');
    expect(store.isAuthenticated).toBe(true);
    expect(store.accessToken).toBe('test-access');
  });

  it('should handle TOTP requirement', () => {
    const store = useAuthStore();
    store.setRequiresTotp('partial-token');
    expect(store.requiresTotp).toBe(true);
    expect(store.isAuthenticated).toBe(false);
  });

  it('should clear state on logout and call the server to clear the cookie', async () => {
    const store = useAuthStore();
    store.setTokens('test');
    await store.logout();
    expect(store.isAuthenticated).toBe(false);
    expect(store.accessToken).toBeNull();
    expect(fetch).toHaveBeenCalledWith(
      '/api/auth/logout',
      expect.objectContaining({ method: 'POST', credentials: 'include' }),
    );
  });

  it('restore() recovers a session from the refresh cookie', async () => {
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        // POST /api/auth/refresh -> access token
        .mockResolvedValueOnce({ ok: true, json: () => Promise.resolve({ accessToken: 'fresh' }) })
        // GET /api/users/me -> profile
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: () => Promise.resolve({ id: 'u1', username: 'bob' }),
        }),
    );
    const store = useAuthStore();
    await store.restore();
    expect(store.accessToken).toBe('fresh');
    expect(store.isAuthenticated).toBe(true);
  });

  it('restore() stays logged out when there is no valid refresh cookie', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 401 }));
    const store = useAuthStore();
    await store.restore();
    expect(store.isAuthenticated).toBe(false);
    expect(store.accessToken).toBeNull();
  });

  describe('renewIfDue()', () => {
    const MINUTE = 60_000;
    /** A 15-minute access token. Its own clock is nowhere near this one's, on purpose. */
    const token = (sub: string, n: number, more: object = {}) =>
      [
        'h',
        btoa(JSON.stringify({ sub, iat: n, exp: n + 900, ...more })).replace(/=+$/, ''),
        's',
      ].join('.');
    const held = token('u1', 1);
    const reply = (status: number, body: unknown = {}) => ({
      ok: status === 200,
      status,
      json: () => Promise.resolve(body),
    });
    const deferred = () => {
      let resolve!: (v: unknown) => void;
      const promise = new Promise((r) => (resolve = r));
      return { promise, resolve };
    };
    const signIn = () => $auth.set({ accessToken: held, user: null, requiresTotp: false });
    const fetchMock = () => vi.mocked(fetch) as unknown as ReturnType<typeof vi.fn>;
    const urls = () => fetchMock().mock.calls.map((c: unknown[]) => c[0]);

    beforeEach(() => {
      vi.useFakeTimers();
      vi.stubGlobal('fetch', vi.fn());
      signIn();
    });
    afterEach(() => {
      vi.useRealTimers();
    });

    it('leaves a token alone until three quarters of its life are over', async () => {
      vi.advanceTimersByTime(11 * MINUTE);
      await expect(useAuthStore().renewIfDue()).resolves.toBe('not-due');
      expect(fetch).not.toHaveBeenCalled();
      fetchMock().mockResolvedValue(reply(200, { accessToken: token('u1', 2) }));
      vi.advanceTimersByTime(MINUTE);
      await expect(useAuthStore().renewIfDue()).resolves.toBe('renewed');
      expect($auth.get().accessToken).toBe(token('u1', 2));
    });

    it('renews one that ran out long ago (the computer slept), and counts from the new one', async () => {
      vi.advanceTimersByTime(300 * MINUTE);
      fetchMock().mockResolvedValue(reply(200, { accessToken: token('u1', 2) }));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('renewed');
      await expect(useAuthStore().renewIfDue()).resolves.toBe('not-due');
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('does nothing when signed out, before the second factor, or with a token it cannot read', async () => {
      vi.advanceTimersByTime(20 * MINUTE);
      $auth.set({ accessToken: null, user: null, requiresTotp: false });
      await expect(useAuthStore().renewIfDue()).resolves.toBe('not-due');
      for (const state of [
        { accessToken: held, user: null, requiresTotp: true },
        { accessToken: 'opaque', user: null, requiresTotp: false },
        { accessToken: 'a.%%%.c', user: null, requiresTotp: false },
      ]) {
        $auth.set(state);
        vi.advanceTimersByTime(20 * MINUTE);
        await expect(useAuthStore().renewIfDue()).resolves.toBe('not-due');
      }
      expect(fetch).not.toHaveBeenCalled();
    });

    it('signs the tab out when the server says the session is gone', async () => {
      vi.advanceTimersByTime(12 * MINUTE);
      fetchMock().mockResolvedValue(reply(401));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('rejected');
      expect($auth.get().accessToken).toBeNull();
    });

    it.each([429, 500, 502])(
      'keeps the session on a %s, and tries again next time',
      async (status) => {
        vi.advanceTimersByTime(12 * MINUTE);
        fetchMock().mockResolvedValueOnce(reply(status));
        await expect(useAuthStore().renewIfDue()).resolves.toBe('unavailable');
        expect($auth.get().accessToken).toBe(held);
        fetchMock().mockResolvedValueOnce(reply(200, { accessToken: token('u1', 2) }));
        await expect(useAuthStore().renewIfDue()).resolves.toBe('renewed');
      },
    );

    it('keeps the session when there is no network, or the answer holds no token', async () => {
      vi.advanceTimersByTime(12 * MINUTE);
      fetchMock().mockRejectedValueOnce(new TypeError('Failed to fetch'));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('unavailable');
      fetchMock().mockResolvedValueOnce(reply(200, {}));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('unavailable');
      expect($auth.get().accessToken).toBe(held);
    });

    it('never swaps users: the cookie may belong to someone else by now', async () => {
      vi.advanceTimersByTime(12 * MINUTE);
      fetchMock().mockResolvedValue(reply(200, { accessToken: token('u2', 2) }));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('rejected');
      expect($auth.get().accessToken).toBeNull();
    });

    it('signs the tab out when two-factor was turned on since: its new token is refused everywhere', async () => {
      vi.advanceTimersByTime(12 * MINUTE);
      const locked = token('u1', 2, { totpEnabled: true, totpVerified: false });
      fetchMock().mockResolvedValue(reply(200, { accessToken: locked }));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('rejected');
      expect($auth.get().accessToken).toBeNull();
    });

    it('keeps a session that has passed two-factor', async () => {
      vi.advanceTimersByTime(12 * MINUTE);
      const passed = token('u1', 2, { totpEnabled: true, totpVerified: true });
      fetchMock().mockResolvedValue(reply(200, { accessToken: passed }));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('renewed');
    });

    it('goes on without a turn when none comes (a suspended tab holds the lock)', async () => {
      const request = vi.fn().mockRejectedValue(new DOMException('timed out', 'TimeoutError'));
      vi.stubGlobal('navigator', { locks: { request } });
      vi.advanceTimersByTime(12 * MINUTE);
      fetchMock().mockResolvedValue(reply(200, { accessToken: token('u1', 2) }));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('renewed');
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('does not spend the cookie twice when the call itself fails in its turn', async () => {
      const request = vi.fn((_name: string, _options: object, fn: () => Promise<unknown>) => fn());
      vi.stubGlobal('navigator', { locks: { request } });
      vi.advanceTimersByTime(12 * MINUTE);
      fetchMock().mockRejectedValue(new TypeError('Failed to fetch'));
      await expect(useAuthStore().renewIfDue()).resolves.toBe('unavailable');
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('asks once however many callers there are', async () => {
      vi.advanceTimersByTime(12 * MINUTE);
      fetchMock().mockResolvedValue(reply(200, { accessToken: token('u1', 2) }));
      const both = await Promise.all([useAuthStore().renewIfDue(), useAuthStore().renewIfDue()]);
      expect(both).toEqual(['renewed', 'renewed']);
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('a logout during a renewal wins, and is sent after it, so the new cookie is revoked too', async () => {
      vi.advanceTimersByTime(12 * MINUTE);
      const slow = deferred();
      fetchMock().mockReturnValueOnce(slow.promise).mockResolvedValue(reply(200));
      const store = useAuthStore();
      const renewal = store.renewIfDue();
      const logout = store.logout();
      await vi.advanceTimersByTimeAsync(0);
      expect($auth.get().accessToken).toBeNull();
      expect(urls()).toEqual(['/api/auth/refresh']);
      slow.resolve(reply(200, { accessToken: token('u1', 2) }));
      await expect(renewal).resolves.toBe('not-due');
      await logout;
      expect(urls()).toEqual(['/api/auth/refresh', '/api/auth/logout']);
      expect($auth.get().accessToken).toBeNull();
    });

    it('takes its turn among the tabs, and leaves the cookie alone if signed out while waiting', async () => {
      const turn = deferred();
      const request = vi.fn(async (_name: string, _options: object, fn: () => Promise<unknown>) => {
        await turn.promise;
        return fn();
      });
      vi.stubGlobal('navigator', { locks: { request } });
      vi.advanceTimersByTime(12 * MINUTE);
      const renewal = useAuthStore().renewIfDue();
      $auth.set({ accessToken: null, user: null, requiresTotp: false });
      turn.resolve(undefined);
      await expect(renewal).resolves.toBe('not-due');
      expect(request).toHaveBeenCalledWith(
        'bunker46-session',
        { signal: expect.any(AbortSignal) },
        expect.any(Function),
      );
      expect(fetch).not.toHaveBeenCalled();
    });
  });
});
