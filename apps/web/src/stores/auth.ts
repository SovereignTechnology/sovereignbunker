import { atom } from 'nanostores';
import type { UserProfileDto } from '@bunker46/shared-types';

interface AuthState {
  /** Short-lived access token, kept in memory only (never persisted). */
  accessToken: string | null;
  user: UserProfileDto | null;
  requiresTotp: boolean;
}

const $auth = atom<AuthState>({
  accessToken: null,
  user: null,
  requiresTotp: false,
});

type ProfileOk = { profile: UserProfileDto };
type ProfileUnauthorized = { unauthorized: true };
type ProfileResult = ProfileOk | ProfileUnauthorized | null;

function isProfileOk(r: ProfileResult): r is ProfileOk {
  return r !== null && 'profile' in r;
}
function isProfileUnauthorized(r: ProfileResult): r is ProfileUnauthorized {
  return r !== null && 'unauthorized' in r;
}

async function fetchProfile(accessToken: string): Promise<ProfileResult> {
  try {
    const res = await fetch('/api/users/me', {
      headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
      credentials: 'include',
    });
    if (res.status === 401) return { unauthorized: true };
    if (!res.ok) return null;
    const profile = (await res.json()) as UserProfileDto;
    return { profile };
  } catch {
    return null;
  }
}

/** Everything that spends or clears the refresh cookie, in every tab of this browser, one at a time. */
const SESSION_LOCK = 'bunker46-session';
/** A call that hangs must not hold the lock, and with it every other tab, for long. */
const SESSION_TIMEOUT_MS = 15_000;
/** Longer than any call holds the lock: only a tab the browser suspended can keep it past this. */
const LOCK_WAIT_MS = 20_000;

/**
 * The cookie is shared by all tabs and a refresh token works ONCE: two tabs spending the same one at
 * the same time would leave one of them signed out, and a refresh that lands after a logout would
 * bring the session back. Without the Web Locks API (plain HTTP), or when no turn comes, this is a
 * direct call: a page that never loads would be worse than the race.
 */
async function withSessionLock<T>(fn: () => Promise<T>): Promise<T> {
  const locks = (globalThis.navigator as Navigator | undefined)?.locks;
  if (!locks) return await fn();
  let started = false;
  try {
    return await locks.request(
      SESSION_LOCK,
      { signal: AbortSignal.timeout(LOCK_WAIT_MS) },
      async () => {
        started = true;
        return await fn();
      },
    );
  } catch (err) {
    if (started) throw err;
    return await fn();
  }
}

/** `rejected`: the server says there is no such session. `unavailable`: no answer worth acting on. */
type Refreshed = { accessToken: string } | 'rejected' | 'unavailable';

/**
 * Exchange the httpOnly refresh cookie for a fresh access token. The refresh token itself is never
 * accessible to JavaScript; the browser sends the cookie automatically with `credentials: 'include'`.
 * `wanted` is asked once it is this call's turn: false means the cookie is left alone.
 */
async function refreshTokens(wanted: () => boolean = () => true): Promise<Refreshed> {
  try {
    return await withSessionLock(async (): Promise<Refreshed> => {
      if (!wanted()) return 'unavailable';
      const res = await fetch('/api/auth/refresh', {
        method: 'POST',
        credentials: 'include',
        signal: AbortSignal.timeout(SESSION_TIMEOUT_MS),
      });
      if (res.status === 401) return 'rejected';
      if (!res.ok) return 'unavailable';
      const body = (await res.json()) as { accessToken?: unknown };
      return typeof body.accessToken === 'string' && body.accessToken
        ? { accessToken: body.accessToken }
        : 'unavailable';
    });
  } catch {
    return 'unavailable';
  }
}

/** Renew when this much of an access token's life is over. */
const RENEW_AFTER = 0.75;

/** When this tab got the token it holds, by this clock: the token's own times are the server's. */
let tokenSince = Date.now();
$auth.listen((state, before) => {
  if (state.accessToken !== before?.accessToken) tokenSince = Date.now();
});

/** Whose an access token is and how long it lives. Read for timing only: the server verifies it. */
function tokenClaims(token: string): { sub?: string; lifetimeMs?: number; needsTotp?: boolean } {
  try {
    const part = (token.split('.')[1] ?? '').replace(/-/g, '+').replace(/_/g, '/');
    const { sub, iat, exp, totpEnabled, totpVerified } = JSON.parse(atob(part)) as Record<
      string,
      unknown
    >;
    return {
      sub: typeof sub === 'string' ? sub : undefined,
      needsTotp: totpEnabled === true && totpVerified === false,
      lifetimeMs:
        typeof iat === 'number' && typeof exp === 'number' && exp > iat
          ? (exp - iat) * 1000
          : undefined,
    };
  } catch {
    return {};
  }
}

/** `rejected` means this tab was signed out: its session is gone. */
type Renewal = 'not-due' | 'renewed' | 'rejected' | 'unavailable';
let renewing: Promise<Renewal> | null = null;

async function renew(held: string): Promise<Renewal> {
  const stillHeld = () => $auth.get().accessToken === held;
  const outcome = await refreshTokens(stillHeld);
  // Signed out, or in again, while this waited: nothing to renew.
  if (!stillHeld()) return 'not-due';
  if (outcome === 'unavailable') return 'unavailable';
  const next = outcome === 'rejected' ? {} : tokenClaims(outcome.accessToken);
  // The cookie may be another user's by now (signed in from another tab): never swap users in place.
  // And a session from before two-factor was turned on gets a token that every call refuses.
  if (outcome === 'rejected' || next.sub !== tokenClaims(held).sub || next.needsTotp) {
    $auth.set({ accessToken: null, user: null, requiresTotp: false });
    return 'rejected';
  }
  $auth.set({ ...$auth.get(), accessToken: outcome.accessToken });
  return 'renewed';
}

export function useAuthStore() {
  return {
    get accessToken() {
      return $auth.get().accessToken;
    },
    get user() {
      return $auth.get().user;
    },
    get requiresTotp() {
      return $auth.get().requiresTotp;
    },
    get isAuthenticated() {
      return !!$auth.get().accessToken && !$auth.get().requiresTotp;
    },

    setTokens(accessToken: string) {
      $auth.set({ ...$auth.get(), accessToken, requiresTotp: false });
    },

    setRequiresTotp(partialToken: string) {
      $auth.set({ ...$auth.get(), accessToken: partialToken, requiresTotp: true });
    },

    setUser(user: UserProfileDto) {
      $auth.set({ ...$auth.get(), user });
    },

    async logout() {
      // Clear local state immediately so the UI logs out at once; the server call clears the
      // httpOnly refresh cookie and revokes the session.
      $auth.set({ accessToken: null, user: null, requiresTotp: false });
      try {
        // After a renewal that is under way, so the cookie it sets is the one that gets revoked.
        await renewing?.catch(() => undefined);
        await withSessionLock(() =>
          fetch('/api/auth/logout', {
            method: 'POST',
            credentials: 'include',
            signal: AbortSignal.timeout(SESSION_TIMEOUT_MS),
          }),
        );
      } catch {
        // ignore network errors on logout
      }
    },

    /** Call when we have a token but no user (e.g. after transient restore failure). */
    async refetchProfileIfMissing() {
      const { accessToken, user } = $auth.get();
      if (!accessToken || user) return;
      const result = await fetchProfile(accessToken);
      if (isProfileOk(result)) {
        $auth.set({ ...$auth.get(), user: result.profile });
      } else if (isProfileUnauthorized(result)) {
        $auth.set({ accessToken: null, user: null, requiresTotp: false });
      }
    },

    /**
     * Get a new access token before the held one runs out, for a tab that has to keep working on its
     * own. Safe to call often: it does nothing until the token is due.
     */
    async renewIfDue(): Promise<Renewal> {
      const { accessToken, requiresTotp } = $auth.get();
      if (!accessToken || requiresTotp) return 'not-due';
      const { lifetimeMs } = tokenClaims(accessToken);
      if (!lifetimeMs || Date.now() - tokenSince < lifetimeMs * RENEW_AFTER) return 'not-due';
      renewing ??= renew(accessToken).finally(() => {
        renewing = null;
      });
      return renewing;
    },

    /**
     * Recover a session on app load from the httpOnly refresh cookie. No tokens are persisted in the
     * browser, so this is the only restore path: refresh -> access token -> profile.
     */
    async restore() {
      const refreshed = await refreshTokens();
      if (typeof refreshed === 'string') return;
      $auth.set({ ...$auth.get(), accessToken: refreshed.accessToken, requiresTotp: false });
      const result = await fetchProfile(refreshed.accessToken);
      if (isProfileOk(result)) {
        $auth.set({ ...$auth.get(), user: result.profile });
      }
    },
  };
}

export { $auth };
