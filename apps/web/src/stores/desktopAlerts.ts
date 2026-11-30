import { atom, computed } from 'nanostores';
import type { PendingApprovalDto } from '@bunker46/shared-types';
import { approvalWhat } from '@/lib/approvalLabels';
import { $approvals, refreshApprovals } from './approvals';
import { useAuthStore } from './auth';

/**
 * Desktop alerts for requests that are waiting for the operator, shown by the browser while the app is
 * open in a tab. Off until the operator turns them on, per browser. An alert only ever says that
 * something waits: it carries no event content and cannot answer a request.
 */

const STORAGE_KEY = 'bunker46-desktop-alerts';
/** One alert for all that waits, shared by every tab: a burst of requests is not a wall of popups. */
const ALERT_TAG = 'sovereignbunker-approvals';
const STATUS_TAG = 'sovereignbunker-status';
const ICON = '/logo.webp';
/** A hidden tab's timers run about once a minute, which is soon enough for a token's last quarter. */
const RENEW_CHECK_MS = 30_000;
const MAX_NAME = 60;

type AlertPermission = NotificationPermission | 'unsupported';

function readPermission(): AlertPermission {
  return typeof Notification === 'undefined' ? 'unsupported' : Notification.permission;
}

function readWanted(): boolean {
  try {
    return localStorage.getItem(STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

function writeWanted(on: boolean) {
  try {
    if (on) localStorage.setItem(STORAGE_KEY, '1');
    else localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Storage is blocked: the choice lasts until this tab signs out.
  }
  $alertsWanted.set(on);
}

const $alertsWanted = atom(readWanted());
const $alertsPermission = atom<AlertPermission>(readPermission());
/** Turned on here AND allowed by the browser. */
const $alertsOn = computed(
  [$alertsWanted, $alertsPermission],
  (wanted, permission) => wanted && permission === 'granted',
);

const syncPermission = () => $alertsPermission.set(readPermission());

/** An app chose its own name: one line of visible characters, and not a long one. */
function plainName(text: string): string {
  const line = text
    .replace(/[\p{Cc}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}\p{Zs}⠀]+/gu, ' ')
    .trim();
  const chars = Array.from(line);
  return chars.length > MAX_NAME ? `${chars.slice(0, MAX_NAME).join('')}…` : line || 'An app';
}

function show(title: string, options: NotificationOptions): Notification | null {
  if (readPermission() !== 'granted') return null;
  try {
    return new Notification(title, { icon: ICON, ...options });
  } catch {
    // Phones allow alerts only from a service worker, and say so by throwing here.
    return null;
  }
}

type TurnedOn = 'on' | 'blocked' | 'dismissed' | 'failed';

/** Call it from a click: browsers only ask for permission on one. Shows an alert as proof. */
async function turnOnAlerts(): Promise<TurnedOn> {
  if (readPermission() === 'default') await Notification.requestPermission().catch(() => undefined);
  syncPermission();
  const permission = readPermission();
  if (permission === 'unsupported') return 'failed';
  if (permission === 'denied') return 'blocked';
  if (permission === 'default') return 'dismissed';
  const proof = show('Desktop alerts are on', {
    body: 'You will see one like this when a request is waiting for you.',
    tag: STATUS_TAG,
  });
  if (!proof) return 'failed';
  proof.onclick = () => window.focus();
  writeWanted(true);
  return 'on';
}

function turnOffAlerts() {
  writeWanted(false);
}

interface AlertHooks {
  /** Go to an in-app path. */
  open: (path: string) => void;
  /** True while the operator is looking at the Approvals page: no need to alert. */
  looking: () => boolean;
  /** The session ended while the tab was open. */
  signedOut: () => void;
}

let hooks: AlertHooks | null = null;
let stops: Array<() => void> = [];
/** Requests already alerted about, or seen on the page. Only ever those still waiting. */
let announced = new Set<string>();
let current: { alert: Notification; count: number } | null = null;
/** The alert that says the session ended, until it is signed in again. */
let ended: Notification | null = null;

function closeAlert() {
  const open = current;
  current = null;
  open?.alert.close();
}

function showWaiting(
  list: readonly PendingApprovalDto[],
  newest: PendingApprovalDto,
  again: boolean,
) {
  const one = list.length === 1;
  const alert = show(
    one ? 'A request is waiting for you' : `${list.length} requests are waiting for you`,
    {
      body: `${one ? '' : 'Newest: '}${plainName(newest.connectionName)}: ${approvalWhat(newest)}`,
      tag: ALERT_TAG,
      // A request waits under two minutes: an alert that fades after five seconds is easy to miss.
      requireInteraction: true,
      ...(again ? { silent: true } : {}),
    },
  );
  if (!alert) return;
  const shown = { alert, count: list.length };
  current = shown;
  alert.onclick = (event) => {
    event.preventDefault();
    const waiting = $approvals.get();
    const only = waiting.length === 1 ? waiting[0] : undefined;
    window.focus();
    if (current === shown) closeAlert();
    hooks?.open(only ? `/approvals/${encodeURIComponent(only.token)}` : '/approvals');
  };
  alert.onclose = () => {
    if (current === shown) current = null;
  };
}

function sync() {
  if (!hooks) return;
  const list = $approvals.get();
  const before = announced;
  announced = new Set(list.map((a) => a.token).filter((token) => before.has(token)));
  if (!$alertsOn.get() || list.length === 0) {
    closeAlert();
    return;
  }
  const fresh = list.filter((a) => !announced.has(a.token));
  for (const a of fresh) announced.add(a.token);
  if (hooks.looking()) {
    closeAlert();
    return;
  }
  const newest = fresh.at(-1);
  if (newest) {
    // Closed first: replacing an alert of the same tag is silent, and this one is news.
    closeAlert();
    showWaiting(list, newest, false);
  } else if (current && current.count !== list.length) {
    const last = list.at(-1);
    if (last) showWaiting(list, last, true);
  }
}

async function keepSignedIn() {
  // Held: signing out stops the alerts, and clears `hooks`, before this gets its answer.
  const h = hooks;
  if (!h || !$alertsOn.get()) return;
  const outcome = await useAuthStore().renewIfDue();
  if (outcome === 'renewed') {
    void refreshApprovals();
  } else if (outcome === 'rejected') {
    // Never go quiet: alerts that stop without a word are worse than none.
    ended = show('Signed out of SovereignBunker', {
      body: 'Desktop alerts have stopped. Sign in again to get them.',
      tag: STATUS_TAG,
      requireInteraction: true,
    });
    if (ended) ended.onclick = () => window.focus();
    h.signedOut();
  }
}

/** Alert for a signed-in session. Idempotent; pair every start with stopDesktopAlerts. */
function startDesktopAlerts(h: AlertHooks) {
  if (hooks) return;
  hooks = h;
  ended?.close();
  ended = null;
  $alertsWanted.set(readWanted());
  syncPermission();

  // Another tab turned it on or off (a null key: site data was cleared).
  const onStorage = (e: StorageEvent) => {
    if (e.key === STORAGE_KEY || e.key === null) $alertsWanted.set(readWanted());
  };
  // The permission can be changed in the browser's own settings while the app is open.
  const onFocus = () => {
    syncPermission();
    sync();
  };
  window.addEventListener('storage', onStorage);
  window.addEventListener('focus', onFocus);
  const timer = setInterval(() => void keepSignedIn(), RENEW_CHECK_MS);
  stops = [
    () => window.removeEventListener('storage', onStorage),
    () => window.removeEventListener('focus', onFocus),
    () => clearInterval(timer),
    $alertsOn.listen((on) => {
      sync();
      // Turned on late in a token's life: do not wait for the timer.
      if (on) void keepSignedIn();
    }),
    $approvals.subscribe(sync),
  ];
}

function stopDesktopAlerts() {
  for (const stop of stops) stop();
  stops = [];
  closeAlert();
  hooks = null;
  announced = new Set();
}

export {
  $alertsOn,
  $alertsPermission,
  $alertsWanted,
  startDesktopAlerts,
  stopDesktopAlerts,
  turnOffAlerts,
  turnOnAlerts,
};
