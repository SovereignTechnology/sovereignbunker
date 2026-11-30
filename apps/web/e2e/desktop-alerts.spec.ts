import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';
import { registerAndLogin } from './helpers.js';

type Shown = { title: string; body: string; closed: boolean };

/**
 * Stand in for the browser's Notification, and record what the page shows. Headless Chromium refuses
 * notifications whatever the context was granted, so the popup itself cannot be tested here.
 */
async function recordAlerts(page: Page) {
  await page.addInitScript(() => {
    const log: Array<{ title: string; body: string; closed: boolean; n: EventTarget }> = [];
    class Recorded extends EventTarget {
      static permission: NotificationPermission = 'default';
      static requestPermission() {
        sessionStorage.setItem('e2e-allowed', '1');
        Recorded.permission = 'granted';
        return Promise.resolve(Recorded.permission);
      }
      onclick: ((e: Event) => void) | null = null;
      onclose: ((e: Event) => void) | null = null;
      constructor(title: string, options?: NotificationOptions) {
        super();
        log.push({ title, body: options?.body ?? '', closed: false, n: this });
        this.addEventListener('click', (e) => this.onclick?.(e));
      }
      close() {
        for (const e of log) if (e.n === this) e.closed = true;
      }
    }
    if (sessionStorage.getItem('e2e-allowed')) Recorded.permission = 'granted';
    Object.assign(window, { Notification: Recorded, __alerts: log });
  });
}
const alerts = (page: Page) =>
  page.evaluate(() =>
    (window as unknown as { __alerts: Shown[] }).__alerts.map(({ title, body, closed }) => ({
      title,
      body,
      closed,
    })),
  );

const TOKEN = 'e2e-token-0123456789abcdef012345';
const held = {
  token: TOKEN,
  connectionId: 'c1',
  connectionName: 'E2E app',
  clientPubkey: 'b'.repeat(64),
  method: 'sign_event',
  kind: 1,
  preview: { content: 'a private draft' },
  createdAt: new Date().toISOString(),
  expiresAt: new Date(Date.now() + 100_000).toISOString(),
};

test.describe('Desktop alerts', () => {
  test('a held request shows one alert, which opens it, and goes away with it', async ({
    page,
  }) => {
    await recordAlerts(page);
    let waiting: unknown[] = [];
    await page.route('**/api/approvals', (route) =>
      route.fulfill({ json: { approvals: waiting, canAsk: true } }),
    );
    // No stream: the list is polled every five seconds.
    await page.route('**/api/events/stream', (route) => route.fulfill({ status: 503 }));
    await registerAndLogin(page);

    await page.getByRole('link', { name: 'Approvals' }).click();
    await page.getByTestId('desktop-alerts-on').click();
    await expect(page.getByTestId('desktop-alerts-state')).toContainText('are on');
    expect((await alerts(page)).map((a) => a.title)).toEqual(['Desktop alerts are on']);

    // Remembered, and it alerts on a page that is not the Approvals page.
    await page.goto('/connections');
    await expect(page.getByRole('heading', { name: 'Connections' })).toBeVisible();
    waiting = [held];
    await expect
      .poll(() => alerts(page), { timeout: 20_000 })
      .toEqual([
        { title: 'A request is waiting for you', body: 'E2E app: Publish a note', closed: false },
      ]);

    await page.evaluate(() => {
      const [first] = (window as unknown as { __alerts: Array<{ n: EventTarget }> }).__alerts;
      first?.n.dispatchEvent(new Event('click', { cancelable: true }));
    });
    await expect(page).toHaveURL(new RegExp(`/approvals/${TOKEN}$`));
    await expect(page.getByTestId('approval-card')).toContainText('E2E app');
    expect((await alerts(page)).map((a) => a.closed)).toEqual([true]);

    // And off again.
    await page.getByTestId('desktop-alerts-off').click();
    await expect(page.getByTestId('desktop-alerts-state')).toContainText('are off');
  });

  test('an open tab renews its own session, and says so when it has ended', async ({
    page,
    context,
  }) => {
    await recordAlerts(page);
    await page.clock.install();
    await registerAndLogin(page);
    await page.getByRole('link', { name: 'Approvals' }).click();
    await page.getByTestId('desktop-alerts-on').click();
    await expect(page.getByTestId('desktop-alerts-state')).toContainText('are on');

    const renewed = page.waitForResponse((r) => r.url().includes('/api/auth/refresh'));
    await page.clock.fastForward('12:30');
    expect((await renewed).status()).toBe(200);
    await expect(page.getByTestId('desktop-alerts-state')).toContainText('are on');

    // The session ends elsewhere: the tab says so instead of going quiet.
    await context.clearCookies();
    const refused = page.waitForResponse((r) => r.url().includes('/api/auth/refresh'));
    await page.clock.fastForward('12:30');
    expect((await refused).status()).toBe(401);
    await expect(page).toHaveURL(/\/login\?redirect=/);
    expect((await alerts(page)).at(-1)?.title).toBe('Signed out of SovereignBunker');
  });
});
