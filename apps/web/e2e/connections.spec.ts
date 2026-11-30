import { randomUUID } from 'node:crypto';
import { test, expect } from '@playwright/test';
import QRCode from 'qrcode';
import sharp from 'sharp';
import { clearAuthStorage } from './helpers.js';
import { test as testWithAuth } from './fixtures/auth.js';

test.describe('Connections Page', () => {
  test('should redirect to login when not authenticated', async ({ page }) => {
    await page.goto('/login');
    await clearAuthStorage(page);
    await page.goto('/connections');
    await expect(page).toHaveURL(/\/login/);
  });

  testWithAuth(
    'should show connections list or empty state when authenticated',
    async ({ loggedInPage: page }) => {
      await page.goto('/connections');
      await expect(page).toHaveURL(/\/connections/);
      await expect(page.getByRole('heading', { name: 'Connections' })).toBeVisible();
      await expect(
        page.getByText('No connections yet').or(page.getByText('Loading connections')),
      ).toBeVisible({ timeout: 10000 });
    },
  );

  testWithAuth(
    'should open generate bunker URI flow when clicking Generate',
    async ({ loggedInPage: page }) => {
      await page.goto('/connections');
      await expect(page.getByRole('heading', { name: 'Connections' })).toBeVisible({
        timeout: 5000,
      });
      await page.getByRole('button', { name: 'Generate bunker:// URI' }).first().click();
      await expect(page.getByRole('heading', { name: 'Generate bunker:// URI' })).toBeVisible();
      await expect(page.getByRole('combobox')).toBeVisible({ timeout: 3000 });
    },
  );

  // The real browser path (image decoding and canvas), which the unit tests cannot run.
  testWithAuth(
    'should fill the nostrconnect form from a QR code image, chosen or pasted',
    async ({ loggedInPage: page }) => {
      const secret = randomUUID();
      const uri = (name: string) =>
        `nostrconnect://${'b'.repeat(64)}?relay=${encodeURIComponent('wss://relay.example.com')}` +
        `&secret=${secret}&perms=${encodeURIComponent('sign_event:1')}&name=${name}`;
      const writes: string[] = [];
      page.on('request', (r) => {
        if (r.method() === 'POST' && /\/api\/(connections|bunker)/.test(r.url())) {
          writes.push(r.url());
        }
      });

      await page.goto('/connections');
      await page.getByRole('button', { name: 'Use Nostrconnect URI' }).click();
      const field = page.getByPlaceholder('nostrconnect://...');

      await page.getByTestId('qr-file').setInputFiles({
        name: 'shot.png',
        mimeType: 'image/png',
        buffer: await QRCode.toBuffer(uri('Chosen'), { width: 480, margin: 4 }),
      });
      await expect(field).toHaveValue(uri('Chosen'));

      // Pasted, and as a dark-theme app draws it: light on dark.
      const dark = await sharp(await QRCode.toBuffer(uri('Pasted'), { width: 480, margin: 4 }))
        .negate({ alpha: false })
        .png()
        .toBuffer();
      await page.evaluate((base64) => {
        const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
        const data = new DataTransfer();
        data.items.add(new File([bytes], 'shot.png', { type: 'image/png' }));
        document.dispatchEvent(
          new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }),
        );
      }, dark.toString('base64'));
      await expect(field).toHaveValue(uri('Pasted'));
      await expect(page.getByPlaceholder('e.g. My App')).toHaveValue('Pasted');

      // Reading a code fills the form and nothing more.
      expect(writes).toEqual([]);
    },
  );
});
