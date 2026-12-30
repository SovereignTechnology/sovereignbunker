import { test as testWithAuth } from './fixtures/auth.js';
import { expect } from '@playwright/test';
import { createHmac } from 'node:crypto';
import { DEFAULT_PASSWORD, registerAndLogin } from './helpers.js';

/** The code an authenticator app shows for a base32 secret right now (RFC 6238, SHA-1, 6 digits). */
function totp(secret: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secret].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const mac = createHmac('sha1', key).update(counter).digest();
  const offset = mac.readUInt8(mac.length - 1) & 0xf;
  return ((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).toString().padStart(6, '0');
}

testWithAuth.describe('Settings Security', () => {
  testWithAuth(
    'should show Security Settings with sessions list and change password form',
    async ({ loggedInPage: page }) => {
      await page.goto('/settings/security');
      await expect(page.getByRole('heading', { name: 'Security Settings' })).toBeVisible({
        timeout: 5000,
      });
      await expect(page.getByRole('heading', { name: 'Active Sessions' })).toBeVisible();
      await expect(
        page
          .getByText('This device')
          .or(page.getByText('No sessions found.'))
          .or(page.getByText('Loading…')),
      ).toBeVisible({ timeout: 10000 });
      await expect(page.getByRole('heading', { name: 'Change Password' })).toBeVisible();
      await expect(page.getByRole('button', { name: 'Update Password' })).toBeVisible();
    },
  );

  testWithAuth(
    'should show error when changing password with wrong current password',
    async ({ loggedInPage: page }) => {
      await page.goto('/settings/security');
      await expect(page.getByRole('heading', { name: 'Change Password' })).toBeVisible({
        timeout: 5000,
      });
      await page.getByPlaceholder('Enter current password').fill('WrongPassword1!');
      await page.getByPlaceholder('At least 8 characters').fill('NewPassword1!');
      await page.getByPlaceholder('Repeat new password').fill('NewPassword1!');
      await page.getByRole('button', { name: 'Update Password' }).click();
      await expect(page.getByText(/invalid|incorrect|current password/i)).toBeVisible({
        timeout: 5000,
      });
    },
  );

  testWithAuth('should change password and show success', async ({ loggedInPage: page }) => {
    await page.goto('/settings/security');
    await expect(page.getByRole('heading', { name: 'Change Password' })).toBeVisible({
      timeout: 5000,
    });
    const newPassword = 'NewPassword2!';
    await page.getByPlaceholder('Enter current password').fill(DEFAULT_PASSWORD);
    await page.getByPlaceholder('At least 8 characters').fill(newPassword);
    await page.getByPlaceholder('Repeat new password').fill(newPassword);
    await page.getByRole('button', { name: 'Update Password' }).click();
    await expect(page.getByText(/updated|success/i)).toBeVisible({ timeout: 5000 });
  });

  testWithAuth(
    'should show recovery codes when TOTP is turned on, and take one instead of the authenticator',
    async ({ page }) => {
      const { username, password } = await registerAndLogin(page);
      await page.goto('/settings/security');
      await page.getByRole('button', { name: 'Set Up TOTP' }).click();
      const secret = (await page.getByText(/^\s*[A-Z2-7]{16,}\s*$/).textContent())!.trim();
      await page.getByPlaceholder('Enter 6-digit code').fill(totp(secret));
      await page.getByPlaceholder('Current password', { exact: true }).fill(password);
      await page.getByRole('button', { name: 'Verify' }).click();

      const shown = page.getByTestId('recovery-code');
      await expect(shown).toHaveCount(10);
      const codes = await shown.allTextContents();
      await page.getByRole('button', { name: 'I have saved them' }).click();
      await expect(page).toHaveURL(/\/login/);

      const passwordStep = async () => {
        await page.getByPlaceholder('Enter username').fill(username);
        await page.getByPlaceholder('Enter password').fill(password);
        await page.getByRole('button', { name: 'Sign In', exact: true }).click();
        await expect(page).toHaveURL(/\/2fa\/verify/);
      };
      await passwordStep();
      await page.getByRole('button', { name: 'Lost your authenticator?' }).click();
      await page.getByLabel('Recovery Code').fill(codes[0]!.toLowerCase());
      await page.getByRole('button', { name: 'Verify' }).click();
      await expect(page).toHaveURL(/\/settings\/security/);
      await expect(page.getByTestId('recovery-codes-left')).toContainText('left: 9');

      // The same code a second time is refused; the authenticator still works.
      await page.context().clearCookies();
      await page.goto('/login');
      await passwordStep();
      await page.getByRole('button', { name: 'Lost your authenticator?' }).click();
      await page.getByLabel('Recovery Code').fill(codes[0]!);
      await page.getByRole('button', { name: 'Verify' }).click();
      await expect(page.getByText('Invalid recovery code')).toBeVisible();
      await page.getByRole('button', { name: 'Use your authenticator app' }).click();
      await page.getByPlaceholder('000000').fill(totp(secret));
      await page.getByRole('button', { name: 'Verify' }).click();
      await expect(page).toHaveURL(/\/dashboard/);
    },
  );
});
