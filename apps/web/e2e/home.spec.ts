import { expect, test } from '@playwright/test';

import { APP_NAME } from '@auditdeck/core';

test.describe('Home page', () => {
  test('renders accessible product heading without X-Powered-By header', async ({ page }) => {
    const response = await page.goto('/');
    expect(response).not.toBeNull();
    expect(response?.status()).toBe(200);
    expect(response?.headers()['x-powered-by']).toBeUndefined();

    await expect(page).toHaveTitle(APP_NAME);
    await expect(page.getByRole('heading', { level: 1, name: APP_NAME })).toBeVisible();
  });
});
