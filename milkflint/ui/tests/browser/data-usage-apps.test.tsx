// Data Usage with named applications: the switch, the names, and one device's applications.
import 'virtual:milkflint-themes.css';
import '@/styles.css';
import { afterEach, expect, test, vi } from 'vitest';
import { page } from 'vitest/browser';
import { cleanup, render } from 'vitest-browser-react';
import { TooltipProvider } from '@/components/ui/tooltip';
import type * as Stats from '@/features/data-statistics/api';
import { DataStatisticsPage } from '@/features/data-statistics/page';

type Params = Record<string, unknown>;
const router = vi.hoisted(() => ({
  apps: undefined as { installed: boolean; enabled: boolean } | undefined,
  asked: [] as Record<string, unknown>[],
  sent: [] as [string, Record<string, unknown>][],
}));
const TV = '02:00:00:00:00:01';

vi.mock('@/features/data-statistics/api', async (importOriginal) => ({
  ...(await importOriginal<typeof Stats>()),
  loadNames: () => Promise.resolve(new Map([[TV, 'Living room TV']])),
  loadRouterIps: () => Promise.resolve(new Set<string>()),
}));
vi.mock('@/lib/ubus', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  exec: (object: string, method: string, params: Params) => {
    router.sent.push([`${object} ${method}`, params]);
    return Promise.resolve();
  },
  call: (object: string, method: string, params: Params) => {
    router.sent.push([`${object} ${method}`, params]);
    if (method === 'periods')
      return Promise.resolve({ installed: true, enabled: true, apps: router.apps, periods: ['2026-12-01', '2026-11-01'] });
    if (method === 'usage') {
      router.asked.push(params);
      if (params['group'] === 'mac')
        return Promise.resolve({
          columns: ['mac', 'ip', 'conns', 'rx_bytes', 'tx_bytes'],
          data: [[TV, '192.168.1.20', 9, 9e9, 1e8]],
        });
      const rows =
        params['mac'] === TV
          ? [['Netflix', 3, 5e9, 1e7]]
          : [
              ['Netflix', 3, 5e9, 1e7],
              ['HTTPS', 4, 2e9, 1e7],
              ['QUIC', 2, 1e9, 1e7],
            ];
      return Promise.resolve({ columns: ['layer7', 'conns', 'rx_bytes', 'tx_bytes'], data: rows });
    }
    if (method === 'get')
      return Promise.resolve({
        values:
          params['config'] === 'milkflint'
            ? {
                datastats: {
                  '.type': 'datastats',
                  '.name': 'datastats',
                  enabled: '1',
                  history: '0',
                  apps: router.apps?.enabled === true ? '1' : '0',
                },
              }
            : {},
      });
    return Promise.resolve({ changes: {} });
  },
}));

afterEach(async () => {
  await cleanup();
  window.location.hash = '';
  router.asked = [];
  router.sent = [];
});

const draw = (): ReturnType<typeof render> =>
  render(
    <TooltipProvider>
      <DataStatisticsPage />
    </TooltipProvider>,
  );

test('firmware without the program: no switch, and applications by port as before', async () => {
  router.apps = undefined;
  await draw();
  await expect.element(page.getByText('Count data usage')).toBeVisible();
  expect(page.getByText('Name applications').elements()).toHaveLength(0);
  await page.getByText('Applications', { exact: true }).click();
  await expect.element(page.getByText('HTTPS').first()).toBeVisible();
  expect(page.getByText('Other web').elements()).toHaveLength(0);
});

test('off: the switch is there and saves milkflint.datastats.apps', async () => {
  router.apps = { installed: true, enabled: false };
  await draw();
  const toggle = page.getByRole('switch', { name: 'Name applications' });
  await expect.element(toggle).not.toBeChecked();
  await toggle.click();
  await page.getByRole('button', { name: /^Save/ }).click();
  await expect
    .poll(() => router.sent.filter(([m]) => m === 'uci set').map(([, p]) => [p['config'], p['section'], p['values']]))
    .toEqual([['milkflint', 'datastats', { apps: '1' }]]);
});

test.each([375, 1280])('on: names, one row for other web, and a device opens on its applications (%i px)', async (width) => {
  await page.viewport(width, 900);
  router.apps = { installed: true, enabled: true };
  await draw();
  await page.getByText('Applications', { exact: true }).click();
  const shown = (text: string): number =>
    page
      .getByText(text, { exact: true })
      .elements()
      .filter((e) => e.checkVisibility()).length;
  await expect.poll(() => shown('Other web')).toBe(1);
  expect(shown('Netflix')).toBe(1);
  expect(shown('HTTPS')).toBe(0);

  // a choice made on this page is not one for the page of a device
  await page.getByText('Devices', { exact: true }).click();
  await expect.poll(() => shown('Living room TV')).toBe(1);
  const link = page
    .getByRole('link', { name: 'Living room TV' })
    .elements()
    .find((e) => e.checkVisibility());
  (link as HTMLElement).click();
  await expect.poll(() => window.location.hash).toContain('data-statistics/');
  await expect.poll(() => shown('Netflix')).toBe(1);
  expect(router.asked.at(-1)).toMatchObject({ group: 'layer7', mac: TV });
  await expect.poll(() => shown('Other web')).toBe(0);
  expect(document.documentElement.scrollWidth).toBeLessThanOrEqual(width);
});
