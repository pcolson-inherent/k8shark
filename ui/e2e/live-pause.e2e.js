import { test, expect } from '@playwright/test';

test('a burst between mouse press and release keeps the targeted row', async ({ page }) => {
  await page.addInitScript(() => {
    class Socket {
      static OPEN = 1;
      readyState = 1;
      constructor() { window.testSocket = this; setTimeout(() => this.onopen?.(), 0); }
      send() {}
      close() {}
      emit(entries) { this.onmessage?.({ data: JSON.stringify({ type: 'entryBatch', entries }) }); }
    }
    window.WebSocket = Socket;
  });
  await page.route('**/api/**', route => route.fulfill({ status: 404, body: '' }));
  await page.goto('/');
  await page.waitForFunction(() => window.testSocket?.onmessage);
  const entry = id => ({ id, seq: Number(id), protocol: 'http', timestamp: '2026-01-01T10:01:00Z', elapsedMs: 1, node: 'n', src: { ip: '10.0.0.1', port: 1 }, dst: { ip: '10.0.0.2', port: 80 }, request: { summary: `GET /${id}` }, response: {}, status: 'success', statusCode: 200 });
  await page.evaluate(e => window.testSocket.emit([e]), entry('1'));
  const listActions = page.locator('.filter-actions');
  const pauseList = listActions.getByRole('button', { name: '⏸ Pause', exact: true });
  const resumeList = listActions.getByRole('button', { name: /^▶ Resume(?: |$)/ });
  const row = page.locator('[data-entry-id="1"]');
  await expect(row).toBeVisible();
  const box = await row.boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.evaluate(entries => window.testSocket.emit(entries), Array.from({ length: 300 }, (_, i) => entry(String(i + 2))));
  await page.waitForTimeout(100);
  await expect(page.locator('[data-entry-id]')).toHaveCount(1);
  await page.mouse.up();
  await expect(row).toHaveClass(/sel/);
  await expect(page.locator('.detail-title')).toHaveText('GET /1');
  await expect(page.getByRole('button', { name: 'close', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'close', exact: true }).click();
  await page.evaluate(e => window.testSocket.emit([e]), entry('302'));
  await expect(page.locator('[data-entry-id="302"]')).toBeVisible();
  // Cancelling a press resumes the automatic pause.
  const next = page.locator('[data-entry-id="302"]');
  const nextBox = await next.boundingBox();
  await page.mouse.move(nextBox.x + nextBox.width / 2, nextBox.y + nextBox.height / 2);
  await page.mouse.down();
  await page.mouse.move(1, 1);
  await page.mouse.up();
  await expect(pauseList).toBeVisible();
  // A selected detail must not retain a pause acquired by a cancelled press.
  await next.click();
  await resumeList.click();
  await expect(row).toBeVisible();
  const otherBox = await row.boundingBox();
  await page.mouse.move(otherBox.x + otherBox.width / 2, otherBox.y + otherBox.height / 2);
  await page.mouse.down();
  await page.mouse.move(1, 1);
  await page.mouse.up();
  await expect(pauseList).toBeVisible();
  await expect(next).toHaveClass(/sel/);
  await page.getByRole('button', { name: 'close', exact: true }).click();
  // A manually paused view stays paused after opening and closing details.
  await pauseList.click();
  await next.click();
  await page.getByRole('button', { name: 'close', exact: true }).click();
  await expect(resumeList).toBeVisible();
});
