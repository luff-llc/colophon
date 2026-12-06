import { expect, test } from 'bun:test';
import { suspendAwareNow } from './clock.ts';

test('system monotonic time includes sleep when performance time pauses', () => {
  let perf = 100;
  let wall = 10000;
  const now = suspendAwareNow(() => perf, () => wall);
  const before = now();
  wall += 10010;
  perf += 10;
  expect(now() - before).toBe(10010);
  wall += 10;
  perf += 10;
  expect(now() - before).toBe(10020);
  wall -= 10020;
  perf += 10;
  expect(now() - before).toBe(10030);
});
