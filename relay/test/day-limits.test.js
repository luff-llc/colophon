// What a home takes in a day of records without effect (DayLimits in home.js).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DayLimits } from '../home.js';

const DAY = 86_400_000;

test('a writer, a member that hands in and the library each have their part of the day', () => {
  const day = new DayLimits(0, 2);
  const take = (author, by, now) => {
    const wait = day.wait(author, by, 10, now);
    if (!wait) day.add(author, by, 10, now);
    return wait;
  };
  assert.equal(take('a', 'p', 0), 0);
  assert.equal(take('a', 'q', 5), 0);
  assert.equal(take('a', 'r', 10), DAY - 10, 'from one writer, whoever hands it in');
  for (const [i, author] of ['b', 'b', 'c', 'c', 'd', 'd', 'e'].entries()) assert.equal(take(author, 'p', 20), 0, `${i}`);
  assert.equal(take('f', 'p', 30), DAY - 30, 'from one member, four times as many');
  for (let i = 0; i < 23; i++) assert.equal(take(`w${i}`, `m${i}`, 40), 0, `${i}`);
  assert.equal(take('f', 'z', 50), DAY - 50, 'in all, sixteen times');
  assert.equal(take('f', 'z', DAY), 0, 'the next day');
});

test('bytes count too, but one record always fits', () => {
  const day = new DayLimits(100, 0);
  assert.equal(day.wait('a', 'p', 500, 0), 0);
  day.add('a', 'p', 90, 0);
  assert.equal(day.wait('a', 'p', 10, 1), 0);
  assert.equal(day.wait('a', 'p', 11, 1), DAY - 1);
  assert.equal(new DayLimits(0, 0).wait('a', 'p', 1e9, 0), 0);
});
