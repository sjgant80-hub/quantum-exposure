// The brochure's saving (src/costcase.mjs): by hand is lines read at review speed, with the map is rows checked by a
// person; both repeated per check and per year, in hours, staff days and pounds. Every default carries its source.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import K from '../src/costcase.mjs';

test('the worked example: the defaults, each with its source', () => {
  assert.deepEqual(Object.keys(K.SOURCES).sort(), Object.keys(K.DEFAULTS).sort(), 'every default says where it comes from');
  const r = K.costCase({});
  assert.deepEqual(r.inputs, K.DEFAULTS);
  assert.deepEqual(r.manual, { hoursPerInventory: 605.3, hoursPerYear: 2421.2, hours: 9684.8, days: 1291.31, pounds: 742501 });
  assert.deepEqual(r.mapped, { hoursPerInventory: 156, hoursPerYear: 624, hours: 2496, days: 332.8, pounds: 191360 });
  assert.deepEqual(r.saving, { hours: 7188.8, days: 958.51, pounds: 551141, share: 74 });
  assert.ok(Object.isFrozen(K.DEFAULTS) && Object.isFrozen(K.SOURCES) && Object.isFrozen(K));
});

test('each input moves its own side, and only that', () => {
  const one = { repos: 1, linesPerRepo: 800, reviewRate: 400, rowsPerRepo: 10, minutesPerRow: 6, rechecksPerYear: 2, years: 3, dayRate: 600, hoursPerDay: 8 };
  const r = K.costCase(one);
  assert.deepEqual(r.manual, { hoursPerInventory: 2, hoursPerYear: 4, hours: 12, days: 1.5, pounds: 900 });
  assert.deepEqual(r.mapped, { hoursPerInventory: 1, hoursPerYear: 2, hours: 6, days: 0.75, pounds: 450 });
  assert.deepEqual(r.saving, { hours: 6, days: 0.75, pounds: 450, share: 50 });
  assert.equal(K.costCase({ ...one, linesPerRepo: 1600 }).mapped.hours, 6, 'lines move only the manual side');
  assert.equal(K.costCase({ ...one, minutesPerRow: 12 }).manual.hours, 12, 'minutes per row move only the mapped side');
  assert.equal(K.costCase({ ...one, rowsPerRepo: 20 }).mapped.hours, 12);
  assert.equal(K.costCase({ ...one, reviewRate: 200 }).manual.hours, 24);
  assert.equal(K.costCase({ ...one, repos: 3 }).manual.hours, 36);
  assert.equal(K.costCase({ ...one, years: 1 }).manual.hours, 4);
  assert.equal(K.costCase({ ...one, rechecksPerYear: 1 }).manual.hours, 6);
});

test('a map that costs more than reading shows a negative saving, said plainly', () => {
  const r = K.costCase({ repos: 1, linesPerRepo: 400, reviewRate: 400, rowsPerRepo: 60, minutesPerRow: 2, rechecksPerYear: 1, years: 1, dayRate: 750, hoursPerDay: 7.5 });
  assert.deepEqual(r.saving, { hours: -1, days: -0.13, pounds: -100, share: -100 });
});

test('nothing to inventory: no saving, no division by nothing', () => {
  assert.deepEqual(K.costCase({ repos: 0 }).saving, { hours: 0, days: 0, pounds: 0, share: 0 });
  assert.deepEqual(K.costCase({ linesPerRepo: 0, rowsPerRepo: 0 }).saving, { hours: 0, days: 0, pounds: 0, share: 0 });
  assert.equal(K.costCase({ reviewRate: 0 }).inputs.reviewRate, 400, 'a review rate of nothing takes the sourced rate');
  assert.equal(K.costCase({ hoursPerDay: 0 }).inputs.hoursPerDay, 7.5);
  assert.equal(K.costCase({ dayRate: 0 }).saving.pounds, 0, 'a day rate of nothing is a real input: no money, the hours stand');
  assert.equal(K.costCase({ dayRate: 0 }).saving.hours, 7188.8);
});

test('wrong input takes the default, and nothing throws', () => {
  for (const bad of [null, undefined, 7, 'x', [], () => 1, true]) assert.deepEqual(K.costCase(bad).inputs, K.DEFAULTS, String(bad));
  const r = K.costCase({ repos: -3, linesPerRepo: NaN, minutesPerRow: Infinity, years: '4', dayRate: null });
  assert.deepEqual(r.inputs, K.DEFAULTS);
  assert.equal(K.costCase({ repos: 2.5 }).inputs.repos, 2.5, 'a fraction is a number');
});
