// The brochure's saving (src/costcase.mjs): code compared with code. By hand is the lines a person reads at review
// speed; with the map is the rows it reports from the code, each checked by a person; later checks cover the changed
// share only; the break-even is the minutes per row at which both cost the same. Every default carries its source.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import K from '../src/costcase.mjs';

test('the worked example: one inventory at the measured size, each default with its source', () => {
  assert.deepEqual(Object.keys(K.SOURCES).sort(), Object.keys(K.DEFAULTS).sort(), 'every default says where it comes from');
  const r = K.costCase({});
  assert.deepEqual(r.inputs, K.DEFAULTS);
  assert.deepEqual(r.manual, { hoursFirst: 605.3, hours: 605.3, days: 80.71, pounds: 46406 });
  assert.deepEqual(r.mapped, { hoursFirst: 26.67, hours: 26.67, days: 3.56, pounds: 2044 });
  assert.deepEqual(r.saving, { hours: 578.63, days: 77.15, pounds: 44362, share: 96 });
  assert.equal(r.breakEvenMinutes, 227);
  assert.equal(r.breakEvenRows, 91, 'at 10 minutes a row, 15.1 hours of reading is 91 rows');
  assert.ok(Object.isFrozen(K.DEFAULTS) && Object.isFrozen(K.SOURCES) && Object.isFrozen(K));
});

test('later checks cover only the changed share, on both sides', () => {
  const one = { repos: 1, linesPerRepo: 800, reviewRate: 400, rowsPerRepo: 6, minutesPerRow: 5, checksPerYear: 4, years: 2, changeShare: 50, dayRate: 600, hoursPerDay: 8 };
  const r = K.costCase(one);
  assert.deepEqual(r.manual, { hoursFirst: 2, hours: 9, days: 1.13, pounds: 675 });
  assert.deepEqual(r.mapped, { hoursFirst: 0.5, hours: 2.25, days: 0.28, pounds: 169 });
  assert.deepEqual(r.saving, { hours: 6.75, days: 0.84, pounds: 506, share: 75 });
  assert.equal(r.breakEvenMinutes, 20, '2 hours of reading over 6 rows');
  assert.equal(r.breakEvenRows, 24, '2 hours of reading at 5 minutes a row');
  assert.equal(K.costCase({ ...one, minutesPerRow: 0 }).breakEvenRows, null, 'a row that takes no time never costs more');
  assert.equal(K.costCase({ ...one, changeShare: 0 }).manual.hours, 2, 'nothing changed: only the first inventory');
  assert.equal(K.costCase({ ...one, changeShare: 100 }).manual.hours, 16, 'all of it changed: every check in full');
  assert.equal(K.costCase({ ...one, changeShare: 250 }).inputs.changeShare, 100, 'a share is at most all of the code');
  assert.equal(K.costCase({ ...one, checksPerYear: 0 }).manual.hours, 2, 'no later checks: the first inventory alone');
  assert.equal(K.costCase({ ...one, years: 0 }).manual.hours, 2);
  assert.equal(K.costCase({ ...one, checksPerYear: 1, years: 1 }).manual.hours, 2, 'one check is the first inventory');
  assert.equal(K.costCase({ ...one, checksPerYear: 1, years: 2 }).manual.hours, 3, 'a second check reads the changed half');
});

test('each input moves its own side, and only that', () => {
  const one = { repos: 1, linesPerRepo: 800, reviewRate: 400, rowsPerRepo: 6, minutesPerRow: 5, checksPerYear: 1, years: 1, changeShare: 50, dayRate: 600, hoursPerDay: 8 };
  assert.equal(K.costCase({ ...one, linesPerRepo: 1600 }).mapped.hours, 0.5, 'lines move only the hand side');
  assert.equal(K.costCase({ ...one, linesPerRepo: 1600 }).manual.hours, 4);
  assert.equal(K.costCase({ ...one, minutesPerRow: 10 }).manual.hours, 2, 'minutes per row move only the map side');
  assert.equal(K.costCase({ ...one, minutesPerRow: 10 }).mapped.hours, 1);
  assert.equal(K.costCase({ ...one, rowsPerRepo: 12 }).mapped.hours, 1);
  assert.equal(K.costCase({ ...one, reviewRate: 200 }).manual.hours, 4);
  assert.equal(K.costCase({ ...one, repos: 3 }).manual.hours, 6);
  assert.equal(K.costCase({ ...one, repos: 3 }).mapped.hours, 1.5);
  assert.equal(K.costCase({ ...one, dayRate: 1200 }).manual.pounds, 300);
  assert.equal(K.costCase({ ...one, hoursPerDay: 4 }).manual.days, 0.5);
});

test('a map slower than reading shows a negative saving, said plainly; the break-even says where', () => {
  const r = K.costCase({ repos: 1, linesPerRepo: 400, reviewRate: 400, rowsPerRepo: 6, minutesPerRow: 20, checksPerYear: 1, years: 1, changeShare: 0, dayRate: 750, hoursPerDay: 7.5 });
  assert.deepEqual(r.saving, { hours: -1, days: -0.13, pounds: -100, share: -100 });
  assert.equal(r.breakEvenMinutes, 10);
});

test('nothing to inventory, or nothing found: no division by nothing', () => {
  assert.deepEqual(K.costCase({ repos: 0 }).saving, { hours: 0, days: 0, pounds: 0, share: 0 });
  assert.equal(K.costCase({ rowsPerRepo: 0 }).breakEvenMinutes, null, 'no rows: the map never costs more');
  assert.equal(K.costCase({ rowsPerRepo: 0 }).mapped.hours, 0);
  assert.deepEqual(K.costCase({ linesPerRepo: 0, rowsPerRepo: 0 }).saving, { hours: 0, days: 0, pounds: 0, share: 0 });
  assert.equal(K.costCase({ reviewRate: 0 }).inputs.reviewRate, 400, 'a review rate of nothing takes the sourced rate');
  assert.equal(K.costCase({ hoursPerDay: 0 }).inputs.hoursPerDay, 7.5);
  assert.equal(K.costCase({ dayRate: 0 }).saving.pounds, 0, 'a day rate of nothing is a real input: no money, the hours stand');
  assert.equal(K.costCase({ dayRate: 0 }).saving.hours, 578.63);
});

test('wrong input takes the default, and nothing throws', () => {
  for (const bad of [null, undefined, 7, 'x', [], () => 1, true]) assert.deepEqual(K.costCase(bad).inputs, K.DEFAULTS, String(bad));
  const r = K.costCase({ repos: -3, linesPerRepo: NaN, minutesPerRow: Infinity, years: '4', dayRate: null });
  assert.deepEqual(r.inputs, K.DEFAULTS);
  assert.equal(K.costCase({ repos: 2.5 }).inputs.repos, 2.5, 'a fraction is a number');
});
