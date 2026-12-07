// costcase.mjs — what it costs to map an estate's cryptography by hand, and with the Quantum Map, in the buyer's own
// staff time and money. A figure is either the buyer's own input or comes from a named source (SOURCES); nothing here
// is a typed-in result. The map does not remove the people: it removes the reading. A person still checks every row
// it reports, and that time is counted.
//
//   costCase(input) → { inputs, manual, mapped, saving }   amounts in hours, staff days and pounds
//
// By hand, one inventory of one repository is its lines of code read at a review rate. With the map, it is the rows
// the map reports, each checked by a person. Both are repeated as often as the estate is checked, for as many years.
// Pure and total: a missing, negative or non-numeric input takes its default; nothing here throws.

/** where each default comes from: a source the page names, a measurement on this page, or the buyer's own figure */
export const SOURCES = Object.freeze({
  dayRate: 'IT Jobs Watch: UK median contract day rate for roles citing Cryptography, £575, six months to 7 December 2026 (91 rates)',
  reviewRate: 'FS-ISAC PQC Working Group, Infrastructure Inventory paper (2023): manual review reaches at most 400 lines of code an hour',
  linesPerRepo: 'measured: the 29 files of konomium-vault the scanner reads hold 6,053 lines',
  rowsPerRepo: 'measured: the sealed run maps konomium-vault to 78 rows',
  years: 'to 1 January 2031, the date the NCSC sets for the highest-priority migration',
  hoursPerDay: 'a standard 7.5-hour working day',
  repos: 'your number of repositories (40 is an example)',
  minutesPerRow: 'your estimate of the minutes one person takes to check one row (3 is an example)',
  rechecksPerYear: 'how often you check again, since every inventory goes stale as code changes (4 is an example)',
});
export const DEFAULTS = Object.freeze({ repos: 40, linesPerRepo: 6053, reviewRate: 400, rowsPerRepo: 78, minutesPerRow: 3, rechecksPerYear: 4, years: 4, dayRate: 575, hoursPerDay: 7.5 });

const num = (x, d) => (typeof x === 'number' && Number.isFinite(x) && x >= 0 ? x : d);
const round = (x) => Math.round(x * 100) / 100;
// one side of the comparison: the hours one inventory takes, repeated per check and per year, in days and pounds
const side = (hoursEach, i) => {
  const perYear = hoursEach * i.rechecksPerYear, hours = perYear * i.years, days = hours / i.hoursPerDay;
  return { hoursPerInventory: round(hoursEach), hoursPerYear: round(perYear), hours: round(hours), days: round(days), pounds: Math.round(days * i.dayRate) };
};

/** costCase(input) → the same estate inventoried by hand and with the map, over the same checks and years */
export function costCase(input) {
  const raw = input !== null && typeof input === 'object' ? input : {};
  const i = Object.fromEntries(Object.keys(DEFAULTS).map((k) => [k, num(raw[k], DEFAULTS[k])]));
  // a rate or a day of zero would divide by nothing: those two take their defaults
  if (i.reviewRate === 0) i.reviewRate = DEFAULTS.reviewRate;
  if (i.hoursPerDay === 0) i.hoursPerDay = DEFAULTS.hoursPerDay;
  const manual = side((i.repos * i.linesPerRepo) / i.reviewRate, i), mapped = side((i.repos * i.rowsPerRepo * i.minutesPerRow) / 60, i);
  const hours = round(manual.hours - mapped.hours);
  return { inputs: i, manual, mapped, saving: { hours, days: round(hours / i.hoursPerDay), pounds: manual.pounds - mapped.pounds, share: manual.hours > 0 ? Math.round((100 * hours) / manual.hours) : 0 } };
}

export default Object.freeze({ SOURCES, DEFAULTS, costCase });
