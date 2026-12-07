// costcase.mjs — what one inventory of an estate's code costs by hand, and with the Quantum Map, in the buyer's own
// staff time and money. A figure is either the buyer's own input or comes from a named source or a measurement on the
// page (SOURCES); nothing here is a typed-in result. Code is compared with code: the outside services the code calls
// are left out, since probing one by hand is a single command and the map saves little there.
//
//   costCase(input) → { inputs, manual, mapped, saving, breakEvenMinutes, breakEvenRows }
//
// By hand, an inventory of one repository is the lines a person reads, at a review rate. With the map, it is the rows
// the map reports from that code, each checked by a person: the map does the reading, not the checking. A later check
// covers only the share of the code that changed. breakEvenMinutes is the time per row, and breakEvenRows the rows per
// repository, at which both cost the same.
// Pure and total: a missing, negative or non-numeric input takes its default; nothing here throws.

/** where each default comes from: a source the page names, a measurement on this page, or the buyer's own figure */
export const SOURCES = Object.freeze({
  dayRate: 'IT Jobs Watch: UK median contract day rate in adverts citing Cryptography, £575, six months to 7 December 2026 (91 rates; advertised rates, not pay); for your own staff, put in their loaded day cost',
  reviewRate: 'FS-ISAC PQC Working Group, Infrastructure Inventory paper (2023): at most 400 lines of code an hour for a review to stay accurate, citing studies (a recommended ceiling, not a measured speed)',
  linesPerRepo: 'measured: the 29 files of konomium-vault the scanner reads hold 6,053 lines; use the lines your people would actually read',
  rowsPerRepo: 'measured: the map reports 4 rows from konomium-vault’s own code (a small repository: one with more cryptography reports more)',
  minutesPerRow: 'your estimate of the minutes a person takes to check one row (10 is an example)',
  repos: 'your number of repositories (40 is an example)',
  checksPerYear: 'how often you check (1: one inventory)',
  years: 'over how many years (1: one inventory)',
  changeShare: 'the share of the code, in per cent, that changes between checks (25 is an example)',
  hoursPerDay: 'a standard 7.5-hour working day',
});
export const DEFAULTS = Object.freeze({ repos: 40, linesPerRepo: 6053, reviewRate: 400, rowsPerRepo: 4, minutesPerRow: 10, checksPerYear: 1, years: 1, changeShare: 25, dayRate: 575, hoursPerDay: 7.5 });

const num = (x, d) => (typeof x === 'number' && Number.isFinite(x) && x >= 0 ? x : d);
const round = (x) => Math.round(x * 100) / 100;
// one side: the first inventory in full, then every later check over the changed share only, in days and pounds
const side = (first, i) => {
  const later = Math.max(0, i.checksPerYear * i.years - 1), hours = first * (1 + (later * i.changeShare) / 100), days = hours / i.hoursPerDay;
  return { hoursFirst: round(first), hours: round(hours), days: round(days), pounds: Math.round(days * i.dayRate) };
};

/** costCase(input) → the same estate's code inventoried by hand and with the map, over the same checks */
export function costCase(input) {
  const raw = input !== null && typeof input === 'object' ? input : {};
  const i = Object.fromEntries(Object.keys(DEFAULTS).map((k) => [k, num(raw[k], DEFAULTS[k])]));
  // a rate or a day of zero would divide by nothing, and a share is at most all of the code
  if (i.reviewRate === 0) i.reviewRate = DEFAULTS.reviewRate;
  if (i.hoursPerDay === 0) i.hoursPerDay = DEFAULTS.hoursPerDay;
  i.changeShare = Math.min(100, i.changeShare);
  const readHours = i.linesPerRepo / i.reviewRate, manual = side(i.repos * readHours, i), mapped = side((i.repos * i.rowsPerRepo * i.minutesPerRow) / 60, i);
  const hours = round(manual.hours - mapped.hours);
  return {
    inputs: i, manual, mapped,
    saving: { hours, days: round(hours / i.hoursPerDay), pounds: manual.pounds - mapped.pounds, share: manual.hours > 0 ? Math.round((100 * hours) / manual.hours) : 0 },
    breakEvenMinutes: i.rowsPerRepo > 0 ? Math.round((readHours * 60) / i.rowsPerRepo) : null,
    breakEvenRows: i.minutesPerRow > 0 ? Math.round((readHours * 60) / i.minutesPerRow) : null,
  };
}

export default Object.freeze({ SOURCES, DEFAULTS, costCase });
