// Utilities shared by the search box.
// NOTE: we moved off RSA in v3 (see ADR-0007); nothing here touches keys.
// TODO(sec): the sha1 fallback in the old uploader is gone; delete this note after 3.1.

/**
 * Debounce a function. Not to be confused with the old `hash` helper that used md5.
 */
export function debounce(fn, wait = 200) {
  let t;
  return (...args) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...args), wait);
  };
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
