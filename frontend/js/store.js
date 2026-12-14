// Browser preferences and lightweight UI state.
// Theme and reviewer name are stored in localStorage; active use case / tab in sessionStorage.

const mem = new Map();
const read = (storage, key) => {
  try { return storage.getItem(key) ?? ''; } catch { return mem.get(key) ?? ''; }
};
const write = (storage, key, value) => {
  try { storage.setItem(key, value); } catch { mem.set(key, value); }
};

export const prefs = {
  get theme() { return read(localStorage, 'trc.theme'); },
  set theme(v) { write(localStorage, 'trc.theme', v); },
  get reviewer() { return read(localStorage, 'team3.reviewer'); },
  set reviewer(v) { write(localStorage, 'team3.reviewer', v); },
  get useCase() { return read(sessionStorage, 'team3.uc') || 'UC-01'; },
  set useCase(v) { write(sessionStorage, 'team3.uc', v); },
  get useCaseTab() { return read(sessionStorage, 'team3.uc_tab') || 'overview'; },
  set useCaseTab(v) { write(sessionStorage, 'team3.uc_tab', v); },
  get lastJobId() { return read(sessionStorage, 'team3.last_job'); },
  set lastJobId(v) { write(sessionStorage, 'team3.last_job', v); },
};

export const search = {
  q: '',
  set(v) {
    this.q = v;
    window.dispatchEvent(new CustomEvent('trc:search', { detail: v }));
  },
};
