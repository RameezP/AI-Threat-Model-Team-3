// Runs before the first paint, so the page never flashes the wrong theme.
// Only the theme name is read from localStorage (never a key).
(function () {
  var t = null;
  try { t = localStorage.getItem('trc.theme'); } catch (e) { t = null; }
  if (t !== 'light' && t !== 'dark') t = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', t);
})();
