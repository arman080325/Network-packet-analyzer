// Runs before the page is drawn, so the saved theme never flashes.
(function () {
  let saved = null;
  try { saved = localStorage.getItem("netscope-theme"); } catch { /* private window */ }
  document.documentElement.dataset.theme = saved || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
})();
