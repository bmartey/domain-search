/* Loaded in <head> before the page paints: apply the saved theme, otherwise follow the system setting. */
(function () {
  var t; try { t = localStorage.getItem("ds-theme"); } catch (e) {}
  if (t !== "light" && t !== "dark") t = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  document.documentElement.dataset.theme = t;
})();
