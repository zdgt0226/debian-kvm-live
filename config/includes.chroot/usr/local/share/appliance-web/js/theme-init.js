// M5a: theme bootstrap extracted from the index.html inline <script> so the
// CSP `script-src 'self'` stays strict (no 'unsafe-inline'). Loaded as
// <script src="/static/js/theme-init.js"></script> in <head> before any
// stylesheet-dependent paint, applying the stored light/dark theme and the
// matching <meta name="theme-color"> value. Must stay dependency-free and
// synchronous (classic script, no modules) to avoid a flash of wrong theme.
(function () {
  var t = localStorage.getItem("appliance_theme");
  if (t === "light" || t === "dark") {
    document.documentElement.dataset.theme = t;
    var m = document.getElementById("metaThemeColor");
    if (m) m.content = t === "light" ? "#faf4ed" : "#232136";
  }
})();
