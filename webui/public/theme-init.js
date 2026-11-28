(function () {
  try {
    var saved = localStorage.getItem("crabdns_theme");
    var isDark = saved ? saved === "dark" : true;
    document.documentElement.classList.toggle("dark", isDark);
    document.documentElement.dataset.theme = isDark ? "dark" : "light";
  } catch (_) {}
})();
