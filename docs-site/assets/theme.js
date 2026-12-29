// Dark logos and diagrams follow the site's switch, not only the system setting.
(function () {
  function sync() {
    var d = document.body.getAttribute("data-md-color-scheme") === "slate";
    document.querySelectorAll("picture source").forEach(function (s) {
      if (/dark/.test(s.dataset.m || (s.dataset.m = s.media))) s.media = d ? "all" : "not all";
    });
  }
  sync();
  if (window.document$) document$.subscribe(sync);
  new MutationObserver(sync).observe(document.body, {
    attributes: true,
    attributeFilter: ["data-md-color-scheme"],
  });
})();
