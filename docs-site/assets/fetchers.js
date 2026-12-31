// The search on the home page, and the filters on "Find a fetcher". Runs again after each instant page load.
(function () {
  var words = function (s) {
    return s.toLowerCase().replace(/ksi-/g, "").split(/\s+/).filter(Boolean);
  };
  var hit = function (text, w) {
    return w.every(function (x) {
      return text.indexOf(x) > -1;
    });
  };
  function home() {
    var i = document.getElementById("pf-q");
    if (!i || i.dataset.on) return;
    i.dataset.on = 1;
    var ul = document.getElementById("pf-hits"),
      data = null;
    function load() {
      return data
        ? Promise.resolve(data)
        : fetch(i.dataset.src)
            .then(function (r) {
              return r.json();
            })
            .then(function (d) {
              return (data = d);
            });
    }
    function el(t, c, x) {
      var e = document.createElement(t);
      if (c) e.className = c;
      if (x) e.textContent = x;
      return e;
    }
    function draw() {
      var w = words(i.value);
      if (!w.length) {
        ul.replaceChildren();
        return;
      }
      load().then(function (d) {
        if (!words(i.value).length) return;
        w = words(i.value);
        var m = d.filter(function (f) {
          return hit(f.s, w);
        });
        m.sort(function (a, b) {
          return hit(b.t.toLowerCase(), w) - hit(a.t.toLowerCase(), w);
        });
        var n = m.slice(0, 6).map(function (f) {
          var li = el("li"),
            a = el("a"),
            im = el("img");
          a.href = new URL(f.u, location.href).href; // full: the page address changes before the link goes
          im.src = f.l;
          im.alt = "";
          a.append(im, el("span", "", f.t), el("small", "", f.p));
          li.append(a);
          return li;
        });
        var li = el("li");
        if (m.length) {
          var a = el("a");
          a.href = new URL("find.html?q=" + encodeURIComponent(i.value), location.href).href;
          a.append(el("span"), el("span", "", "See all " + m.length + " matches"));
          li.append(a);
        } else {
          var p = el(
            "div",
            "none",
            "No fetcher matches. Try a service name, such as Okta, or a topic, such as encryption.",
          );
          li.append(p);
        }
        ul.replaceChildren.apply(ul, n.concat(li));
      });
    }
    i.addEventListener("input", draw);
    i.form.addEventListener("submit", function (e) {
      e.preventDefault();
      location.href = "find.html?q=" + encodeURIComponent(i.value);
    });
  }
  function find() {
    var f = document.getElementById("pf-filters");
    if (!f || f.dataset.on) return;
    f.dataset.on = 1;
    var rows = [].slice.call(document.querySelectorAll(".pf-row")),
      c = document.getElementById("pf-count"),
      e = f.elements,
      q = new URLSearchParams(location.search);
    ["q", "service", "ksi"].forEach(function (k) {
      if (q.get(k)) e[k].value = q.get(k);
    });
    function run() {
      var w = words(e.q.value),
        n = 0;
      rows.forEach(function (r) {
        var ok =
          hit(r.dataset.s, w) &&
          (!e.service.value || r.dataset.p === e.service.value) &&
          (!e.ksi.value || r.dataset.k.split(" ").indexOf(e.ksi.value) > -1);
        r.hidden = !ok;
        n += ok;
      });
      c.textContent = n
        ? n + (n === 1 ? " fetcher" : " fetchers")
        : "No fetcher matches. Remove a filter, or try a different word.";
      var p = new URLSearchParams();
      ["q", "service", "ksi"].forEach(function (k) {
        if (e[k].value) p.set(k, e[k].value);
      });
      history.replaceState(history.state, "", location.pathname + (p.toString() ? "?" + p : ""));
    }
    f.addEventListener("input", run);
    f.addEventListener("submit", function (x) {
      x.preventDefault();
    });
    document.getElementById("pf-list").addEventListener("click", function (x) {
      var b = x.target.closest("button[data-copy]");
      if (!b) return;
      navigator.clipboard.writeText(b.dataset.copy).then(function () {
        var t = b.textContent;
        b.textContent = "Copied";
        setTimeout(function () {
          b.textContent = t;
        }, 1500);
      });
    });
    run();
  }
  // "Show only" on the page of a release.
  function changes() {
    var f = document.getElementById("pf-changes-filter");
    if (!f || f.dataset.on) return;
    f.dataset.on = 1;
    var i = f.elements.only,
      c = document.getElementById("pf-changes-count"),
      groups = [].slice.call(document.querySelectorAll(".pf-group")),
      rows = [].slice.call(document.querySelectorAll(".pf-change")).map(function (e) {
        return { e: e, s: ((e.dataset.s || "") + " " + e.textContent).toLowerCase() };
      });
    i.value = new URLSearchParams(location.search).get("only") || "";
    function run() {
      var w = words(i.value),
        n = 0;
      rows.forEach(function (r) {
        r.e.hidden = !hit(r.s, w);
        n += !r.e.hidden;
      });
      document.querySelectorAll(".pf-fold").forEach(function (d) {
        d.hidden = !d.querySelector(".pf-change:not([hidden])");
        d.open = w.length > 0 && !d.hidden;
      });
      groups.forEach(function (g) {
        g.hidden = !g.querySelector(".pf-change:not([hidden])");
      });
      c.textContent = !w.length ? "" : n ? n + (n === 1 ? " match" : " matches") : "Nothing here matches. Try a different word.";
      var q = i.value ? "?only=" + encodeURIComponent(i.value) : "";
      history.replaceState(history.state, "", location.pathname + q + location.hash);
    }
    i.addEventListener("input", run);
    f.addEventListener("submit", function (x) {
      x.preventDefault();
    });
    if (i.value) run();
  }
  function start() {
    home();
    find();
    changes();
  }
  if (window.document$) document$.subscribe(start);
  else document.addEventListener("DOMContentLoaded", start);
})();
