// Shows times in the browser's local time and refreshes only the changing part of the page.
// Every 5 s, one request at a time, never while the tab is hidden or a button request runs.
// New HTML is parsed with DOMParser, never written as raw HTML; the server escaped all text.
(function () {
  "use strict";
  var INTERVAL = 5000;
  var live = document.getElementById("live");
  var status = document.getElementById("refresh-status");
  var timer = null;
  var running = false;     // a refresh request is on its way
  var busy = false;        // a button (Approve / Deny) request is on its way
  var last = null;

  function localTimes(root) {
    root.querySelectorAll("time[datetime]").forEach(function (el) {
      var d = new Date(el.getAttribute("datetime"));
      if (!isNaN(d.getTime())) { el.textContent = d.toLocaleString(); }
    });
  }

  function schedule() {
    clearTimeout(timer);
    timer = null;
    if (!document.hidden && !busy && live) { timer = setTimeout(refresh, INTERVAL); }
  }

  function refresh() {
    if (running || busy || document.hidden || !live) { return; }
    running = true;
    fetch(live.getAttribute("data-part") + window.location.search,
          { cache: "no-store", credentials: "same-origin" })
      .then(function (r) {
        if (!r.ok) { throw new Error("HTTP " + r.status); }
        var n = r.headers.get("X-Waiting");
        var count = document.getElementById("waiting-count");
        if (count && n !== null && /^\d+$/.test(n)) { count.textContent = n; }
        return r.text();
      })
      .then(function (html) {
        if (status) { status.textContent = ""; }
        if (busy || html === last) { return; }
        last = html;
        var fresh = new DOMParser().parseFromString(html, "text/html").getElementById("live");
        if (fresh) {
          localTimes(fresh);
          live.replaceWith(fresh);
          live = fresh;
        }
      })
      .catch(function () {
        if (status) { status.textContent = "refresh failed, trying again"; }
      })
      .then(function () { running = false; schedule(); });
  }

  // A button stops the refresh until its page has loaded
  document.addEventListener("submit", function (e) {
    if ((e.target.getAttribute("method") || "").toLowerCase() !== "post") { return; }
    busy = true;
    clearTimeout(timer);
    var row = e.target.closest("tr") || e.target;      // Approve and Deny of the same request
    row.querySelectorAll("button").forEach(function (b) { b.disabled = true; });
  });

  document.addEventListener("visibilitychange", function () {
    if (document.hidden) { clearTimeout(timer); timer = null; } else { refresh(); }
  });

  localTimes(document);
  schedule();
})();
