(function () {
  "use strict";

  var BREACHES_URL = "https://eyeeh-data.titanhold.ca/v1/breaches.json";
  var THEME_STORAGE_KEY = "eyeeh-theme";
  var CONTROL_OR_SLASH_RE = /[\u0000-\u001f\u007f\\]/;

  var SOURCE_LABELS = {
    hibp: "HIBP (CC BY 4.0)",
    xposedornot: "XposedOrNot",
    ransomfeed: "Ransomfeed",
    ransomware_live: "Ransomware.live",
    ransomlook_leaks: "RansomLook (CIRCL)",
    databreaches: "DataBreaches.net",
    therecord: "The Record",
    cccs: "CCCS Alert",
    oipc_ab: "OIPC Alberta",
    cisa_kev: "CISA KEV"
  };

  var VERIFICATION_META = {
    confirmed_breach: { label: "Confirmed Breach", cls: "verif-pill--breach" },
    data_leak: { label: "Indexed Data Leak", cls: "verif-pill--leak" },
    ransomware_claim: { label: "Ransomware Claim (Unverified)", cls: "verif-pill--claim" },
    regulator_notice: { label: "Regulator Notice", cls: "verif-pill--regulator" },
    cyber_advisory: { label: "Federal Advisory", cls: "verif-pill--advisory" },
    exploited_cve: { label: "Actively Exploited CVE", cls: "verif-pill--cve" }
  };

  function safeHttpsUrl(raw) {
    if (typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed || trimmed.length > 2048 || CONTROL_OR_SLASH_RE.test(trimmed)) return null;
    try {
      var parsed = new URL(trimmed);
      if (parsed.protocol !== "https:" || parsed.username || parsed.password) return null;
      if (parsed.port && parsed.port !== "443") return null;
      return parsed.href;
    } catch (_err) {
      return null;
    }
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs && typeof attrs === "object") {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i += 1) {
        var k = keys[i];
        var v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === "href") {
          var safe = safeHttpsUrl(String(v));
          if (!safe) continue;
          node.setAttribute(k, safe);
        } else {
          node.setAttribute(k, v === true ? "" : String(v));
        }
      }
    }
    if (children !== null && children !== undefined) {
      var list = Array.isArray(children) ? children : [children];
      for (var j = 0; j < list.length; j += 1) {
        var child = list[j];
        if (child === null || child === undefined || child === false) continue;
        if (typeof child === "string" || typeof child === "number") {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function readTheme() {
    try {
      var v = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (v === "light" || v === "dark" || v === "system") return v;
    } catch (_err) { /* ignore */ }
    return "system";
  }

  function saveTheme(v) {
    try {
      if (v === "system") window.localStorage.removeItem(THEME_STORAGE_KEY);
      else window.localStorage.setItem(THEME_STORAGE_KEY, v);
    } catch (_err) { /* ignore */ }
  }

  function applyTheme(choice, btns) {
    var theme = choice === "light" || choice === "dark" ? choice : "system";
    if (theme === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", theme);
    for (var i = 0; i < btns.length; i += 1) {
      btns[i].setAttribute("aria-pressed", btns[i].getAttribute("data-theme-choice") === theme ? "true" : "false");
    }
  }

  function parseHash() {
    var out = { cat: "all", src: "all", sev: "all", q: "" };
    try {
      var params = new URLSearchParams(window.location.hash.replace(/^#/, ""));
      if (params.get("cat")) out.cat = params.get("cat");
      if (params.get("src")) out.src = params.get("src");
      if (params.get("sev")) out.sev = params.get("sev");
      if (params.get("q")) out.q = params.get("q").slice(0, 80);
    } catch (_err) { /* ignore */ }
    return out;
  }

  function writeHash(f) {
    var p = new URLSearchParams();
    if (f.cat && f.cat !== "all") p.set("cat", f.cat);
    if (f.src && f.src !== "all") p.set("src", f.src);
    if (f.sev && f.sev !== "all") p.set("sev", f.sev);
    if (f.q && f.q.trim()) p.set("q", f.q.trim());
    var s = p.toString();
    try {
      window.history.replaceState(null, "", window.location.pathname + (s ? "#" + s : ""));
    } catch (_err) { /* ignore */ }
  }

  function formatDate(iso) {
    if (!iso) return "—";
    var ms = Date.parse(String(iso));
    if (!Number.isFinite(ms) || ms <= 0) return "—";
    try {
      return new Intl.DateTimeFormat("en-CA", {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        timeZoneName: "short"
      }).format(new Date(ms));
    } catch (_err) {
      return String(iso);
    }
  }

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  var state = {
    items: [],
    counts: {},
    generatedAt: null,
    loaded: false,
    error: false,
    filters: parseHash()
  };

  var refs = {};

  function matches(item) {
    var f = state.filters;
    var verif = item.verification || "confirmed_breach";
    if (f.cat === "canadian" && !item.is_canadian) return false;
    if (f.cat === "confirmed_breach" && verif !== "confirmed_breach" && verif !== "data_leak") return false;
    if (f.cat === "ransomware_claim" && verif !== "ransomware_claim") return false;
    if (f.cat === "advisories_kev" && verif !== "cyber_advisory" && verif !== "regulator_notice" && verif !== "exploited_cve") return false;
    if (f.src !== "all") {
      var inCorrob = Array.isArray(item.corroborated_by) && item.corroborated_by.indexOf(f.src) !== -1;
      if (item.source !== f.src && !inCorrob) return false;
    }
    if (f.sev !== "all" && item.severity !== f.sev) return false;
    if (f.q && f.q.trim()) {
      var needle = f.q.trim().toLowerCase();
      var hay = [
        item.entity_name || "",
        item.domain || "",
        item.title || "",
        item.summary || "",
        item.sector || "",
        item.source || "",
        Array.isArray(item.corroborated_by) ? item.corroborated_by.join(" ") : "",
        Array.isArray(item.data_classes) ? item.data_classes.join(" ") : ""
      ].join(" ").toLowerCase();
      if (hay.indexOf(needle) === -1) return false;
    }
    return true;
  }

  function render() {
    refs.kpiCanadian.textContent = String(state.counts.canadian_total || 0);
    refs.kpiConfirmed.textContent = String((state.counts.confirmed_breaches || 0) + (state.counts.data_leaks || 0));
    refs.kpiClaims.textContent = String(state.counts.ransomware_claims || 0);
    refs.kpiAdvisories.textContent = String((state.counts.cyber_advisories || 0) + (state.counts.exploited_cves || 0));
    refs.lastUpdated.textContent = formatDate(state.generatedAt);

    for (var c = 0; c < refs.catBtns.length; c += 1) {
      refs.catBtns[c].setAttribute("aria-pressed", refs.catBtns[c].getAttribute("data-cat") === state.filters.cat ? "true" : "false");
    }
    refs.sourceSelect.value = state.filters.src;
    refs.severitySelect.value = state.filters.sev;
    if (refs.searchInput.value !== state.filters.q) refs.searchInput.value = state.filters.q;
    refs.clearBtn.hidden = (
      state.filters.cat === "all" &&
      state.filters.src === "all" &&
      state.filters.sev === "all" &&
      !state.filters.q.trim()
    );

    clearNode(refs.list);
    if (!state.loaded) {
      refs.resultsCount.textContent = "Loading breaches & advisories\u2026";
      refs.list.appendChild(el("p", { class: "empty-state" }, "Loading Canadian and global breach & cyber advisory entries\u2026"));
      return;
    }
    if (state.error) {
      refs.resultsCount.textContent = "Feed unreachable";
      refs.list.appendChild(el("p", { class: "empty-state" }, "Unable to load /v1/breaches.json right now. Use the source links below."));
      return;
    }

    var visible = state.items.filter(matches);
    refs.resultsCount.textContent = "Showing " + visible.length + " of " + state.items.length + " entries";
    if (visible.length === 0) {
      refs.list.appendChild(el("p", { class: "empty-state" }, "No entries match your active filters."));
      return;
    }

    for (var i = 0; i < visible.length; i += 1) {
      var b = visible[i];
      var sev = b.severity === "critical" || b.severity === "high" || b.severity === "medium" ? b.severity : "low";
      var vm = VERIFICATION_META[b.verification] || VERIFICATION_META.confirmed_breach;
      var srcLabel = SOURCE_LABELS[b.source] || b.source || "Source";
      var metaParts = [srcLabel];
      if (Array.isArray(b.corroborated_by) && b.corroborated_by.length > 0) {
        var extraLabels = b.corroborated_by.map(function (sk) {
          return SOURCE_LABELS[sk] || String(sk);
        });
        metaParts.push("Also on: " + extraLabels.join(", "));
      }
      if (b.domain) metaParts.push(b.domain);
      if (b.sector && b.sector.indexOf("Ransomware Leak Claim") === -1 && b.sector !== "Canadian Entity Breach" && b.sector !== "Indexed Data Leak (Canada)") {
        metaParts.push(b.sector);
      }
      if (b.breach_date) metaParts.push(b.breach_date);
      if (typeof b.pwn_count === "number" && b.pwn_count > 0) {
        metaParts.push(b.pwn_count.toLocaleString("en-CA") + " accounts");
      }
      var safeRef = safeHttpsUrl(b.reference_url);
      var classes = Array.isArray(b.data_classes) ? b.data_classes.slice(0, 8) : [];
      var pillRow = [
        el("span", { class: "verif-pill " + vm.cls }, vm.label),
        el("span", { class: "source-pill" }, sev.toUpperCase())
      ];
      if (b.is_canadian) {
        pillRow.push(el("span", { class: "badge-ca" }, "Canada"));
      }
      refs.list.appendChild(
        el("article", { class: "breach-card breach-card--" + sev }, [
          el("h3", { class: "incident-title" }, b.title || b.entity_name || "Security notice"),
          el("div", { class: "card-network-row" }, pillRow),
          el("p", { class: "breach-meta" }, metaParts.join(" \u00B7 ")),
          b.summary ? el("p", { class: "incident-summary" }, b.summary) : null,
          b.ai_summary ? el("p", { class: "ai-analysis-text" }, "AI takeaway: " + b.ai_summary) : null,
          classes.length > 0
            ? el("div", { class: "data-class-row" }, classes.map(function (cls) {
                return el("span", { class: "data-class-chip" }, String(cls));
              }))
            : null,
          safeRef
            ? el("p", { class: "breach-meta" }, el("a", {
                href: safeRef,
                target: "_blank",
                rel: "noopener noreferrer"
              }, b.source === "hibp" ? "View on Have I Been Pwned" : "View source notice"))
            : null
        ])
      );
    }
  }

  function loadData() {
    refs.refreshBtn.disabled = true;
    window.fetch(BREACHES_URL, { method: "GET" })
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        state.items = data && Array.isArray(data.breaches) ? data.breaches : [];
        state.counts = data && data.counts && typeof data.counts === "object" ? data.counts : {};
        state.generatedAt = data && data.generated_at ? data.generated_at : null;
        state.error = false;
        state.loaded = true;
        render();
      })
      .catch(function () {
        state.items = [];
        state.counts = {};
        state.error = true;
        state.loaded = true;
        render();
      })
      .finally(function () {
        refs.refreshBtn.disabled = false;
      });
  }

  function init() {
    refs.themeBtns = document.querySelectorAll(".theme-btn[data-theme-choice]");
    refs.catBtns = document.querySelectorAll(".cat-btn[data-cat]");
    refs.kpiCanadian = document.getElementById("kpi-canadian");
    refs.kpiConfirmed = document.getElementById("kpi-confirmed");
    refs.kpiClaims = document.getElementById("kpi-claims");
    refs.kpiAdvisories = document.getElementById("kpi-advisories");
    refs.sourceSelect = document.getElementById("source-filter");
    refs.severitySelect = document.getElementById("severity-filter");
    refs.searchInput = document.getElementById("breach-search");
    refs.refreshBtn = document.getElementById("breach-refresh-btn");
    refs.clearBtn = document.getElementById("breach-clear-btn");
    refs.resultsCount = document.getElementById("breach-results-count");
    refs.list = document.getElementById("breaches-list");
    refs.lastUpdated = document.getElementById("breach-last-updated");

    applyTheme(readTheme(), refs.themeBtns);
    for (var t = 0; t < refs.themeBtns.length; t += 1) {
      refs.themeBtns[t].addEventListener("click", function (ev) {
        var c = ev.currentTarget.getAttribute("data-theme-choice");
        saveTheme(c);
        applyTheme(c, refs.themeBtns);
      });
    }
    for (var c = 0; c < refs.catBtns.length; c += 1) {
      refs.catBtns[c].addEventListener("click", function (ev) {
        state.filters.cat = ev.currentTarget.getAttribute("data-cat") || "all";
        writeHash(state.filters);
        render();
      });
    }
    refs.sourceSelect.addEventListener("change", function () {
      state.filters.src = refs.sourceSelect.value || "all";
      writeHash(state.filters);
      render();
    });
    refs.severitySelect.addEventListener("change", function () {
      state.filters.sev = refs.severitySelect.value || "all";
      writeHash(state.filters);
      render();
    });
    var timer = null;
    refs.searchInput.addEventListener("input", function () {
      state.filters.q = refs.searchInput.value;
      writeHash(state.filters);
      if (timer !== null) window.clearTimeout(timer);
      timer = window.setTimeout(render, 120);
    });
    refs.clearBtn.addEventListener("click", function () {
      state.filters = { cat: "all", src: "all", sev: "all", q: "" };
      writeHash(state.filters);
      render();
    });
    refs.refreshBtn.addEventListener("click", loadData);
    window.addEventListener("hashchange", function () {
      state.filters = parseHash();
      render();
    });

    render();
    loadData();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
