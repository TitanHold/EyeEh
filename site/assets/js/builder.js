(function () {
  "use strict";

  /* === EYEEH-SHELL-CORE:START === */
  var DATA_ORIGIN = "https://data.eyeeh.ca";
  var PUBLIC_SITE_URL = "https://eyeeh.ca/";
  var STATUS_URL = DATA_ORIGIN + "/v1/status.json";
  var HISTORY_90D_URL = DATA_ORIGIN + "/v1/history-90d.json";
  var INCIDENTS_URL = DATA_ORIGIN + "/v1/incidents.json";
  var BREACHES_URL = DATA_ORIGIN + "/v1/breaches.json";
  var NETWORK_CA_URL = DATA_ORIGIN + "/v1/network-ca.json";
  var CATALOG_URL = DATA_ORIGIN + "/v1/catalog.json";
  var FALLBACK_CATALOG_URL = "/assets/data/catalog-fallback.json";
  var SECTORS_DATA_URL = "/assets/data/sectors.json";
  var REGIONS_DATA_URL = "/assets/data/regions-ca.json";

  var STALE_THRESHOLD_MS = 15 * 60 * 1000;
  var MIN_POLL_MS = 60 * 1000;
  var COPY_FEEDBACK_MS = 1800;
  var MAX_CUSTOM_HASH_LEN = 1800;
  var ERROR_BACKOFF_MS = [30000, 60000, 120000, 300000];

  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var EDITION_STORAGE_KEY = "eyeeh-edition";
  var BUILDER_DRAFT_STORAGE_KEY = "eyeeh-builder-draft";
  var SAVED_EDITIONS_STORAGE_KEY = "eyeeh-editions";

  var REGION_CODES = ["BC", "AB", "SK", "MB", "ON", "QC", "NB", "NS", "PE", "NL", "YT", "NT", "NU"];
  var CARTOGRAM_ORDER = ["YT", "NT", "NU", "BC", "AB", "SK", "MB", "ON", "QC", "NL", "NB", "PE", "NS"];

  var TIER_WEIGHTS = {
    critical: 3,
    high: 2,
    supporting: 1,
    display_only: 0
  };

  var STATE_SCORE = {
    operational: 1.0,
    maintenance: 0.9,
    degraded: 0.5,
    partial_outage: 0.25,
    major_outage: 0.0
  };

  var WALLBOARD_DENSITIES = ["detailed", "compact", "micro"];
  var WALLBOARD_COLS = ["auto", "2", "3", "4", "6"];
  var WALLBOARD_SORTS = ["severity", "category", "name", "latency", "uptime"];

  var STATUS_META = {
    operational: {
      key: "operational",
      en: "Operational",
      fr: "Opérationnel",
      glyph: "\u25CF",
      rank: 0,
      pillClass: "status-pill--operational"
    },
    maintenance: {
      key: "maintenance",
      en: "Maintenance",
      fr: "Maintenance",
      glyph: "\u25CB",
      rank: 2,
      pillClass: "status-pill--maintenance"
    },
    degraded: {
      key: "degraded",
      en: "Degraded",
      fr: "Dégradé",
      glyph: "\u25C6",
      rank: 3,
      pillClass: "status-pill--degraded"
    },
    partial_outage: {
      key: "partial_outage",
      en: "Partial Outage",
      fr: "Panne partielle",
      glyph: "\u25B2",
      rank: 4,
      pillClass: "status-pill--partial_outage"
    },
    major_outage: {
      key: "major_outage",
      en: "Major Outage",
      fr: "Panne majeure",
      glyph: "\u25A0",
      rank: 5,
      pillClass: "status-pill--major_outage"
    },
    unknown: {
      key: "unknown",
      en: "Unknown",
      fr: "Inconnu",
      glyph: "?",
      rank: 1,
      pillClass: "status-pill--unknown"
    },
    link_only: {
      key: "link_only",
      en: "See vendor",
      fr: "Voir fournisseur",
      glyph: "\u2197",
      rank: -1,
      pillClass: "status-pill--link_only"
    },
    no_data: {
      key: "no_data",
      en: "No data",
      fr: "Aucune donnée",
      glyph: "?",
      rank: -2,
      pillClass: "status-pill--unknown"
    }
  };

  var BAND_META = {
    ready: { key: "ready", en: "Ready", fr: "Prêt", glyph: "\u25CF" },
    watch: { key: "watch", en: "Watch", fr: "Vigilance", glyph: "\u25C6" },
    at_risk: { key: "at_risk", en: "At risk", fr: "À risque", glyph: "\u25B2" },
    impaired: { key: "impaired", en: "Impaired", fr: "Perturbé", glyph: "\u25A0" },
    insufficient_data: { key: "insufficient_data", en: "Insufficient data", fr: "Données insuffisantes", glyph: "?" }
  };

  var CONFIDENCE_META = {
    confirmed: { key: "confirmed", en: "Confirmed", fr: "Confirmé", glyph: "\u2B22" },
    corroborated: { key: "corroborated", en: "Corroborated", fr: "Corroboré", glyph: "\u25C6" },
    single: { key: "single", en: "Single source", fr: "Source unique", glyph: "\u25CB" },
    conflicting: { key: "conflicting", en: "Signals disagree", fr: "Signaux divergents", glyph: "\u26A0" },
    stale: { key: "stale", en: "Stale evidence", fr: "Données anciennes", glyph: "\u231B" },
    none: { key: "none", en: "No evidence", fr: "Aucune donnée", glyph: "?" }
  };

  var FORBIDDEN_TAGS = {
    script: true,
    style: true,
    iframe: true,
    object: true,
    embed: true
  };

  var FORBIDDEN_ATTRS = {
    style: true,
    srcdoc: true,
    formaction: true,
    "xlink:href": true
  };

  var HREF_LIKE_ATTRS = {
    href: true,
    action: true,
    cite: true
  };

  var SRC_ONLY_ATTRS = {
    src: true,
    poster: true,
    data: true
  };

  var TAG_NAME_RE = /^[a-z][a-z0-9-]*$/i;
  var SLUG_RE = /^[a-z0-9][a-z0-9-]{0,47}$/;
  var SAFE_FRAGMENT_RE = /^#[A-Za-z0-9][A-Za-z0-9_=&.,%-]{0,1900}$/;
  var SAFE_INTERNAL_PATH_RE = /^\/(?!\/)[A-Za-z0-9._~:/?#[\]@!$&()*+,;=%-]{0,2047}$/;
  var CONTROL_OR_SLASH_RE = /[\u0000-\u001f\u007f\\]/;
  var IPV4_LABEL_RE = /^(?:\d+|0x[0-9a-f]+)$/i;
  var CSV_FORMULA_RE = /^[=+\-@\t\r]/;

  function isFiniteNum(val) {
    return typeof val === "number" && Number.isFinite(val);
  }

  function isIpOrLocalHost(hostname) {
    var lower = String(hostname || "").toLowerCase();
    if (!lower || lower.charAt(lower.length - 1) === ".") {
      return true;
    }
    if (lower.indexOf("[") !== -1 || lower.indexOf("]") !== -1 || lower.indexOf(":") !== -1) {
      return true;
    }
    if (lower === "localhost" || lower.endsWith(".localhost") || lower.endsWith(".local")) {
      return true;
    }
    var labels = lower.split(".");
    for (var i = 0; i < labels.length; i += 1) {
      if (!IPV4_LABEL_RE.test(labels[i])) {
        return false;
      }
    }
    return true;
  }

  function safeHttpsUrl(raw, allowedHosts) {
    if (typeof raw !== "string") {
      return null;
    }
    var trimmed = raw.trim();
    if (!trimmed || trimmed.length > 2048 || CONTROL_OR_SLASH_RE.test(trimmed)) {
      return null;
    }
    var parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_err) {
      return null;
    }
    if (parsed.protocol !== "https:") {
      return null;
    }
    if (parsed.username !== "" || parsed.password !== "") {
      return null;
    }
    if (parsed.port !== "" && parsed.port !== "443") {
      return null;
    }
    var host = parsed.hostname.toLowerCase();
    if (isIpOrLocalHost(host)) {
      return null;
    }
    if (Array.isArray(allowedHosts)) {
      if (allowedHosts.length === 0) {
        return null;
      }
      var matched = false;
      for (var i = 0; i < allowedHosts.length; i += 1) {
        if (typeof allowedHosts[i] === "string" && allowedHosts[i].toLowerCase() === host) {
          matched = true;
          break;
        }
      }
      if (!matched) {
        return null;
      }
    }
    return parsed.href;
  }

  function safeInternalPath(raw) {
    if (typeof raw !== "string") {
      return null;
    }
    var trimmed = raw.trim();
    if (!trimmed || trimmed.length > 2048 || CONTROL_OR_SLASH_RE.test(trimmed)) {
      return null;
    }
    if (SAFE_FRAGMENT_RE.test(trimmed)) {
      return trimmed;
    }
    if (SAFE_INTERNAL_PATH_RE.test(trimmed) && trimmed.indexOf("..") === -1) {
      return trimmed;
    }
    return null;
  }

  function csvEscape(raw) {
    var text = String(raw === null || raw === undefined ? "" : raw);
    if (CSV_FORMULA_RE.test(text)) {
      text = "'" + text;
    }
    return '"' + text.replace(/"/g, '""') + '"';
  }

  var csvCell = csvEscape;

  function escapeAttr(text) {
    return String(text === null || text === undefined ? "" : text)
      .replace(/&/g, "&amp;")
      .replace(/"/g, "&quot;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function sanitizeMdCell(text) {
    return String(text === null || text === undefined ? "" : text)
      .replace(/\\/g, "\\\\")
      .replace(/\|/g, "\\|")
      .replace(/\r?\n/g, " ")
      .trim();
  }

  function appendChildren(doc, node, children) {
    for (var i = 0; i < children.length; i += 1) {
      var child = children[i];
      if (child === null || child === undefined || child === false) {
        continue;
      }
      if (Array.isArray(child)) {
        appendChildren(doc, node, child);
      } else if (typeof child === "string" || typeof child === "number") {
        node.appendChild(doc.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
  }

  function el(tag, attrs, children) {
    if (typeof tag !== "string" || !TAG_NAME_RE.test(tag)) {
      throw new Error("Disallowed tag name: " + String(tag));
    }
    var lowerTag = tag.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(FORBIDDEN_TAGS, lowerTag)) {
      throw new Error("Forbidden tag: " + lowerTag);
    }

    var validated = [];
    if (attrs && typeof attrs === "object") {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i += 1) {
        var key = keys[i];
        var lowerKey = key.toLowerCase();
        var value = attrs[key];
        if (lowerKey.indexOf("on") === 0) {
          throw new Error("Disallowed event handler attribute: " + key);
        }
        if (Object.prototype.hasOwnProperty.call(FORBIDDEN_ATTRS, lowerKey)) {
          throw new Error("Disallowed attribute: " + key);
        }
        if (value === null || value === undefined || value === false) {
          continue;
        }
        if (Object.prototype.hasOwnProperty.call(HREF_LIKE_ATTRS, lowerKey)) {
          var strHref = String(value);
          var okHref = safeInternalPath(strHref) || safeHttpsUrl(strHref);
          if (!okHref) {
            throw new Error("Unsafe URL for attribute " + key);
          }
          validated.push([key, okHref]);
        } else if (Object.prototype.hasOwnProperty.call(SRC_ONLY_ATTRS, lowerKey)) {
          var okSrc = safeHttpsUrl(String(value));
          if (!okSrc) {
            throw new Error("Unsafe URL for attribute " + key);
          }
          validated.push([key, okSrc]);
        } else if (value === true) {
          validated.push([key, ""]);
        } else {
          validated.push([key, String(value)]);
        }
      }
    }

    var doc = globalThis.document;
    if (!doc || typeof doc.createElement !== "function") {
      throw new Error("No DOM document available");
    }

    var node = doc.createElement(lowerTag);
    for (var j = 0; j < validated.length; j += 1) {
      node.setAttribute(validated[j][0], validated[j][1]);
    }
    if (children !== null && children !== undefined) {
      appendChildren(doc, node, Array.isArray(children) ? children : [children]);
    }
    return node;
  }

  function clearNode(node) {
    if (!node) {
      return;
    }
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function getEl(id) {
    return typeof document !== "undefined" ? document.getElementById(id) : null;
  }

  function readStorage(key) {
    try {
      return typeof window !== "undefined" && window.localStorage ? window.localStorage.getItem(key) : null;
    } catch (_err) {
      return null;
    }
  }

  function writeStorage(key, val) {
    try {
      if (typeof window === "undefined" || !window.localStorage) {
        return;
      }
      if (val === null || val === undefined || val === "") {
        window.localStorage.removeItem(key);
      } else {
        window.localStorage.setItem(key, String(val));
      }
    } catch (_err) {
      /* ignore storage errors */
    }
  }

  function readSavedTheme() {
    var saved = readStorage(THEME_STORAGE_KEY);
    return saved === "light" || saved === "dark" ? saved : "system";
  }

  function applyThemeChoice(choice, doc, btns) {
    var safe = choice === "light" || choice === "dark" ? choice : "system";
    if (doc && doc.documentElement) {
      if (safe === "system") {
        doc.documentElement.removeAttribute("data-theme");
      } else {
        doc.documentElement.setAttribute("data-theme", safe);
      }
    }
    if (btns) {
      for (var i = 0; i < btns.length; i += 1) {
        btns[i].setAttribute(
          "aria-pressed",
          btns[i].getAttribute("data-theme-choice") === safe ? "true" : "false"
        );
      }
    }
    return safe;
  }

  function readSavedLang() {
    var saved = readStorage(LANG_STORAGE_KEY);
    if (saved === "en" || saved === "fr") {
      return saved;
    }
    if (typeof navigator !== "undefined" && typeof navigator.language === "string") {
      if (navigator.language.toLowerCase().indexOf("fr") === 0) {
        return "fr";
      }
    }
    return "en";
  }

  function applyLangChoice(choice, doc, btns) {
    var safe = choice === "fr" ? "fr" : "en";
    if (doc && doc.documentElement) {
      doc.documentElement.setAttribute("lang", safe);
    }
    if (btns) {
      for (var i = 0; i < btns.length; i += 1) {
        btns[i].setAttribute(
          "aria-pressed",
          btns[i].getAttribute("data-lang-choice") === safe ? "true" : "false"
        );
      }
    }
    return safe;
  }

  function pickBilingual(obj, fieldBase, lang) {
    if (!obj || typeof obj !== "object") {
      return "";
    }
    var isFrLang = lang === "fr";
    if (fieldBase) {
      var frKey = fieldBase + "_fr";
      var enKey = fieldBase + "_en";
      var val = isFrLang ? (obj[frKey] || obj[enKey]) : (obj[enKey] || obj[frKey]);
      if (typeof val === "string") {
        return val;
      }
      var nested = obj[fieldBase];
      if (nested && typeof nested === "object") {
        return String(isFrLang ? (nested.fr || nested.en || "") : (nested.en || nested.fr || ""));
      }
      return "";
    }
    return String(isFrLang ? (obj.fr || obj.en || "") : (obj.en || obj.fr || ""));
  }

  function deriveStatusMeta(status) {
    if (typeof status === "string" && Object.prototype.hasOwnProperty.call(STATUS_META, status)) {
      return STATUS_META[status];
    }
    return STATUS_META.unknown;
  }

  function formatAge(ms, lang) {
    var isFrLang = lang === "fr";
    if (!isFiniteNum(ms)) {
      return isFrLang ? "inconnu" : "unknown";
    }
    var safeMs = ms < 0 ? 0 : ms;
    var totalMinutes = Math.floor(safeMs / 60000);
    if (totalMinutes < 1) {
      return isFrLang ? "à l'instant" : "just now";
    }
    if (totalMinutes < 60) {
      return isFrLang ? "il y a " + totalMinutes + " min" : totalMinutes + "m ago";
    }
    var hours = Math.floor(totalMinutes / 60);
    var remMinutes = totalMinutes % 60;
    if (hours < 24) {
      if (isFrLang) {
        return remMinutes > 0 ? "il y a " + hours + " h " + remMinutes + " min" : "il y a " + hours + " h";
      }
      return remMinutes > 0 ? hours + "h " + remMinutes + "m ago" : hours + "h ago";
    }
    var days = Math.floor(hours / 24);
    return isFrLang ? "il y a " + days + " j" : days + "d ago";
  }

  function computeStale(generatedAtIso, nowMs, thresholdMs) {
    var now = isFiniteNum(nowMs) ? nowMs : Date.now();
    var limit = isFiniteNum(thresholdMs) && thresholdMs > 0 ? thresholdMs : STALE_THRESHOLD_MS;
    if (typeof generatedAtIso !== "string" || !generatedAtIso.trim()) {
      return { stale: true, ageMs: null, ageLabel: "unknown" };
    }
    var parsedMs = Date.parse(generatedAtIso);
    if (!Number.isFinite(parsedMs)) {
      return { stale: true, ageMs: null, ageLabel: "unknown" };
    }
    var ageMs = now - parsedMs;
    if (ageMs < 0) {
      ageMs = 0;
    }
    return {
      stale: ageMs > limit,
      ageMs: ageMs,
      ageLabel: formatAge(ageMs, "en")
    };
  }

  function formatTimestamp(iso, lang) {
    if (!iso) {
      return "\u2014";
    }
    var ms = Date.parse(String(iso));
    if (!Number.isFinite(ms)) {
      return "\u2014";
    }
    try {
      return new Intl.DateTimeFormat(lang === "fr" ? "fr-CA" : "en-CA", {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        timeZoneName: "short"
      }).format(new Date(ms));
    } catch (_err) {
      return new Date(ms).toISOString();
    }
  }

  function formatNumber(val, lang) {
    if (!isFiniteNum(val)) {
      return "\u2014";
    }
    try {
      return val.toLocaleString(lang === "fr" ? "fr-CA" : "en-CA");
    } catch (_err) {
      return String(Math.round(val));
    }
  }

  function copyText(text) {
    var str = String(text === null || text === undefined ? "" : text);
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(str).then(function () { return true; }).catch(function () { return false; });
    }
    return Promise.resolve(false);
  }

  function applyCopyFeedback(btn, copiedText, origText) {
    if (!btn) {
      return;
    }
    var previous = origText || btn.textContent || "";
    btn.classList.add("is-copied");
    btn.textContent = copiedText;
    if (typeof window !== "undefined") {
      window.setTimeout(function () {
        btn.classList.remove("is-copied");
        btn.textContent = previous;
      }, COPY_FEEDBACK_MS);
    }
  }

  function triggerDownload(filename, content, mimeType) {
    if (typeof document === "undefined" || typeof Blob === "undefined" || typeof URL === "undefined") {
      return false;
    }
    var safeName = String(filename || "eyeeh-export.txt").replace(/[^A-Za-z0-9._-]/g, "_");
    var blob = new Blob([content], { type: mimeType || "text/plain;charset=utf-8" });
    var objectUrl = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.setAttribute("href", objectUrl);
    link.setAttribute("download", safeName);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    if (typeof window !== "undefined") {
      window.setTimeout(function () {
        URL.revokeObjectURL(objectUrl);
      }, 1000);
    }
    return true;
  }

  function setupDialogLightDismissFallback(dialogEl) {
    if (!dialogEl || typeof HTMLDialogElement === "undefined") {
      return;
    }
    if ("closedBy" in HTMLDialogElement.prototype) {
      return;
    }
    dialogEl.addEventListener("click", function (event) {
      if (event.target !== dialogEl) {
        return;
      }
      var rect = dialogEl.getBoundingClientRect();
      var inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside && typeof dialogEl.close === "function") {
        dialogEl.close();
      }
    });
  }

  function createPoller(opts) {
    var cfg = opts && typeof opts === "object" ? opts : {};
    var url = String(cfg.url || STATUS_URL);
    var baseMs = Math.max(MIN_POLL_MS, isFiniteNum(cfg.baseMs) ? Math.round(cfg.baseMs) : 120000);
    var jitterMs = isFiniteNum(cfg.jitterMs) && cfg.jitterMs >= 0 ? Math.round(cfg.jitterMs) : 30000;
    var onData = typeof cfg.onData === "function" ? cfg.onData : function () {};
    var onError = typeof cfg.onError === "function" ? cfg.onError : function () {};
    var fetchFn = typeof cfg.fetchFn === "function"
      ? cfg.fetchFn
      : (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null);

    var timerId = null;
    var inFlight = false;
    var paused = false;
    var stopped = false;
    var consecutiveErrors = 0;

    function clearTimer() {
      if (timerId !== null && typeof globalThis.clearTimeout === "function") {
        globalThis.clearTimeout(timerId);
      }
      timerId = null;
    }

    function nextDelayMs() {
      if (consecutiveErrors > 0) {
        var idx = Math.min(consecutiveErrors - 1, ERROR_BACKOFF_MS.length - 1);
        return Math.max(MIN_POLL_MS, ERROR_BACKOFF_MS[idx]);
      }
      var jitter = jitterMs > 0 ? Math.floor(Math.random() * jitterMs) : 0;
      return baseMs + jitter;
    }

    function schedule() {
      clearTimer();
      if (stopped || paused) {
        return;
      }
      if (typeof document !== "undefined" && document.hidden) {
        return;
      }
      timerId = globalThis.setTimeout(runOnce, nextDelayMs());
    }

    function runOnce() {
      if (stopped || inFlight || !fetchFn) {
        return Promise.resolve(null);
      }
      inFlight = true;
      return Promise.resolve()
        .then(function () {
          return fetchFn(url, { method: "GET" });
        })
        .then(function (res) {
          if (!res || !res.ok) {
            throw new Error("HTTP " + (res ? res.status : "error"));
          }
          return res.json();
        })
        .then(function (data) {
          consecutiveErrors = 0;
          inFlight = false;
          onData(data);
          schedule();
          return data;
        })
        .catch(function (err) {
          consecutiveErrors += 1;
          inFlight = false;
          onError(err, consecutiveErrors);
          schedule();
          return null;
        });
    }

    function onVisibilityChange() {
      if (stopped || paused) {
        return;
      }
      if (typeof document !== "undefined" && document.hidden) {
        clearTimer();
      } else {
        runOnce();
      }
    }

    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }

    return {
      minIntervalMs: baseMs,
      start: function () {
        stopped = false;
        return runOnce();
      },
      refreshNow: function () {
        clearTimer();
        return runOnce();
      },
      pause: function () {
        paused = true;
        clearTimer();
      },
      resume: function () {
        paused = false;
        schedule();
      },
      isPaused: function () {
        return paused;
      },
      stop: function () {
        stopped = true;
        clearTimer();
        if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
          document.removeEventListener("visibilitychange", onVisibilityChange);
        }
      }
    };
  }

  function normalizeTierEntries(sectorOrTiers) {
    var out = [];
    var seen = Object.create(null);
    if (!sectorOrTiers) {
      return out;
    }
    if (Array.isArray(sectorOrTiers)) {
      for (var i = 0; i < sectorOrTiers.length; i += 1) {
        var entry = sectorOrTiers[i];
        if (!entry || typeof entry.slug !== "string") {
          continue;
        }
        var s = entry.slug.trim().toLowerCase();
        var tier = typeof entry.tier === "string" ? entry.tier.trim().toLowerCase() : "supporting";
        if (!SLUG_RE.test(s) || seen[s]) {
          continue;
        }
        if (!Object.prototype.hasOwnProperty.call(TIER_WEIGHTS, tier)) {
          tier = "supporting";
        }
        seen[s] = true;
        out.push({ slug: s, tier: tier });
      }
      return out;
    }
    var tiersObj = sectorOrTiers.service_tiers && typeof sectorOrTiers.service_tiers === "object"
      ? sectorOrTiers.service_tiers
      : sectorOrTiers;
    var order = ["critical", "high", "supporting", "display_only"];
    for (var tIdx = 0; tIdx < order.length; tIdx += 1) {
      var tName = order[tIdx];
      var list = tiersObj && Array.isArray(tiersObj[tName]) ? tiersObj[tName] : [];
      for (var j = 0; j < list.length; j += 1) {
        var slug = String(list[j] || "").trim().toLowerCase();
        if (!SLUG_RE.test(slug) || seen[slug]) {
          continue;
        }
        seen[slug] = true;
        out.push({ slug: slug, tier: tName });
      }
    }
    return out;
  }

  function indexServicesBySlug(servicesInput) {
    var map = Object.create(null);
    if (!servicesInput) {
      return map;
    }
    if (Array.isArray(servicesInput)) {
      for (var i = 0; i < servicesInput.length; i += 1) {
        var svc = servicesInput[i];
        if (svc && typeof svc.slug === "string") {
          map[svc.slug.toLowerCase()] = svc;
        }
      }
      return map;
    }
    if (typeof servicesInput === "object") {
      var keys = Object.keys(servicesInput);
      for (var k = 0; k < keys.length; k += 1) {
        map[keys[k].toLowerCase()] = servicesInput[keys[k]];
      }
    }
    return map;
  }

  function resolveEffectiveServiceStatus(svc) {
    if (!svc || typeof svc !== "object") {
      return { status: "unknown", held: false };
    }
    var assessment = svc.assessment && typeof svc.assessment === "object" ? svc.assessment : null;
    if (assessment && assessment.probe && assessment.probe.phase === "held") {
      return { status: "unknown", held: true };
    }
    if (
      assessment &&
      assessment.confidence &&
      assessment.confidence.level === "high" &&
      typeof assessment.status === "string"
    ) {
      return { status: assessment.status, held: false };
    }
    return {
      status: typeof svc.status === "string" ? svc.status : "unknown",
      held: false
    };
  }

  function computeSectorReadiness(sectorOrTiers, servicesInput, options) {
    var opts = options && typeof options === "object" ? options : {};
    var weights = opts.weights && typeof opts.weights === "object" ? opts.weights : TIER_WEIGHTS;
    var latencyBudgetMs = isFiniteNum(opts.latencyBudgetMs) && opts.latencyBudgetMs > 0
      ? opts.latencyBudgetMs
      : (sectorOrTiers && sectorOrTiers.regulatory && isFiniteNum(sectorOrTiers.regulatory.latency_budget_ms)
        ? sectorOrTiers.regulatory.latency_budget_ms
        : 0);

    var entries = normalizeTierEntries(sectorOrTiers);
    var bySlug = indexServicesBySlug(servicesInput);

    var totalWeight = 0;
    var measuredWeight = 0;
    var weightedSum = 0;
    var totalCount = 0;
    var measuredCount = 0;
    var criticalTotal = 0;
    var criticalMeasured = 0;
    var criticalUnmeasured = 0;
    var criticalImpacted = 0;
    var hasCriticalMajor = false;
    var hasCriticalPartial = false;
    var excluded = [];
    var latencyBreaches = [];

    for (var i = 0; i < entries.length; i += 1) {
      var item = entries[i];
      var w = Object.prototype.hasOwnProperty.call(weights, item.tier) && isFiniteNum(weights[item.tier])
        ? weights[item.tier]
        : 0;
      if (w <= 0) {
        continue;
      }
      totalWeight += w;
      totalCount += 1;
      if (item.tier === "critical") {
        criticalTotal += 1;
      }

      var svc = bySlug[item.slug] || null;
      var eff = resolveEffectiveServiceStatus(svc);
      if (eff.held) {
        excluded.push({ slug: item.slug, tier: item.tier, reason: "vantage_hold" });
        if (item.tier === "critical") {
          criticalUnmeasured += 1;
        }
        continue;
      }

      if (!Object.prototype.hasOwnProperty.call(STATE_SCORE, eff.status)) {
        excluded.push({ slug: item.slug, tier: item.tier, reason: eff.status || "unknown" });
        if (item.tier === "critical") {
          criticalUnmeasured += 1;
        }
        continue;
      }

      measuredWeight += w;
      measuredCount += 1;
      weightedSum += w * STATE_SCORE[eff.status];

      if (item.tier === "critical") {
        criticalMeasured += 1;
        if (eff.status === "major_outage") {
          hasCriticalMajor = true;
          criticalImpacted += 1;
        } else if (eff.status === "partial_outage") {
          hasCriticalPartial = true;
          criticalImpacted += 1;
        } else if (eff.status === "degraded") {
          criticalImpacted += 1;
        }
      }

      if (latencyBudgetMs > 0 && svc && isFiniteNum(svc.latency_ms) && svc.latency_ms > latencyBudgetMs) {
        latencyBreaches.push({
          slug: item.slug,
          tier: item.tier,
          latency_ms: Math.round(svc.latency_ms),
          budget_ms: Math.round(latencyBudgetMs)
        });
      }
    }

    var coveragePct = totalWeight > 0 ? Math.round((100 * measuredWeight) / totalWeight) : 0;
    var rawScore = measuredWeight > 0 ? Math.round((100 * weightedSum) / measuredWeight) : null;
    var score = rawScore;
    var band = "insufficient_data";

    if (totalWeight === 0 || measuredWeight === 0 || coveragePct < 60) {
      band = "insufficient_data";
    } else {
      if (score >= 98) {
        band = "ready";
      } else if (score >= 90) {
        band = "watch";
      } else if (score >= 70) {
        band = "at_risk";
      } else {
        band = "impaired";
      }

      if (hasCriticalMajor) {
        score = Math.min(score, 49);
        band = "impaired";
      } else if (hasCriticalPartial) {
        score = Math.min(score, 89);
        if (band === "ready" || band === "watch") {
          band = "at_risk";
        }
      }
    }

    return {
      score: score,
      rawScore: rawScore,
      band: band,
      bandMeta: BAND_META[band],
      coveragePct: coveragePct,
      measuredCount: measuredCount,
      totalCount: totalCount,
      measuredWeight: measuredWeight,
      totalWeight: totalWeight,
      criticalTotal: criticalTotal,
      criticalMeasured: criticalMeasured,
      criticalUnmeasured: criticalUnmeasured,
      criticalImpacted: criticalImpacted,
      hasCriticalMajor: hasCriticalMajor,
      hasCriticalPartial: hasCriticalPartial,
      latencyBreaches: latencyBreaches,
      excluded: excluded
    };
  }

  var computeReadiness = computeSectorReadiness;

  function mapServiceConfidence(svc, networkSnap, nowMs) {
    var now = isFiniteNum(nowMs) ? nowMs : Date.now();
    if (!svc || typeof svc !== "object") {
      return {
        level: "none",
        meta: CONFIDENCE_META.none,
        backendLevel: null,
        score: null,
        independent: 0,
        of: 3,
        signals: [],
        derived: true,
        suspectedCause: null
      };
    }

    var assessment = svc.assessment && typeof svc.assessment === "object" ? svc.assessment : null;
    if (assessment && assessment.confidence && Array.isArray(assessment.confidence.signals)) {
      var conf = assessment.confidence;
      var mapped = [];
      var hasDisagree = false;
      var hasStale = false;
      var agreeCount = 0;

      for (var i = 0; i < conf.signals.length; i += 1) {
        var sig = conf.signals[i];
        if (!sig || typeof sig !== "object") {
          continue;
        }
        var ageS = isFiniteNum(sig.age_s) ? Math.max(0, Math.round(sig.age_s)) : null;
        var verdict = "absent";
        if (sig.agrees === true) {
          verdict = "agree";
          agreeCount += 1;
        } else if (sig.agrees === false) {
          verdict = "disagree";
          hasDisagree = true;
        } else if (sig.state === "unknown") {
          if (ageS !== null && ageS > 10800) {
            verdict = "stale";
            hasStale = true;
          } else {
            verdict = "absent";
          }
        } else if (ageS !== null && ageS > 10800) {
          verdict = "stale";
          hasStale = true;
        }
        mapped.push({
          family: String(sig.family || "probe"),
          state: String(sig.state || "unknown"),
          verdict: verdict,
          age_s: ageS
        });
      }

      var independent = isFiniteNum(conf.independent) ? conf.independent : agreeCount;
      var ofCount = isFiniteNum(conf.of) && conf.of > 0 ? conf.of : Math.max(3, mapped.length);
      var uiLevel = "single";
      if (hasDisagree) {
        uiLevel = "conflicting";
      } else if (independent <= 0) {
        uiLevel = hasStale ? "stale" : "none";
      } else if (conf.level === "high" || independent >= 2) {
        uiLevel = hasStale ? "corroborated" : "confirmed";
      } else if (conf.level === "medium") {
        uiLevel = independent >= 2 ? "corroborated" : "single";
      } else {
        uiLevel = hasStale ? "stale" : "single";
      }

      return {
        level: uiLevel,
        meta: CONFIDENCE_META[uiLevel],
        backendLevel: String(conf.level || "low"),
        score: isFiniteNum(conf.score) ? Math.round(conf.score) : null,
        independent: independent,
        of: ofCount,
        signals: mapped,
        derived: false,
        suspectedCause: assessment.suspected_cause || null
      };
    }

    /* Browser-derived fallback when backend assessment is not present */
    var svcStatus = typeof svc.status === "string" ? svc.status : "unknown";
    var svcImpaired = svcStatus === "degraded" || svcStatus === "partial_outage" || svcStatus === "major_outage";
    var probeAgeS = null;
    if (typeof svc.last_checked_at === "string" && svc.last_checked_at) {
      var checkedMs = Date.parse(svc.last_checked_at);
      if (Number.isFinite(checkedMs)) {
        probeAgeS = Math.max(0, Math.round((now - checkedMs) / 1000));
      }
    }

    var signals = [];
    var probeVerdict = "absent";
    if (svc.adapter === "official_link_only" || svcStatus === "link_only" || svcStatus === "unknown") {
      probeVerdict = "absent";
    } else if (probeAgeS !== null && probeAgeS * 1000 > STALE_THRESHOLD_MS) {
      probeVerdict = "stale";
    } else {
      probeVerdict = "agree";
    }
    signals.push({
      family: "probe",
      state: svcImpaired ? "impaired" : (probeVerdict === "agree" ? "ok" : "unknown"),
      verdict: probeVerdict,
      age_s: probeAgeS
    });

    var advCount = Array.isArray(svc.active_incidents) ? svc.active_incidents.length : 0;
    var advVerdict = "absent";
    var advState = "unknown";
    if (advCount > 0) {
      advState = "impaired";
      advVerdict = svcImpaired ? "agree" : "disagree";
    }
    signals.push({
      family: "advisory",
      state: advState,
      verdict: advVerdict,
      age_s: probeAgeS
    });

    var netVerdict = "absent";
    var netState = "unknown";
    var netAgeS = null;
    if (networkSnap && Array.isArray(networkSnap.networks) && svc.network && Array.isArray(svc.network.asns)) {
      if (typeof networkSnap.generated_at === "string") {
        var netMs = Date.parse(networkSnap.generated_at);
        if (Number.isFinite(netMs)) {
          netAgeS = Math.max(0, Math.round((now - netMs) / 1000));
        }
      }
      var svcAsnSet = Object.create(null);
      for (var a = 0; a < svc.network.asns.length; a += 1) {
        var aObj = svc.network.asns[a];
        var aNum = aObj && typeof aObj === "object" ? Number(aObj.asn) : Number(aObj);
        if (Number.isFinite(aNum) && aNum > 0) {
          svcAsnSet[String(aNum)] = true;
        }
      }
      for (var n = 0; n < networkSnap.networks.length; n += 1) {
        var row = networkSnap.networks[n];
        if (!row || !svcAsnSet[String(row.asn)]) {
          continue;
        }
        var rowImp = row.status === "degraded" || row.status === "partial_outage" || row.status === "major_outage";
        if (row.status === "operational" || rowImp) {
          netState = rowImp ? "impaired" : "ok";
          if (netAgeS !== null && netAgeS > 7200) {
            netVerdict = "stale";
          } else {
            netVerdict = rowImp === svcImpaired ? "agree" : "disagree";
          }
          break;
        }
      }
    }
    signals.push({
      family: "network",
      state: netState,
      verdict: netVerdict,
      age_s: netAgeS
    });

    var agreeN = 0;
    var disagreeN = 0;
    var staleN = 0;
    for (var sIdx = 0; sIdx < signals.length; sIdx += 1) {
      if (signals[sIdx].verdict === "agree") agreeN += 1;
      else if (signals[sIdx].verdict === "disagree") disagreeN += 1;
      else if (signals[sIdx].verdict === "stale") staleN += 1;
    }

    var derivedLevel = "none";
    if (disagreeN > 0) {
      derivedLevel = "conflicting";
    } else if (agreeN >= 2) {
      derivedLevel = "corroborated";
    } else if (agreeN === 1) {
      derivedLevel = "single";
    } else if (staleN > 0) {
      derivedLevel = "stale";
    }

    return {
      level: derivedLevel,
      meta: CONFIDENCE_META[derivedLevel],
      backendLevel: null,
      score: null,
      independent: agreeN,
      of: 3,
      signals: signals,
      derived: true,
      suspectedCause: null
    };
  }

  var deriveConfidence = mapServiceConfidence;

  function sanitizePlainLabel(raw, maxLen) {
    return String(raw === null || raw === undefined ? "" : raw)
      .replace(/[\u0000-\u001f\u007f<>\r\n\t]/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, maxLen);
  }

  function buildCatalogLookup(catalogSlugsSet) {
    if (!catalogSlugsSet) {
      return null;
    }
    var map = Object.create(null);
    if (Array.isArray(catalogSlugsSet)) {
      for (var i = 0; i < catalogSlugsSet.length; i += 1) {
        var s = String(catalogSlugsSet[i] || "").trim().toLowerCase();
        if (SLUG_RE.test(s)) {
          map[s] = true;
        }
      }
      return map;
    }
    if (typeof catalogSlugsSet.forEach === "function") {
      catalogSlugsSet.forEach(function (val) {
        var s = String(val || "").trim().toLowerCase();
        if (SLUG_RE.test(s)) {
          map[s] = true;
        }
      });
      return map;
    }
    return null;
  }

  function parseCustomHash(rawHash, catalogSlugsSet) {
    var empty = {
      active: false,
      config: null,
      ignoredSlugs: [],
      strippedUnsafeParams: false
    };
    if (typeof rawHash !== "string") {
      return empty;
    }
    var trimmed = rawHash.trim();
    if (!trimmed) {
      return empty;
    }
    var body = null;
    if (/^#custom=/i.test(trimmed)) {
      body = trimmed.slice(8);
    } else if (/^custom=/i.test(trimmed)) {
      body = trimmed.slice(7);
    } else {
      return empty;
    }

    var params;
    try {
      params = new URLSearchParams(body);
    } catch (_err) {
      return empty;
    }

    var allowedParamKeys = Object.create(null);
    var allowList = ["v", "base", "b", "t", "n", "sub", "sla", "lat", "c", "h", "s", "prov", "rg", "asn", "kw", "wb", "noc", "kiosk", "d", "cols", "sort", "ref"];
    for (var ak = 0; ak < allowList.length; ak += 1) {
      allowedParamKeys[allowList[ak]] = true;
    }

    var strippedUnsafeParams = false;
    params.forEach(function (_val, key) {
      if (!allowedParamKeys[key]) {
        strippedUnsafeParams = true;
      }
    });

    var catalogMap = buildCatalogLookup(catalogSlugsSet);
    var baseRaw = String(params.get("base") || params.get("b") || "custom").trim().toLowerCase();
    var base = SLUG_RE.test(baseRaw) ? baseRaw : "custom";
    var title = sanitizePlainLabel(params.get("t") || params.get("n") || "", 48) || "Custom Canadian Edition";
    var subtitle = sanitizePlainLabel(params.get("sub") || "", 96);

    var slaNum = Number(params.get("sla"));
    var sla = Number.isFinite(slaNum) && slaNum >= 90 && slaNum <= 99.999 ? slaNum : 99.9;

    var latNum = Number(params.get("lat"));
    var lat = Number.isFinite(latNum) ? Math.max(100, Math.min(10000, Math.round(latNum))) : 2000;

    var refNum = Number(params.get("ref"));
    var ref = Number.isFinite(refNum) ? Math.max(60, Math.min(600, Math.round(refNum))) : 120;

    var densityRaw = String(params.get("d") || "compact").trim().toLowerCase();
    var density = WALLBOARD_DENSITIES.indexOf(densityRaw) !== -1 ? densityRaw : "compact";

    var colsRaw = String(params.get("cols") || "3").trim().toLowerCase();
    var cols = WALLBOARD_COLS.indexOf(colsRaw) !== -1 ? colsRaw : "3";

    var sortRaw = String(params.get("sort") || "severity").trim().toLowerCase();
    var sort = WALLBOARD_SORTS.indexOf(sortRaw) !== -1 ? sortRaw : "severity";

    var seenSlugs = Object.create(null);
    var ignoredSlugs = [];
    var totalSlugs = 0;

    function parseSlugBucket(paramName) {
      var raw = params.get(paramName);
      if (!raw) {
        return [];
      }
      var parts = raw.split(",");
      var bucket = [];
      for (var i = 0; i < parts.length; i += 1) {
        if (totalSlugs >= 40) {
          break;
        }
        var slug = parts[i].trim().toLowerCase();
        if (!slug) {
          continue;
        }
        if (!SLUG_RE.test(slug)) {
          ignoredSlugs.push(slug.slice(0, 48));
          continue;
        }
        if (catalogMap && !catalogMap[slug]) {
          ignoredSlugs.push(slug);
          continue;
        }
        if (seenSlugs[slug]) {
          continue;
        }
        seenSlugs[slug] = true;
        bucket.push(slug);
        totalSlugs += 1;
      }
      return bucket;
    }

    var critical = parseSlugBucket("c");
    var high = parseSlugBucket("h");
    var supporting = parseSlugBucket("s");

    var regionAllowed = Object.create(null);
    for (var r = 0; r < REGION_CODES.length; r += 1) {
      regionAllowed[REGION_CODES[r]] = true;
    }
    var provRaw = params.get("prov") || params.get("rg") || "";
    var provSeen = Object.create(null);
    var provinces = [];
    if (provRaw) {
      var pParts = provRaw.split(",");
      for (var p = 0; p < pParts.length; p += 1) {
        var code = pParts[p].trim().toUpperCase();
        if (regionAllowed[code] && !provSeen[code]) {
          provSeen[code] = true;
          provinces.push(code);
        }
      }
    }

    var asnRaw = params.get("asn") || "";
    var asnSeen = Object.create(null);
    var asns = [];
    if (asnRaw) {
      var aParts = asnRaw.split(",");
      for (var a = 0; a < aParts.length; a += 1) {
        if (asns.length >= 40) {
          break;
        }
        var cleanedAsn = aParts[a].trim().replace(/^as/i, "");
        if (!/^\d{1,10}$/.test(cleanedAsn)) {
          continue;
        }
        var num = Number(cleanedAsn);
        if (Number.isInteger(num) && num >= 1 && num <= 4294967295 && !asnSeen[String(num)]) {
          asnSeen[String(num)] = true;
          asns.push(num);
        }
      }
    }

    var kwRaw = params.get("kw") || "";
    var kwSeen = Object.create(null);
    var keywords = [];
    if (kwRaw) {
      var kParts = kwRaw.split(",");
      for (var k = 0; k < kParts.length; k += 1) {
        if (keywords.length >= 15) {
          break;
        }
        var kw = sanitizePlainLabel(kParts[k], 40).toLowerCase();
        if (kw.length >= 2 && !kwSeen[kw]) {
          kwSeen[kw] = true;
          keywords.push(kw);
        }
      }
    }

    var wbVal = String(params.get("wb") || "0").toLowerCase();
    var nocVal = String(params.get("noc") || "0").toLowerCase();
    var kioskVal = String(params.get("kiosk") || "0").toLowerCase();

    return {
      active: true,
      ignoredSlugs: ignoredSlugs,
      strippedUnsafeParams: strippedUnsafeParams,
      config: {
        version: 1,
        base: base,
        title: title,
        subtitle: subtitle,
        sla_target_pct: sla,
        latency_budget_ms: lat,
        service_tiers: {
          critical: critical,
          high: high,
          supporting: supporting
        },
        provinces: provinces,
        priority_asns: asns,
        keywords: keywords,
        wallboard: wbVal === "1" || wbVal === "true",
        noc: nocVal === "1" || nocVal === "true",
        kiosk: kioskVal === "1" || kioskVal === "true",
        density: density,
        cols: cols,
        sort: sort,
        refreshSec: ref
      }
    };
  }

  function buildCustomHash(cfg) {
    var src = cfg && typeof cfg === "object" ? cfg : {};
    var params = new URLSearchParams();
    params.set("v", "1");

    var base = typeof src.base === "string" && SLUG_RE.test(src.base.trim().toLowerCase())
      ? src.base.trim().toLowerCase()
      : "custom";
    params.set("base", base);

    var title = sanitizePlainLabel(src.title || "", 48);
    if (title) {
      params.set("t", title);
    }
    var subtitle = sanitizePlainLabel(src.subtitle || "", 96);
    if (subtitle) {
      params.set("sub", subtitle);
    }

    var sla = isFiniteNum(src.sla_target_pct) ? Math.max(90, Math.min(99.999, src.sla_target_pct)) : 99.9;
    params.set("sla", String(sla));

    var lat = isFiniteNum(src.latency_budget_ms) ? Math.max(100, Math.min(10000, Math.round(src.latency_budget_ms))) : 2000;
    params.set("lat", String(lat));

    var tiers = src.service_tiers && typeof src.service_tiers === "object" ? src.service_tiers : {};
    var seen = Object.create(null);
    var total = 0;

    function filterSlugs(list) {
      var arr = Array.isArray(list) ? list : [];
      var out = [];
      for (var i = 0; i < arr.length; i += 1) {
        if (total >= 40) break;
        var s = String(arr[i] || "").trim().toLowerCase();
        if (!SLUG_RE.test(s) || seen[s]) continue;
        seen[s] = true;
        out.push(s);
        total += 1;
      }
      return out;
    }

    var crit = filterSlugs(tiers.critical);
    var hi = filterSlugs(tiers.high);
    var sup = filterSlugs(tiers.supporting);
    if (crit.length > 0) params.set("c", crit.join(","));
    if (hi.length > 0) params.set("h", hi.join(","));
    if (sup.length > 0) params.set("s", sup.join(","));

    var regSet = Object.create(null);
    for (var r = 0; r < REGION_CODES.length; r += 1) {
      regSet[REGION_CODES[r]] = true;
    }
    if (Array.isArray(src.provinces)) {
      var provs = [];
      var pSeen = Object.create(null);
      for (var p = 0; p < src.provinces.length; p += 1) {
        var pc = String(src.provinces[p] || "").trim().toUpperCase();
        if (regSet[pc] && !pSeen[pc]) {
          pSeen[pc] = true;
          provs.push(pc);
        }
      }
      if (provs.length > 0) {
        params.set("prov", provs.join(","));
      }
    }

    if (Array.isArray(src.priority_asns)) {
      var asns = [];
      var aSeen = Object.create(null);
      for (var a = 0; a < src.priority_asns.length && asns.length < 40; a += 1) {
        var an = Number(src.priority_asns[a]);
        if (Number.isInteger(an) && an >= 1 && an <= 4294967295 && !aSeen[String(an)]) {
          aSeen[String(an)] = true;
          asns.push(String(an));
        }
      }
      if (asns.length > 0) {
        params.set("asn", asns.join(","));
      }
    }

    if (Array.isArray(src.keywords)) {
      var kws = [];
      var kSeen = Object.create(null);
      for (var k = 0; k < src.keywords.length && kws.length < 15; k += 1) {
        var kw = sanitizePlainLabel(src.keywords[k], 40).toLowerCase();
        if (kw.length >= 2 && !kSeen[kw]) {
          kSeen[kw] = true;
          kws.push(kw);
        }
      }
      if (kws.length > 0) {
        params.set("kw", kws.join(","));
      }
    }

    if (src.wallboard) params.set("wb", "1");
    if (src.noc) params.set("noc", "1");
    if (src.kiosk) params.set("kiosk", "1");

    var density = WALLBOARD_DENSITIES.indexOf(src.density) !== -1 ? src.density : "compact";
    var cols = WALLBOARD_COLS.indexOf(String(src.cols || "3")) !== -1 ? String(src.cols || "3") : "3";
    var sort = WALLBOARD_SORTS.indexOf(src.sort) !== -1 ? src.sort : "severity";
    var ref = isFiniteNum(src.refreshSec) ? Math.max(60, Math.min(600, Math.round(src.refreshSec))) : 120;

    params.set("d", density);
    params.set("cols", cols);
    params.set("sort", sort);
    params.set("ref", String(ref));

    return "#custom=" + params.toString();
  }

  function buildWallboardHref(opts) {
    var cfg = opts && typeof opts === "object" ? opts : {};
    var params = new URLSearchParams();
    params.set("p", "all");
    params.set("name", sanitizePlainLabel(cfg.name || "EyeEh Sector Edition", 48) || "EyeEh Sector Edition");
    params.set("noc", cfg.noc === false ? "0" : "1");
    params.set("kiosk", cfg.kiosk ? "1" : "0");
    params.set("d", WALLBOARD_DENSITIES.indexOf(cfg.density) !== -1 ? cfg.density : "compact");
    params.set("c", WALLBOARD_COLS.indexOf(String(cfg.cols || "3")) !== -1 ? String(cfg.cols || "3") : "3");
    params.set("sc", "normal");
    params.set("sort", WALLBOARD_SORTS.indexOf(cfg.sort) !== -1 ? cfg.sort : "severity");
    params.set("scope", "custom");

    var seen = Object.create(null);
    var slugs = [];
    var rawSlugs = Array.isArray(cfg.slugs) ? cfg.slugs : [];
    for (var i = 0; i < rawSlugs.length && slugs.length < 40; i += 1) {
      var s = String(rawSlugs[i] || "").trim().toLowerCase();
      if (SLUG_RE.test(s) && !seen[s]) {
        seen[s] = true;
        slugs.push(s);
      }
    }
    if (slugs.length > 0) {
      params.set("slugs", slugs.join(","));
    }

    var rot = isFiniteNum(cfg.rotateSec) && cfg.rotateSec > 0
      ? Math.max(10, Math.min(300, Math.round(cfg.rotateSec)))
      : (cfg.kiosk ? 30 : 0);
    params.set("rot", String(rot));
    params.set("ps", "12");

    var ref = isFiniteNum(cfg.refreshSec) ? Math.max(60, Math.min(600, Math.round(cfg.refreshSec))) : 120;
    params.set("ref", String(ref));

    var allowedWidgets = { b: true, k: true, n: true, s: true, i: true, r: true };
    var wList = Array.isArray(cfg.widgets) ? cfg.widgets : ["b", "k", "s", "i", "r"];
    var cleanW = [];
    var wSeen = Object.create(null);
    for (var w = 0; w < wList.length; w += 1) {
      var tok = String(wList[w] || "").trim().toLowerCase();
      if (allowedWidgets[tok] && !wSeen[tok]) {
        wSeen[tok] = true;
        cleanW.push(tok);
      }
    }
    params.set("w", cleanW.length > 0 ? cleanW.join(",") : "b,k,s,i");
    return "/#wb=" + params.toString();
  }

  function computeRegionHealth(region, networkSnap, statusSnap, sectorContext) {
    var code = region && typeof region.code === "string" ? region.code.toUpperCase() : "ON";
    var ctx = sectorContext && typeof sectorContext === "object" ? sectorContext : null;
    var sectorOnly = Boolean(ctx && ctx.sectorOnly);
    var sectorSlugSet = ctx && ctx.serviceSlugSet ? ctx.serviceSlugSet : null;
    var sectorAsnSet = ctx && ctx.priorityAsnSet ? ctx.priorityAsnSet : null;
    var focusSet = ctx && ctx.focusProvinceSet ? ctx.focusProvinceSet : null;

    var allRegionAsns = Object.create(null);
    var primaryAsns = Array.isArray(region && region.primary_asns) ? region.primary_asns : [];
    var renAsns = Array.isArray(region && region.ren_asns) ? region.ren_asns : [];
    for (var p = 0; p < primaryAsns.length; p += 1) {
      allRegionAsns[String(primaryAsns[p])] = true;
    }
    for (var r = 0; r < renAsns.length; r += 1) {
      allRegionAsns[String(renAsns[r])] = true;
    }

    var netByAsn = Object.create(null);
    var netList = networkSnap && Array.isArray(networkSnap.networks) ? networkSnap.networks : [];
    for (var n = 0; n < netList.length; n += 1) {
      var nRow = netList[n];
      if (nRow && isFiniteNum(nRow.asn)) {
        netByAsn[String(nRow.asn)] = nRow;
      }
    }

    var svcBySlug = indexServicesBySlug(statusSnap && Array.isArray(statusSnap.services) ? statusSnap.services : []);

    var worstRank = -10;
    var worstState = "no_data";
    var measured = 0;
    var impacted = 0;
    var total = 0;

    function observeStatus(st) {
      total += 1;
      if (!Object.prototype.hasOwnProperty.call(STATE_SCORE, st)) {
        return;
      }
      measured += 1;
      if (st === "degraded" || st === "partial_outage" || st === "major_outage") {
        impacted += 1;
      }
      var meta = deriveStatusMeta(st);
      if (meta.rank > worstRank) {
        worstRank = meta.rank;
        worstState = meta.key;
      }
    }

    var networksOut = [];
    var regionAsnKeys = Object.keys(allRegionAsns);
    for (var aIdx = 0; aIdx < regionAsnKeys.length; aIdx += 1) {
      var asnStr = regionAsnKeys[aIdx];
      if (sectorOnly && sectorAsnSet && !sectorAsnSet[asnStr]) {
        continue;
      }
      var netEntry = netByAsn[asnStr];
      if (!netEntry) {
        continue;
      }
      var netSt = typeof netEntry.status === "string" ? netEntry.status : "unknown";
      observeStatus(netSt);
      networksOut.push({
        asn: netEntry.asn,
        name: netEntry.name || ("AS" + netEntry.asn),
        tier: netEntry.tier || "regional",
        status: netSt
      });
    }

    /* Incorporate backend ca_access.provinces telemetry if present */
    if (!sectorOnly && statusSnap && statusSnap.ca_access && Array.isArray(statusSnap.ca_access.provinces)) {
      for (var cp = 0; cp < statusSnap.ca_access.provinces.length; cp += 1) {
        var provInfo = statusSnap.ca_access.provinces[cp];
        if (provInfo && String(provInfo.code || "").toUpperCase() === code) {
          var pSt = String(provInfo.status || "");
          if (pSt === "impaired") {
            observeStatus("partial_outage");
          } else if (pSt === "at_risk") {
            observeStatus("degraded");
          } else if (pSt === "normal" && isFiniteNum(provInfo.isps_measured) && provInfo.isps_measured > 0) {
            observeStatus("operational");
          }
          break;
        }
      }
    }

    var cloudOut = [];
    var cloudRegions = Array.isArray(region && region.cloud_regions) ? region.cloud_regions : [];
    for (var c = 0; c < cloudRegions.length; c += 1) {
      var cr = cloudRegions[c];
      if (!cr || typeof cr.provider_slug !== "string") {
        continue;
      }
      var pSlug = cr.provider_slug.toLowerCase();
      if (sectorOnly && sectorSlugSet && !sectorSlugSet[pSlug]) {
        continue;
      }
      var cSvc = svcBySlug[pSlug];
      var cEff = resolveEffectiveServiceStatus(cSvc);
      if (cr.local) {
        observeStatus(cEff.held ? "unknown" : cEff.status);
      }
      cloudOut.push({
        provider_slug: pSlug,
        region_code: cr.region_code || "",
        label: cr.label || pSlug,
        local: Boolean(cr.local),
        status: cEff.held ? "unknown" : cEff.status
      });
    }

    var servicesOut = [];
    var regionSlugs = Array.isArray(region && region.service_slugs) ? region.service_slugs : [];
    for (var s = 0; s < regionSlugs.length; s += 1) {
      var rs = String(regionSlugs[s] || "").toLowerCase();
      if (sectorOnly && sectorSlugSet && !sectorSlugSet[rs]) {
        continue;
      }
      var sObj = svcBySlug[rs];
      if (!sObj) {
        continue;
      }
      var sEff = resolveEffectiveServiceStatus(sObj);
      observeStatus(sEff.held ? "unknown" : sEff.status);
      servicesOut.push({
        slug: rs,
        display_name: sObj.display_name || rs,
        status: sEff.held ? "unknown" : sEff.status
      });
    }

    var dnsOut = [];
    var regionDns = Array.isArray(region && region.dns_resolvers) ? region.dns_resolvers : [];
    var snapDns = networkSnap && Array.isArray(networkSnap.dns_resolvers) ? networkSnap.dns_resolvers : [];
    var dnsByKey = Object.create(null);
    for (var d = 0; d < snapDns.length; d += 1) {
      if (snapDns[d] && typeof snapDns[d].key === "string") {
        dnsByKey[snapDns[d].key] = snapDns[d];
      }
    }
    for (var rd = 0; rd < regionDns.length; rd += 1) {
      var dKey = String(regionDns[rd] || "");
      var dSnap = dnsByKey[dKey];
      if (dSnap) {
        dnsOut.push({
          key: dKey,
          name: dSnap.name || dKey,
          status: dSnap.status || "unknown",
          dnssec_ad: dSnap.dnssec_ad === true
        });
      }
    }

    /* Rule: measured === 0 => no_data, NEVER operational */
    var finalState = measured === 0 ? "no_data" : worstState;

    return {
      code: code,
      kind: region && region.kind === "territory" ? "territory" : "province",
      name_en: region && region.name_en ? region.name_en : code,
      name_fr: region && region.name_fr ? region.name_fr : (region && region.name_en ? region.name_en : code),
      capital_en: region && region.capital_en ? region.capital_en : "",
      capital_fr: region && region.capital_fr ? region.capital_fr : "",
      state: finalState,
      measured: measured,
      impacted: impacted,
      total: total,
      isFocus: Boolean(focusSet && focusSet[code]),
      networks: networksOut,
      ixps: Array.isArray(region && region.ixps) ? region.ixps.slice() : [],
      backhaul_ixps: Array.isArray(region && region.backhaul_ixps) ? region.backhaul_ixps.slice() : [],
      cloud: cloudOut,
      dns: dnsOut,
      cf_pops: Array.isArray(region && region.cf_pops) ? region.cf_pops.slice() : [],
      services: servicesOut,
      statutes_en: Array.isArray(region && region.statutes_en) ? region.statutes_en.slice() : [],
      statutes_fr: Array.isArray(region && region.statutes_fr) ? region.statutes_fr.slice() : []
    };
  }

  function computeAllRegionsHealth(regionsList, networkSnap, statusSnap, sectorContext) {
    var byCode = Object.create(null);
    var arr = Array.isArray(regionsList) ? regionsList : [];
    for (var i = 0; i < arr.length; i += 1) {
      if (arr[i] && typeof arr[i].code === "string") {
        byCode[arr[i].code.toUpperCase()] = arr[i];
      }
    }
    var out = [];
    for (var c = 0; c < CARTOGRAM_ORDER.length; c += 1) {
      var code = CARTOGRAM_ORDER[c];
      var reg = byCode[code] || { code: code, kind: "province", name_en: code, name_fr: code };
      out.push(computeRegionHealth(reg, networkSnap, statusSnap, sectorContext));
    }
    return out;
  }
  /* === EYEEH-SHELL-CORE:END === */

  /* ------------------------------------------------------------------------
   * Builder Pure Logic, E6/E10/E11/E12 Validator & Zero-Dep STORE ZIP Engine
   * ---------------------------------------------------------------------- */

  var SITE_ORIGIN = PUBLIC_SITE_URL.replace(/\/+$/, "");
  var PROVINCE_CODES = REGION_CODES;
  var DRAFT_STORAGE_KEY = BUILDER_DRAFT_STORAGE_KEY;
  var EDITIONS_STORAGE_KEY = SAVED_EDITIONS_STORAGE_KEY;
  var MAX_SHARE_URL_LEN = MAX_CUSTOM_HASH_LEN;
  var MAX_SELECTED_SERVICES = 40;
  var MAX_CUSTOM_ENDPOINTS = 15;

  var ALLOWED_DENSITIES = { detailed: true, compact: true, micro: true };
  var ALLOWED_COLS = { auto: true, "2": true, "3": true, "4": true, "6": true };
  var ALLOWED_SCALES = { normal: true, large: true };
  var ALLOWED_SORTS = { severity: true, category: true, name: true, latency: true, uptime: true };

  function sanitizeCleanText(raw, maxLen) {
    if (typeof raw !== "string") return "";
    return raw.replace(/[\u0000-\u001f\u007f<>]/g, " ").replace(/\s+/g, " ").trim().slice(0, maxLen);
  }

  function parseProvinceList(raw) {
    if (!raw) return [];
    var parts = Array.isArray(raw) ? raw : String(raw).split(",");
    var valid = Object.create(null);
    for (var p = 0; p < PROVINCE_CODES.length; p += 1) valid[PROVINCE_CODES[p]] = true;
    var seen = Object.create(null);
    var out = [];
    for (var i = 0; i < parts.length; i += 1) {
      var code = String(parts[i] || "").trim().toUpperCase();
      if (!valid[code] || seen[code]) continue;
      seen[code] = true;
      out.push(code);
    }
    return out;
  }

  function parseAsnList(raw) {
    if (!raw) return [];
    var parts = Array.isArray(raw) ? raw : String(raw).split(",");
    var seen = Object.create(null);
    var out = [];
    for (var i = 0; i < parts.length; i += 1) {
      var num = Number(parts[i]);
      if (!Number.isInteger(num) || num <= 0 || num > 4294967295 || seen[num]) continue;
      seen[num] = true;
      out.push(num);
      if (out.length >= 60) break;
    }
    return out;
  }

  function parseKeywordsList(raw) {
    if (!raw) return [];
    var parts = Array.isArray(raw) ? raw : String(raw).split(/[|,]/);
    var seen = Object.create(null);
    var out = [];
    for (var i = 0; i < parts.length; i += 1) {
      var kw = sanitizeCleanText(String(parts[i] || ""), 32).toLowerCase();
      if (!kw || !/^[a-z0-9 ._+-]{1,32}$/.test(kw) || seen[kw]) continue;
      seen[kw] = true;
      out.push(kw);
      if (out.length >= 10) break;
    }
    return out;
  }

  function toStorageEditionRecord(cfg) {
    var disp = cfg.display || {};
    var tiers = cfg.serviceTiers || { critical: [], high: [], supporting: [] };
    var eps = Array.isArray(cfg.customEndpoints) ? cfg.customEndpoints : [];
    return {
      version: 1,
      id: slugify(cfg.title || "custom-edition", "custom-edition"),
      base: cfg.base || "custom",
      title: cfg.title || "Custom EyeEh Edition",
      subtitle: cfg.subtitle || "",
      sla_target_pct: Number(cfg.slaTargetPct || 99.9),
      latency_budget_ms: Number(cfg.latencyBudgetMs || 2500),
      site_origin: cfg.siteOrigin || "https://status.example.ca",
      data_origin: cfg.dataOrigin || "https://data.status.example.ca",
      service_tiers: {
        critical: (tiers.critical || []).slice(),
        high: (tiers.high || []).slice(),
        supporting: (tiers.supporting || []).slice()
      },
      provinces: (cfg.provinces || PROVINCE_CODES).slice(),
      priority_asns: (cfg.asns || []).slice(),
      keywords: (cfg.keywords || []).slice(),
      density: disp.density || "compact",
      cols: String(disp.cols || "3"),
      scale: disp.scale || "normal",
      sort: disp.sort || "severity",
      refreshSec: Number(disp.refreshSec || 120),
      rotateSec: Number(disp.rotateSec || 0),
      noc: Boolean(disp.noc),
      kiosk: Boolean(disp.kiosk),
      widgets: disp.widgets || {},
      custom_endpoints: eps.map(function (ep) {
        return {
          label: ep.display_name || ep.slug,
          url: ep.probe_endpoint || ep.official_status_url,
          tier: ep.tier || "high",
          kind: ep.adapter === "platform_probe" ? "probe_candidate" : "status_link",
          slug: ep.slug,
          display_name: ep.display_name,
          category: ep.category,
          adapter: ep.adapter,
          probe_type: ep.probe_type,
          probe_endpoint: ep.probe_endpoint,
          official_status_url: ep.official_status_url,
          allowed_hosts: ep.allowed_hosts,
          probe_config: ep.probe_config
        };
      })
    };
  }

  function parseEditionHash(rawHash, allowedSlugs) {
    var parsed = parseCustomHash(rawHash, allowedSlugs);
    if (!parsed || !parsed.active || !parsed.config) {
      return null;
    }
    var cfg = parsed.config;
    return {
      version: 1,
      base: cfg.base,
      title: cfg.title,
      subtitle: cfg.subtitle,
      slaTargetPct: cfg.sla_target_pct,
      latencyBudgetMs: cfg.latency_budget_ms,
      serviceTiers: cfg.service_tiers,
      provinces: cfg.provinces && cfg.provinces.length > 0 ? cfg.provinces : PROVINCE_CODES.slice(),
      asns: cfg.priority_asns || [],
      keywords: cfg.keywords || [],
      display: {
        density: cfg.density || "compact",
        cols: cfg.cols || "3",
        scale: "normal",
        sort: cfg.sort || "severity",
        refreshSec: cfg.refreshSec || 120,
        rotateSec: 0,
        noc: Boolean(cfg.noc),
        kiosk: Boolean(cfg.kiosk),
        widgets: {
          banner: true,
          kpis: true,
          network: true,
          services: true,
          incidents: true,
          breaches: false
        }
      }
    };
  }

  function buildEditionHash(cfg) {
    return buildCustomHash(toStorageEditionRecord(cfg));
  }

  function buildBuilderWallboardHref(cfg, forceKiosk) {
    var tiers = cfg.serviceTiers || { critical: [], high: [], supporting: [] };
    var slugs = [].concat(tiers.critical || [], tiers.high || [], tiers.supporting || []);
    var disp = cfg.display || {};
    var w = disp.widgets || {};
    var wList = [];
    if (w.banner !== false) wList.push("b");
    if (w.kpis !== false) wList.push("k");
    if (w.network !== false) wList.push("n");
    wList.push("s");
    if (w.incidents !== false) wList.push("i");
    if (w.breaches) wList.push("r");
    return buildWallboardHref({
      name: cfg.title || "Custom Wallboard",
      noc: disp.noc,
      kiosk: Boolean(forceKiosk || disp.kiosk),
      density: disp.density,
      cols: disp.cols,
      sort: disp.sort,
      slugs: slugs,
      rotateSec: disp.rotateSec,
      refreshSec: disp.refreshSec,
      widgets: wList
    });
  }

  function buildWallboardHrefCompat(arg1, arg2) {
    if (arg1 && typeof arg1 === "object" && arg1.serviceTiers) {
      return buildBuilderWallboardHref(arg1, arg2);
    }
    return buildWallboardHref(arg1);
  }

  function computeReadinessCompat(arg1, arg2, arg3) {
    if (Array.isArray(arg1)) {
      var tierMap = arg2 && typeof arg2 === "object" ? arg2 : {};
      var tiers = { critical: [], high: [], supporting: [], display_only: [] };
      var slugs = Object.keys(tierMap);
      for (var i = 0; i < slugs.length; i += 1) {
        var sl = slugs[i];
        var tName = tierMap[sl];
        if (tiers[tName]) tiers[tName].push(sl);
        else if (tName !== "excluded") tiers.supporting.push(sl);
      }
      var res = computeSectorReadiness({ service_tiers: tiers }, arg1, arg3);
      return Object.assign({}, res, { totalServices: res.totalCount });
    }
    return computeSectorReadiness(arg1, arg2, arg3);
  }

  var FORBIDDEN_TITLE_RE = /(?:\beng(?:ineer\w*)|ing[ée]nieur\w*|ing[ée]nierie\w*)/i;
  var UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;
  var HEX32_RE = /\b[0-9a-f]{32}\b/i;
  var SECRET_QUERY_KEY_RE = /(?:^|[_-])(token|key|secret|sig|signature|auth|pass|password|apikey|bearer)(?:$|[_-])|(?:token|secret|password|apikey)/i;
  var STATUS_PAGE_HOSTS = [
    "statuspage.io",
    "status.io",
    "cloudflarestatus.com",
    "githubstatus.com",
    "slack-status.com",
    "statusgator",
    "instatus",
    "betterstack",
    "zoomstatus.com",
    "shopifystatus.com",
    "issquareup.com"
  ];
  var ALLOWED_PROBE_TYPES = {
    oidc_discovery: true,
    jwks_keys: true,
    api_health: true,
    api_auth_gateway: true,
    service_ping: true,
    auth_portal: true,
    http_head: true,
    cors_preflight: true,
    bgp_as_overview: true
  };
  var ALLOWED_METHODS = { GET: true, HEAD: true, OPTIONS: true };

  function hasProtectedOrRawId(text) {
    if (!text) return false;
    return FORBIDDEN_TITLE_RE.test(text) || UUID_RE.test(text) || HEX32_RE.test(text);
  }

  function slugify(raw, fallback) {
    var out = String(raw || "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48)
      .replace(/-+$/g, "");
    return SLUG_RE.test(out) ? out : (fallback || "custom-endpoint");
  }

  function hasSecretQueryParams(urlHref) {
    try {
      var parsed = new URL(urlHref);
      var entries = Array.from(parsed.searchParams.entries());
      for (var i = 0; i < entries.length; i += 1) {
        if (SECRET_QUERY_KEY_RE.test(entries[i][0])) {
          return entries[i][0];
        }
      }
      return null;
    } catch (_err) {
      return "invalid";
    }
  }

  function isStatusOrMarketingUrl(urlHref) {
    try {
      var parsed = new URL(urlHref);
      var host = parsed.hostname.toLowerCase();
      if (host.indexOf("status.") === 0) return "status-page host";
      for (var i = 0; i < STATUS_PAGE_HOSTS.length; i += 1) {
        if (host.indexOf(STATUS_PAGE_HOSTS[i]) !== -1) return "third-party status host";
      }
      if (host.indexOf("www.") === 0 && (parsed.pathname === "" || parsed.pathname === "/")) {
        return "bare www marketing homepage";
      }
      return null;
    } catch (_err) {
      return "invalid URL";
    }
  }

  function deriveDistinctOfficialUrl(probeUrl) {
    try {
      var parsed = new URL(probeUrl);
      var host = parsed.hostname.toLowerCase();
      if ((parsed.pathname && parsed.pathname !== "/") || parsed.search) {
        return "https://" + host + "/";
      }
      return "https://" + host + "/status";
    } catch (_err) {
      return null;
    }
  }

  function shellSingleQuote(str) {
    return "'" + String(str || "").replace(/'/g, "'\\''") + "'";
  }

  function buildCurlCommand(probeUrl, method) {
    var m = Object.prototype.hasOwnProperty.call(ALLOWED_METHODS, method) ? method : "GET";
    var headFlag = m === "HEAD" ? " -I" : (" -X " + m);
    return "curl --proto '=https' -sS -i --max-time 5" + headFlag + " " + shellSingleQuote(probeUrl);
  }

  function validateCustomEndpoint(raw) {
    var src = raw && typeof raw === "object" ? raw : {};
    var errors = [];
    var fieldErrors = Object.create(null);

    var label = sanitizeCleanText(src.label || src.display_name || "", 48);
    if (!label) {
      errors.push("Endpoint name is required.");
      fieldErrors.label = "Endpoint name is required.";
    } else if (hasProtectedOrRawId(label)) {
      errors.push("Endpoint name contains a restricted term or raw identifier (E11/E12).");
      fieldErrors.label = "Restricted term or raw identifier.";
    }

    var slug = slugify(src.slug || label, "custom-endpoint");
    var category = sanitizeCleanText(src.category || "Custom Services", 64) || "Custom Services";
    if (hasProtectedOrRawId(category)) {
      errors.push("Category contains restricted term or raw identifier (E11/E12).");
    }

    var tier = Object.prototype.hasOwnProperty.call(TIER_WEIGHTS, src.tier) && src.tier !== "excluded"
      ? src.tier
      : "high";
    var adapter = src.adapter === "official_link_only" ? "official_link_only" : "platform_probe";
    var probeType = Object.prototype.hasOwnProperty.call(ALLOWED_PROBE_TYPES, src.probe_type)
      ? src.probe_type
      : "api_health";
    var methodRaw = String(src.method || (probeType === "http_head" ? "HEAD" : (probeType === "cors_preflight" ? "OPTIONS" : "GET"))).toUpperCase();
    var method = Object.prototype.hasOwnProperty.call(ALLOWED_METHODS, methodRaw) ? methodRaw : "GET";

    var probeUrl = null;
    var officialUrl = null;
    var expectStatus = [200];
    var expectCt = sanitizeCleanText(src.expect_content_type || (src.probe_config && src.probe_config.expect_content_type) || "", 80);
    var expectBody = sanitizeCleanText(src.expect_body_contains || (src.probe_config && src.probe_config.expect_body_contains) || "", 120);

    var rawStatusInput = src.expect_status !== undefined
      ? src.expect_status
      : (src.probe_config && src.probe_config.expect_status !== undefined ? src.probe_config.expect_status : "200");
    if (Array.isArray(rawStatusInput)) {
      expectStatus = rawStatusInput.map(function (n) { return Number(n); }).filter(function (n) { return Number.isInteger(n) && n >= 100 && n <= 599; });
    } else {
      expectStatus = String(rawStatusInput)
        .split(/[,\s]+/)
        .map(function (s) { return Number(s); })
        .filter(function (n) { return Number.isInteger(n) && n >= 100 && n <= 599; });
    }
    if (expectStatus.length === 0) expectStatus = [200];

    var rawOfficial = String(src.official_status_url || "").trim();
    if (adapter === "official_link_only") {
      officialUrl = safeHttpsUrl(rawOfficial || String(src.url || src.probe_endpoint || ""));
      if (!officialUrl) {
        errors.push("Official portal URL must be a valid public HTTPS (:443) URL.");
        fieldErrors.url = "Valid public HTTPS URL required.";
      } else {
        var badSecretOff = hasSecretQueryParams(officialUrl);
        if (badSecretOff) {
          errors.push("URL must not contain secret query parameters (" + badSecretOff + ").");
          fieldErrors.url = "Secret query parameter disallowed.";
        }
      }
    } else {
      var rawProbe = String(src.probe_endpoint || src.probe_url || src.url || (src.probe_config && src.probe_config.url) || "").trim();
      probeUrl = safeHttpsUrl(rawProbe);
      if (!probeUrl) {
        errors.push("Probe URL must be a valid public HTTPS (:443) domain (no IP literals, localhost, or credentials).");
        fieldErrors.url = "Valid public HTTPS (:443) domain required.";
      } else {
        var badSecret = hasSecretQueryParams(probeUrl);
        if (badSecret) {
          errors.push("Probe URL must not embed secret-like query parameter '" + badSecret + "' (E6).");
          fieldErrors.url = "Secret query parameter disallowed.";
        }
        var badHostKind = isStatusOrMarketingUrl(probeUrl);
        if (badHostKind) {
          errors.push("Probe URL must not target a " + badHostKind + " (E10).");
          fieldErrors.url = "Direct platform/API endpoint required (E10).";
        }
      }

      if (rawOfficial) {
        officialUrl = safeHttpsUrl(rawOfficial);
        if (!officialUrl) {
          errors.push("Official status URL must be a valid public HTTPS URL.");
          fieldErrors.official = "Valid public HTTPS URL required.";
        } else if (probeUrl && officialUrl === probeUrl) {
          errors.push("Official status URL must differ from probe endpoint (E10).");
          fieldErrors.official = "Must differ from probe endpoint.";
        }
      } else if (probeUrl) {
        officialUrl = deriveDistinctOfficialUrl(probeUrl);
      }

      if (method === "HEAD" && expectBody) {
        errors.push("HEAD probes cannot define body/JSON assertions.");
        fieldErrors.body = "Not supported with HEAD.";
      }
      var has401403 = expectStatus.some(function (st) { return st === 401 || st === 403; });
      if (has401403 && !expectCt && !expectBody && !(src.probe_config && src.probe_config.expect_headers)) {
        errors.push("Probes expecting 401/403 must specify Content-Type or expected body marker (E10).");
        fieldErrors.ct = "Content-Type or body marker required for 401/403.";
      }
    }

    if (errors.length > 0) {
      return { ok: false, errors: errors, fieldErrors: fieldErrors, normalized: null, curlCommand: null };
    }

    var hosts = [];
    var hostSet = Object.create(null);
    var addHostFrom = function (u) {
      if (!u) return;
      try {
        var h = new URL(u).hostname.toLowerCase();
        if (!hostSet[h]) {
          hostSet[h] = true;
          hosts.push(h);
        }
      } catch (_err) { /* ignore */ }
    };
    addHostFrom(probeUrl);
    addHostFrom(officialUrl);
    if (Array.isArray(src.allowed_hosts)) {
      for (var i = 0; i < src.allowed_hosts.length; i += 1) {
        var ah = String(src.allowed_hosts[i] || "").trim().toLowerCase();
        if (ah && !isIpOrLocalHost(ah) && !hostSet[ah]) {
          hostSet[ah] = true;
          hosts.push(ah);
        }
      }
    }

    var latencyNum = Number(src.degraded_latency_ms || (src.probe_config && src.probe_config.degraded_latency_ms) || 2500);
    var degradedLatencyMs = Number.isFinite(latencyNum) ? Math.max(100, Math.min(10000, Math.round(latencyNum))) : 2500;
    var probeHost = probeUrl ? new URL(probeUrl).hostname.toLowerCase() : new URL(officialUrl).hostname.toLowerCase();

    var probeConfig = null;
    if (adapter === "platform_probe") {
      probeConfig = {
        url: probeUrl,
        method: method,
        expect_status: expectStatus,
        degraded_latency_ms: degradedLatencyMs
      };
      if (expectCt) probeConfig.expect_content_type = expectCt;
      if (expectBody && method !== "HEAD") probeConfig.expect_body_contains = expectBody;
      if (src.probe_config && Array.isArray(src.probe_config.expect_json_keys)) {
        probeConfig.expect_json_keys = src.probe_config.expect_json_keys.slice(0, 6);
      }
      if (src.probe_config && src.probe_config.expect_json_equals) {
        probeConfig.expect_json_equals = src.probe_config.expect_json_equals;
      }
      if (src.probe_config && src.probe_config.expect_headers) {
        probeConfig.expect_headers = src.probe_config.expect_headers;
      }
    }

    var normalized = {
      slug: slug,
      display_name: label,
      category: category,
      tier: tier,
      canadian_focus: sanitizeCleanText(src.canadian_focus || src.canadian_focus_en || "Custom monitored service", 160),
      official_status_url: officialUrl,
      allowed_hosts: hosts,
      adapter: adapter,
      probe_endpoint: probeUrl,
      probe_type: adapter === "platform_probe" ? probeType : null,
      probe_docs_url: safeHttpsUrl(src.probe_docs_url || "") || null,
      probe_config: probeConfig,
      network: {
        service_hosts: [probeHost],
        asns: Array.isArray(src.asns) ? src.asns : [],
        ip_ranges_url: null,
        ip_ranges_docs_url: null,
        observed_prefixes: [],
        authoritative_ns: [],
        dns_cert_targets: [probeHost],
        bgp_monitor_ready: probeType === "bgp_as_overview"
      },
      region_filters: []
    };

    return {
      ok: true,
      errors: [],
      fieldErrors: fieldErrors,
      normalized: normalized,
      curlCommand: probeUrl ? buildCurlCommand(probeUrl, method) : null
    };
  }

  function defaultBuilderConfig() {
    return {
      version: 1,
      base: "blank",
      title: "Custom EyeEh Edition",
      subtitle: "",
      slaTargetPct: 99.9,
      latencyBudgetMs: 2500,
      siteOrigin: "https://status.example.ca",
      dataOrigin: "https://data.status.example.ca",
      serviceTiers: {
        critical: [],
        high: [],
        supporting: []
      },
      provinces: PROVINCE_CODES.slice(),
      asns: [],
      keywords: [],
      display: {
        density: "compact",
        cols: "auto",
        scale: "normal",
        sort: "severity",
        refreshSec: 120,
        rotateSec: 0,
        noc: false,
        kiosk: false,
        widgets: {
          banner: true,
          kpis: true,
          network: true,
          services: true,
          incidents: true,
          breaches: false
        }
      },
      customEndpoints: []
    };
  }

  function normalizeBuilderConfig(raw, allowedCatalogSlugs) {
    var src = raw && typeof raw === "object" ? raw : {};
    var def = defaultBuilderConfig();
    var allowedSet = null;
    if (Array.isArray(allowedCatalogSlugs) && allowedCatalogSlugs.length > 0) {
      allowedSet = Object.create(null);
      for (var a = 0; a < allowedCatalogSlugs.length; a += 1) allowedSet[allowedCatalogSlugs[a]] = true;
    }

    var rawBase = String(src.base || src.based_on || def.base).trim().toLowerCase();
    var base = SLUG_RE.test(rawBase) ? rawBase : def.base;
    var title = sanitizeCleanText(src.title || (src.name && src.name.en) || def.title, 48) || def.title;
    if (hasProtectedOrRawId(title)) title = def.title;
    var subtitle = sanitizeCleanText(src.subtitle || "", 96);
    if (hasProtectedOrRawId(subtitle)) subtitle = "";

    var slaNum = Number(src.slaTargetPct !== undefined ? src.slaTargetPct : src.sla_target_pct);
    var slaTargetPct = Number.isFinite(slaNum) ? Math.max(90, Math.min(99.99, Math.round(slaNum * 100) / 100)) : def.slaTargetPct;
    var latNum = Number(src.latencyBudgetMs !== undefined ? src.latencyBudgetMs : src.latency_budget_ms);
    var latencyBudgetMs = Number.isFinite(latNum) ? Math.max(200, Math.min(10000, Math.round(latNum))) : def.latencyBudgetMs;

    var siteOrigin = safeHttpsUrl(src.siteOrigin || src.site_origin || def.siteOrigin);
    siteOrigin = siteOrigin ? siteOrigin.replace(/\/+$/, "") : def.siteOrigin;
    var dataOrigin = safeHttpsUrl(src.dataOrigin || src.data_origin || def.dataOrigin);
    dataOrigin = dataOrigin ? dataOrigin.replace(/\/+$/, "") : def.dataOrigin;

    var tiersOut = { critical: [], high: [], supporting: [] };
    var seenSlugs = Object.create(null);
    var addToTier = function (slug, tier) {
      if (!SLUG_RE.test(slug) || seenSlugs[slug]) return;
      if (allowedSet && !allowedSet[slug]) return;
      if (tiersOut.critical.length + tiersOut.high.length + tiersOut.supporting.length >= MAX_SELECTED_SERVICES) return;
      seenSlugs[slug] = true;
      var t = tier === "critical" || tier === "high" ? tier : "supporting";
      tiersOut[t].push(slug);
    };

    var rawTiers = src.serviceTiers || src.service_tiers;
    if (rawTiers && typeof rawTiers === "object") {
      ["critical", "high", "supporting"].forEach(function (tName) {
        var list = Array.isArray(rawTiers[tName]) ? rawTiers[tName] : [];
        for (var i = 0; i < list.length; i += 1) {
          addToTier(String(list[i] || "").trim().toLowerCase(), tName);
        }
      });
    } else if (Array.isArray(src.services)) {
      for (var sIdx = 0; sIdx < src.services.length; sIdx += 1) {
        var item = src.services[sIdx];
        if (typeof item === "string") addToTier(item.trim().toLowerCase(), "supporting");
        else if (item && typeof item === "object" && typeof item.slug === "string") {
          addToTier(item.slug.trim().toLowerCase(), item.tier || "supporting");
        }
      }
    }

    var provs = parseProvinceList(src.provinces || src.regions);
    var asns = parseAsnList(src.asns || src.networks);
    var keywords = parseKeywordsList(src.keywords);

    var dSrc = src.display && typeof src.display === "object" ? src.display : {};
    var refNum = Number(dSrc.refreshSec !== undefined ? dSrc.refreshSec : dSrc.refresh_sec);
    var rotNum = Number(dSrc.rotateSec !== undefined ? dSrc.rotateSec : dSrc.rotate_sec);
    var wSrc = dSrc.widgets && typeof dSrc.widgets === "object" ? dSrc.widgets : {};

    var customEps = [];
    var seenEpSlugs = Object.create(null);
    var rawEps = Array.isArray(src.customEndpoints) ? src.customEndpoints : (Array.isArray(src.custom_endpoints) ? src.custom_endpoints : []);
    for (var eIdx = 0; eIdx < rawEps.length && customEps.length < MAX_CUSTOM_ENDPOINTS; eIdx += 1) {
      var candidate = rawEps[eIdx];
      var unwrapped = candidate && candidate.suggested_service ? Object.assign({}, candidate.suggested_service, { label: candidate.label, tier: candidate.tier }) : candidate;
      var check = validateCustomEndpoint(unwrapped);
      if (check.ok && check.normalized && !seenSlugs[check.normalized.slug] && !seenEpSlugs[check.normalized.slug]) {
        seenEpSlugs[check.normalized.slug] = true;
        customEps.push(check.normalized);
      }
    }

    return {
      version: 1,
      base: base,
      title: title,
      subtitle: subtitle,
      slaTargetPct: slaTargetPct,
      latencyBudgetMs: latencyBudgetMs,
      siteOrigin: siteOrigin,
      dataOrigin: dataOrigin,
      serviceTiers: tiersOut,
      provinces: provs.length > 0 ? provs : PROVINCE_CODES.slice(),
      asns: asns,
      keywords: keywords,
      display: {
        density: Object.prototype.hasOwnProperty.call(ALLOWED_DENSITIES, dSrc.density) ? dSrc.density : def.display.density,
        cols: Object.prototype.hasOwnProperty.call(ALLOWED_COLS, String(dSrc.cols || "auto")) ? String(dSrc.cols || "auto") : def.display.cols,
        scale: Object.prototype.hasOwnProperty.call(ALLOWED_SCALES, dSrc.scale) ? dSrc.scale : def.display.scale,
        sort: Object.prototype.hasOwnProperty.call(ALLOWED_SORTS, dSrc.sort) ? dSrc.sort : def.display.sort,
        refreshSec: Number.isFinite(refNum) ? Math.max(60, Math.min(600, Math.round(refNum))) : def.display.refreshSec,
        rotateSec: Number.isFinite(rotNum) && rotNum > 0 ? Math.max(10, Math.min(300, Math.round(rotNum))) : 0,
        noc: Boolean(dSrc.noc),
        kiosk: Boolean(dSrc.kiosk),
        widgets: {
          banner: wSrc.banner !== undefined ? Boolean(wSrc.banner) : true,
          kpis: wSrc.kpis !== undefined ? Boolean(wSrc.kpis) : true,
          network: wSrc.network !== undefined ? Boolean(wSrc.network) : true,
          services: wSrc.services !== undefined ? Boolean(wSrc.services) : true,
          incidents: wSrc.incidents !== undefined ? Boolean(wSrc.incidents) : true,
          breaches: Boolean(wSrc.breaches)
        }
      },
      customEndpoints: customEps
    };
  }

  function buildCustomShareUrl(config, baseSiteOrigin) {
    var origin = (baseSiteOrigin || SITE_ORIGIN).replace(/\/+$/, "");
    // Strictly build from allowlisted hash builder (custom endpoints are never encoded into URL hashes).
    var hash = buildEditionHash(config);
    var url = origin + "/sectors/custom/" + hash;
    return {
      url: url,
      hash: hash,
      length: url.length,
      tooLong: url.length > MAX_SHARE_URL_LEN
    };
  }

  var PUBLISHED_ARTIFACTS = [
    "/v1/status.json",
    "/v1/history-24h.json",
    "/v1/history-90d.json",
    "/v1/incidents.json",
    "/v1/catalog.json",
    "/feed.xml",
    "/rss.xml",
    "/v1/breaches.json",
    "/breaches.xml",
    "/v1/network-ca.json",
    "/network.xml"
  ];

  function estimateSubrequests(svc) {
    var n = 0;
    if (svc && svc.adapter === "platform_probe" && svc.probe_config) {
      n += 1;
      if (svc.probe_config.secondary_url) n += 1;
    }
    if (svc && svc.advisory_config) n += 2;
    return n;
  }

  function balanceShards(services, shardCount) {
    var counts = [];
    var fetches = [];
    for (var s = 0; s < shardCount; s += 1) {
      counts.push(0);
      fetches.push(0);
    }
    var indexed = services.map(function (svc, idx) {
      return { svc: svc, idx: idx, cost: estimateSubrequests(svc) };
    });
    indexed.sort(function (a, b) {
      if (b.cost !== a.cost) return b.cost - a.cost;
      return a.idx - b.idx;
    });
    for (var i = 0; i < indexed.length; i += 1) {
      var item = indexed[i];
      var best = 0;
      for (var cand = 1; cand < shardCount; cand += 1) {
        var bestFull = counts[best] >= 15;
        var candFull = counts[cand] >= 15;
        if (bestFull && !candFull) {
          best = cand;
        } else if (bestFull === candFull) {
          var bestFetch = fetches[best] + item.cost;
          var candFetch = fetches[cand] + item.cost;
          if (candFetch < bestFetch || (candFetch === bestFetch && counts[cand] < counts[best])) {
            best = cand;
          }
        }
      }
      services[item.idx].shard = best;
      counts[best] += 1;
      fetches[best] += item.cost;
    }
    return { counts: counts, fetches: fetches };
  }

  function buildByosBundleFiles(config, catalogServices, networksConfig) {
    var bySlug = Object.create(null);
    var list = Array.isArray(catalogServices) ? catalogServices : [];
    for (var i = 0; i < list.length; i += 1) {
      if (list[i] && list[i].slug) bySlug[list[i].slug] = list[i];
    }

    var selectedServices = [];
    var seen = Object.create(null);
    var tierOrder = ["critical", "high", "supporting"];
    for (var tIdx = 0; tIdx < tierOrder.length; tIdx += 1) {
      var tierName = tierOrder[tIdx];
      var slugs = config.serviceTiers[tierName] || [];
      for (var sIdx = 0; sIdx < slugs.length; sIdx += 1) {
        var slug = slugs[sIdx];
        if (!bySlug[slug] || seen[slug]) continue;
        seen[slug] = true;
        var cloned = JSON.parse(JSON.stringify(bySlug[slug]));
        if (cloned.probe_config) {
          cloned.probe_config.degraded_latency_ms = config.latencyBudgetMs;
        }
        cloned._tier = tierName;
        selectedServices.push(cloned);
      }
    }

    var eps = Array.isArray(config.customEndpoints) ? config.customEndpoints : [];
    for (var eIdx = 0; eIdx < eps.length; eIdx += 1) {
      var ep = eps[eIdx];
      if (!ep || seen[ep.slug]) continue;
      seen[ep.slug] = true;
      var epCopy = JSON.parse(JSON.stringify(ep));
      epCopy._tier = ep.tier || "high";
      selectedServices.push(epCopy);
    }

    var shardStats = balanceShards(selectedServices, 3);
    var editionSlug = slugify(config.title, "custom-edition");
    var workerShort = editionSlug.slice(0, 24);
    var siteOrigin = (config.siteOrigin || "https://status.example.ca").replace(/\/+$/, "");
    var dataOrigin = (config.dataOrigin || "https://data.status.example.ca").replace(/\/+$/, "");
    var dataHost = new URL(dataOrigin).hostname.toLowerCase();

    var editionProfile = {
      schema: "eyeeh-edition/1",
      id: editionSlug,
      title: config.title,
      subtitle: config.subtitle,
      based_on: config.base,
      sla_target_pct: config.slaTargetPct,
      latency_budget_ms: config.latencyBudgetMs,
      provinces: config.provinces,
      asns: config.asns,
      keywords: config.keywords,
      site_origin: siteOrigin,
      data_origin: dataOrigin,
      display: config.display,
      services: selectedServices.map(function (svc) {
        return { slug: svc.slug, tier: svc._tier || "supporting" };
      }),
      custom_endpoints: eps.map(function (ep) {
        return {
          slug: ep.slug,
          display_name: ep.display_name,
          category: ep.category,
          tier: ep.tier,
          adapter: ep.adapter,
          probe_type: ep.probe_type,
          probe_endpoint: ep.probe_endpoint,
          official_status_url: ep.official_status_url,
          allowed_hosts: ep.allowed_hosts,
          probe_config: ep.probe_config
        };
      })
    };

    var servicesCustomJson = {
      schema_version: 4,
      poll_cron: "*/2 * * * *",
      shard_count: 3,
      edition_profile: {
        schema: editionProfile.schema,
        id: editionProfile.id,
        title: editionProfile.title,
        sla_target_pct: editionProfile.slaTargetPct,
        latency_budget_ms: editionProfile.latencyBudgetMs
      },
      published_artifacts: PUBLISHED_ARTIFACTS.slice(),
      services: selectedServices.map(function (svc) {
        var copy = Object.assign({}, svc);
        delete copy._tier;
        delete copy.tier;
        return copy;
      }),
      link_only_policy: "official_link_only services are never probed; they render as 'See vendor' with network/BGP metadata and link to the official vendor portal."
    };

    var wranglerJsonc = {
      $schema: "node_modules/wrangler/config-schema.json",
      name: "eyeeh-poller-" + workerShort,
      main: "src/index.ts",
      compatibility_date: "2026-12-19",
      workers_dev: false,
      preview_urls: false,
      observability: {
        enabled: true,
        head_sampling_rate: 1,
        traces: { enabled: true, head_sampling_rate: 0.05 }
      },
      triggers: { crons: ["*/2 * * * *"] },
      d1_databases: [
        {
          binding: "EYEEH_DB",
          database_name: "eyeeh-db-" + workerShort,
          database_id: "<D1_DATABASE_ID>",
          migrations_dir: "migrations/d1"
        }
      ],
      r2_buckets: [
        {
          binding: "EYEEH_SNAPSHOTS",
          bucket_name: "eyeeh-snapshots-" + workerShort
        }
      ],
      ai: { binding: "AI" },
      vars: {
        PUBLIC_DATA_ORIGIN: dataOrigin,
        PUBLIC_SITE_ORIGIN: siteOrigin,
        SHARD_COUNT: "3"
      }
    };

    var cfConfigTs = [
      'import { bindings, defineConfig, triggers } from "cf/config";',
      "",
      "export default defineConfig({",
      "  worker: {",
      '    name: "eyeeh-poller-' + workerShort + '",',
      '    compatibilityDate: "2026-12-19",',
      '    entrypoint: "src/index.ts",',
      "    workersDev: false,",
      "    previewUrls: false,",
      "    observability: {",
      "      enabled: true,",
      "      headSamplingRate: 1,",
      "      traces: { enabled: true, headSamplingRate: 0.05 },",
      "    },",
      '    triggers: [triggers.scheduled({ schedule: "*/2 * * * *" })],',
      "    env: {",
      "      EYEEH_DB: bindings.d1({",
      '        name: "eyeeh-db-' + workerShort + '",',
      "        ...(process.env.D1_DATABASE_ID ? { id: process.env.D1_DATABASE_ID } : {}),",
      "      }),",
      '      EYEEH_SNAPSHOTS: bindings.r2({ name: "eyeeh-snapshots-' + workerShort + '" }),',
      "      AI: bindings.ai(),",
      '      PUBLIC_DATA_ORIGIN: bindings.text("' + dataOrigin + '"),',
      '      PUBLIC_SITE_ORIGIN: bindings.text("' + siteOrigin + '"),',
      '      SHARD_COUNT: bindings.text("3"),',
      "    },",
      "  },",
      "});",
      ""
    ].join("\n");

    var headersTxt = [
      "# " + config.title + " Pure-Static Pages Security & RFC 9111 Caching Headers",
      "/*",
      "  Content-Security-Policy: default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; script-src-attr 'none'; style-src 'self'; img-src 'self' " + dataOrigin + "; connect-src 'self' " + dataOrigin + " https://cloudflareinsights.com; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      "  X-Content-Type-Options: nosniff",
      "  Referrer-Policy: no-referrer",
      "  Permissions-Policy: camera=(), microphone=(), geolocation=()",
      "  X-Frame-Options: DENY",
      "  Cross-Origin-Opener-Policy: same-origin",
      "  Cross-Origin-Resource-Policy: same-site",
      "",
      "/",
      "  ! Cache-Control",
      "  Cache-Control: public, max-age=300, stale-while-revalidate=3600, stale-if-error=86400",
      ""
    ].join("\n");

    var wafPaths = PUBLISHED_ARTIFACTS.concat(selectedServices.map(function (s) {
      return "/badges/" + s.slug + ".svg";
    }));
    var wafExpr = '(http.host eq "' + dataHost + '" and (not (http.request.method in {"GET" "HEAD" "OPTIONS"}) or not (http.request.uri.path in {' + wafPaths.map(function (p) { return '"' + p + '"'; }).join(" ") + "})))";

    var csvHeader = ["slug", "display_name", "category", "tier", "adapter", "probe_type", "probe_endpoint", "official_status_url", "shard"].map(csvCell).join(",");
    var csvRows = [csvHeader];
    var mdRows = [
      "# " + config.title + " — Status Matrix",
      "",
      "- **Target SLA:** `" + config.slaTargetPct.toFixed(2) + "%` | **Latency Budget:** `" + config.latencyBudgetMs + " ms`",
      "- **Provinces:** `" + config.provinces.join(", ") + "`",
      "",
      "| Service | Tier | Probe | Badge |",
      "| --- | --- | --- | --- |"
    ];
    var htmlRows = [];
    var promLines = [
      "# HELP eyeeh_edition_sla_target_pct Configured SLA target percentage.",
      "# TYPE eyeeh_edition_sla_target_pct gauge",
      'eyeeh_edition_sla_target_pct{edition="' + editionSlug + '"} ' + config.slaTargetPct.toFixed(2),
      "# HELP eyeeh_edition_latency_budget_ms Configured latency budget in ms.",
      "# TYPE eyeeh_edition_latency_budget_ms gauge",
      'eyeeh_edition_latency_budget_ms{edition="' + editionSlug + '"} ' + config.latencyBudgetMs
    ];

    for (var rIdx = 0; rIdx < selectedServices.length; rIdx += 1) {
      var svc = selectedServices[rIdx];
      var tier = svc._tier || "supporting";
      var badgeUrl = dataOrigin + "/badges/" + svc.slug + ".svg";
      csvRows.push([
        svc.slug,
        svc.display_name,
        svc.category,
        tier,
        svc.adapter,
        svc.probe_type || "link_only",
        svc.probe_endpoint || "",
        svc.official_status_url,
        svc.shard
      ].map(csvCell).join(","));
      var safeMdName = String(svc.display_name || svc.slug).replace(/\\/g, "\\\\").replace(/\|/g, "\\|");
      mdRows.push("| " + safeMdName + " | " + tier + " | `" + (svc.probe_type || "link_only") + "` | [![" + safeMdName + "](" + badgeUrl + ")](" + siteOrigin + "/#service=" + svc.slug + ") |");
      var escHtml = String(svc.display_name || svc.slug).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
      htmlRows.push('    <tr><td>' + escHtml + "</td><td>" + tier + '</td><td><a href="' + siteOrigin + "/#service=" + svc.slug + '"><img src="' + badgeUrl + '" alt="' + escHtml + '"></a></td></tr>');
    }

    var readmeDeploy = [
      "# " + config.title + " — BYOS Cloudflare Free-Tier Deployment Guide",
      "",
      "Generated by EyeEh Custom Builder (`https://eyeeh.ca/builder/`) to run at \\$0/month on Cloudflare Free tier with a \\$1 billing alert backstop.",
      "",
      "- **Services:** " + selectedServices.length + " balanced across 3 cron shards (`" + shardStats.counts.join("/") + "` services; `" + shardStats.fetches.join("/") + "` worst-case fetches/shard)",
      "- **Site Origin:** `" + siteOrigin + "`",
      "- **Data Origin:** `" + dataOrigin + "`",
      "",
      "## Quick Deploy",
      "",
      "1. Place `services.custom.json` as `config/services.json`, `wrangler.jsonc`, `cloudflare.config.ts`, and `site/_headers` in your EyeEh fork.",
      "2. Or run `python3 scripts/generate_edition.py --profile eyeeh-profile.json --out-dir ./my-eyeeh` to regenerate full config + fallback artifacts.",
      "3. Create D1 database & R2 bucket (keep `<D1_DATABASE_ID>` placeholder out of Git per E11), apply `deploy/waf-allowlist.txt`, and deploy.",
      ""
    ].join("\n");

    var networkSummaryCount = networksConfig && Array.isArray(networksConfig.networks)
      ? networksConfig.networks.length
      : (config.asns ? config.asns.length : 0);

    return {
      editionSlug: editionSlug,
      shardStats: shardStats,
      serviceCount: selectedServices.length,
      networkCount: networkSummaryCount,
      wafExpr: wafExpr,
      wafTooLong: wafExpr.length >= 4096,
      cliCommand: "python3 scripts/generate_edition.py --profile eyeeh-profile.json --out-dir ./eyeeh-" + editionSlug,
      files: {
        "services.custom.json": JSON.stringify(servicesCustomJson, null, 2) + "\n",
        "eyeeh-profile.json": JSON.stringify(editionProfile, null, 2) + "\n",
        "wrangler.jsonc": JSON.stringify(wranglerJsonc, null, 2) + "\n",
        "cloudflare.config.ts": cfConfigTs,
        "site/_headers": headersTxt,
        "deploy/waf-allowlist.txt": wafExpr + "\n",
        "exports/services.csv": csvRows.join("\n") + "\n",
        "exports/status-report.md": mdRows.join("\n") + "\n",
        "exports/status-embed.html": "<table>\n  <thead><tr><th>Service</th><th>Tier</th><th>Status</th></tr></thead>\n  <tbody>\n" + htmlRows.join("\n") + "\n  </tbody>\n</table>\n",
        "exports/eyeeh-metrics.prom": promLines.join("\n") + "\n",
        "README-DEPLOY.md": readmeDeploy
      }
    };
  }

  var CRC32_TABLE = (function () {
    var table = new Uint32Array(256);
    for (var i = 0; i < 256; i += 1) {
      var c = i;
      for (var k = 0; k < 8; k += 1) {
        c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      }
      table[i] = c >>> 0;
    }
    return table;
  })();

  function crc32(bytes) {
    var crc = 0xffffffff;
    for (var i = 0; i < bytes.length; i += 1) {
      crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
  }

  function encodeUtf8Bytes(str) {
    if (typeof TextEncoder === "function") {
      return new TextEncoder().encode(str);
    }
    var bytes = [];
    for (var i = 0; i < str.length; i += 1) {
      var cp = str.charCodeAt(i);
      if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < str.length) {
        var lo = str.charCodeAt(i + 1);
        if (lo >= 0xdc00 && lo <= 0xdfff) {
          cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
          i += 1;
        }
      }
      if (cp < 0x80) {
        bytes.push(cp);
      } else if (cp < 0x800) {
        bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
      } else if (cp < 0x10000) {
        bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      } else {
        bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      }
    }
    return new Uint8Array(bytes);
  }

  /**
   * Zero-dependency uncompressed (STORE) PKZIP archive generator.
   * Produces a deterministic, standard .zip archive from a UTF-8 filename -> string map.
   */
  function buildStoreZip(filesMap) {
    var names = Object.keys(filesMap).sort();
    var localParts = [];
    var centralParts = [];
    var offset = 0;

    function writeU16(view, pos, val) { view.setUint16(pos, val & 0xffff, true); }
    function writeU32(view, pos, val) { view.setUint32(pos, val >>> 0, true); }

    for (var i = 0; i < names.length; i += 1) {
      var nameBytes = encodeUtf8Bytes(names[i]);
      var dataBytes = encodeUtf8Bytes(String(filesMap[names[i]] || ""));
      var sum = crc32(dataBytes);

      var lfh = new Uint8Array(30 + nameBytes.length);
      var lView = new DataView(lfh.buffer);
      writeU32(lView, 0, 0x04034b50);
      writeU16(lView, 4, 20);
      writeU16(lView, 6, 0x0800); // UTF-8 filename flag
      writeU16(lView, 8, 0);      // STORE
      writeU16(lView, 10, 0);
      writeU16(lView, 12, 0x5421);
      writeU32(lView, 14, sum);
      writeU32(lView, 18, dataBytes.length);
      writeU32(lView, 22, dataBytes.length);
      writeU16(lView, 26, nameBytes.length);
      writeU16(lView, 28, 0);
      lfh.set(nameBytes, 30);

      var cdh = new Uint8Array(46 + nameBytes.length);
      var cView = new DataView(cdh.buffer);
      writeU32(cView, 0, 0x02014b50);
      writeU16(cView, 4, 20);
      writeU16(cView, 6, 20);
      writeU16(cView, 8, 0x0800);
      writeU16(cView, 10, 0);
      writeU16(cView, 12, 0);
      writeU16(cView, 14, 0x5421);
      writeU32(cView, 16, sum);
      writeU32(cView, 20, dataBytes.length);
      writeU32(cView, 24, dataBytes.length);
      writeU16(cView, 28, nameBytes.length);
      writeU16(cView, 30, 0);
      writeU16(cView, 32, 0);
      writeU16(cView, 34, 0);
      writeU16(cView, 36, 0);
      writeU32(cView, 38, 0);
      writeU32(cView, 42, offset);
      cdh.set(nameBytes, 46);

      localParts.push(lfh, dataBytes);
      centralParts.push(cdh);
      offset += lfh.length + dataBytes.length;
    }

    var cdSize = 0;
    for (var c = 0; c < centralParts.length; c += 1) cdSize += centralParts[c].length;

    var eocd = new Uint8Array(22);
    var eView = new DataView(eocd.buffer);
    writeU32(eView, 0, 0x06054b50);
    writeU16(eView, 4, 0);
    writeU16(eView, 6, 0);
    writeU16(eView, 8, names.length);
    writeU16(eView, 10, names.length);
    writeU32(eView, 12, cdSize);
    writeU32(eView, 16, offset);
    writeU16(eView, 20, 0);

    var totalLen = offset + cdSize + eocd.length;
    var zipBytes = new Uint8Array(totalLen);
    var cursor = 0;
    for (var p = 0; p < localParts.length; p += 1) {
      zipBytes.set(localParts[p], cursor);
      cursor += localParts[p].length;
    }
    for (var q = 0; q < centralParts.length; q += 1) {
      zipBytes.set(centralParts[q], cursor);
      cursor += centralParts[q].length;
    }
    zipBytes.set(eocd, cursor);
    return zipBytes;
  }

  globalThis.__EYEEH_BUILDER_PURE__ = {
    SITE_ORIGIN: SITE_ORIGIN,
    DATA_ORIGIN: DATA_ORIGIN,
    PROVINCE_CODES: PROVINCE_CODES.slice(),
    REGION_CODES: REGION_CODES.slice(),
    CARTOGRAM_ORDER: CARTOGRAM_ORDER.slice(),
    TIER_WEIGHTS: Object.assign({}, TIER_WEIGHTS),
    STATUS_META: STATUS_META,
    BAND_META: BAND_META,
    CONFIDENCE_META: CONFIDENCE_META,
    MAX_SHARE_URL_LEN: MAX_SHARE_URL_LEN,
    MAX_SELECTED_SERVICES: MAX_SELECTED_SERVICES,
    isIpOrLocalHost: isIpOrLocalHost,
    safeHttpsUrl: safeHttpsUrl,
    safeInternalPath: safeInternalPath,
    el: el,
    csvCell: csvCell,
    csvEscape: csvEscape,
    formatAge: formatAge,
    computeStale: computeStale,
    computeSectorReadiness: computeSectorReadiness,
    computeReadiness: computeReadinessCompat,
    mapServiceConfidence: mapServiceConfidence,
    parseCustomHash: parseCustomHash,
    buildCustomHash: buildCustomHash,
    parseEditionHash: parseEditionHash,
    buildEditionHash: buildEditionHash,
    buildWallboardHref: buildWallboardHrefCompat,
    defaultBuilderConfig: defaultBuilderConfig,
    toStorageEditionRecord: toStorageEditionRecord,
    validateCustomEndpoint: validateCustomEndpoint,
    normalizeBuilderConfig: normalizeBuilderConfig,
    buildCustomShareUrl: buildCustomShareUrl,
    buildByosBundleFiles: buildByosBundleFiles,
    crc32: crc32,
    buildStoreZip: buildStoreZip
  };

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  /* ------------------------------------------------------------------------
   * Browser Builder Controller
   * ---------------------------------------------------------------------- */

  var I18N = {
    en: {
      doc_title: "EyeEh — Custom Monitoring Edition Builder",
      skip_to_main: "Skip to main content",
      tagline: "Custom Monitoring Edition Studio",
      nav_primary: "Primary",
      nav_menu: "Menu",
      nav_status: "Status",
      nav_sectors: "Sectors",
      nav_network: "Network (CA)",
      nav_breaches: "Breaches",
      nav_knowledge: "Knowledge",
      nav_intelligence: "Intelligence",
      nav_builder: "Custom Builder",
      lang_group: "Language",
      theme_group: "Color theme",
      theme_system: "System",
      theme_light: "Light",
      theme_dark: "Dark",
      bc_nav: "Breadcrumb",
      bc_home: "EyeEh",
      page_heading: "Custom Monitoring Edition Builder",
      builder_intro: "Build a tailored EyeEh edition for any Canadian sector, regional footprint, or self-hosted cloud stack in three steps. Drafts stay in your browser until you copy a share link or export your BYOS bundle.",
      stepper_aria: "Builder progress",
      step1_short: "Start & Identity",
      step2_short: "Services, Regions & Endpoints",
      step3_short: "Preview, Share & Export",
      step1_heading: "1. Pick a blueprint & edition identity",
      preset_legend: "Starting blueprint",
      saved_editions_h: "Saved browser editions",
      saved_select_label: "Saved profile",
      btn_load_saved: "Load",
      btn_delete_saved: "Delete",
      identity_heading: "Identity, SLA targets & BYOS origins",
      label_title: "Edition title (max 48 chars)",
      label_subtitle: "Team / scope subtitle",
      label_sla: "Target SLA (%)",
      label_latency: "Degraded latency budget (ms)",
      label_site_origin: "BYOS Site HTTPS Origin",
      label_data_origin: "BYOS Data Plane HTTPS Origin",
      import_heading: "Import an existing profile",
      import_label: "Import eyeeh-profile.json (\u2264 64 KB)",
      btn_reset_draft: "Reset builder draft",
      step2_heading: "2. Configure services, Canadian regions, display & custom endpoints",
      step2a_heading: "2a. Monitored services & criticality tiers",
      svc_search_label: "Filter catalog services",
      btn_select_cat: "Select visible",
      btn_clear_svcs: "Clear services",
      cat_group: "Filter by category",
      step2b_heading: "2b. Canadian provinces, territories & priority networks",
      btn_regions_all: "All 13",
      btn_regions_clear: "Clear",
      step2b_note: "Select the provinces and territories relevant to your operations. Tiles stay in row-major geographical order (YT\u2013NU, BC\u2013NL, NB\u2013NS).",
      asn_summary: "Priority Canadian ISPs & infrastructure ASNs",
      step2c_heading: "2c. Display, wallboard & breach filter defaults",
      lbl_density: "Density",
      lbl_cols: "Columns",
      lbl_scale: "Scale",
      lbl_sort: "Sort order",
      lbl_refresh: "Auto-refresh (\u2265 60s)",
      lbl_rotate: "Wallboard rotate",
      lbl_noc: "NOC Dark mode",
      lbl_kiosk: "Kiosk lock",
      lbl_w_banner: "Banner",
      lbl_w_kpis: "KPIs",
      lbl_w_network: "Network",
      lbl_w_services: "Services",
      lbl_w_incidents: "Incidents",
      lbl_w_breaches: "Breaches",
      lbl_keywords: "Breach & advisory keywords (comma-separated, max 10)",
      step2d_heading: "2d. Custom HTTPS endpoints (local & BYOS export only)",
      ep_policy_title: "Zero Browser Probing & Phishing Guard",
      ep_policy_detail: "EyeEh's public poller only probes vetted catalog services (E6/E10). Custom HTTPS endpoints are stored locally, exported into your downloadable BYOS Cloudflare Free-tier bundle, never placed into shareable #custom= URLs, and never fetched by your browser (CSP).",
      lbl_sector_preset_ep: "Import vetted Canadian BYOS preset",
      btn_add_preset_ep: "Add preset",
      ep_lbl_name: "Endpoint name",
      ep_lbl_slug: "Slug (optional)",
      ep_lbl_category: "Category",
      ep_lbl_tier: "Tier",
      ep_lbl_adapter: "Adapter",
      ep_lbl_type: "Probe type",
      ep_lbl_method: "Method",
      ep_lbl_url: "Probe HTTPS URL (:443)",
      ep_lbl_official: "Official status / portal URL",
      ep_lbl_status: "Expected status codes",
      ep_lbl_ct: "Expected Content-Type (req. for 401/403)",
      ep_lbl_body: "Expected body token or JSON key",
      btn_add_ep: "Validate & Add Endpoint",
      step3_heading: "3. Live preview, shareable link & BYOS bundle",
      preview_heading: "Live Readiness Preview",
      launch_heading: "Launch & share stateless edition",
      btn_launch_custom: "Open Live Custom Edition",
      btn_launch_wb: "Open Wallboard",
      btn_launch_kiosk: "Open Kiosk",
      btn_save_browser: "Save in browser",
      lbl_share_url: "Shareable URL (excludes private custom endpoints)",
      btn_copy_share: "Copy link",
      export_heading: "Download BYOS Cloudflare Free-tier bundle & ops exports",
      export_note: "Deploy your own zero-cost Cloudflare Worker + D1 + R2 + Pages monitor or copy individual artifacts and CLI commands.",
      btn_download_zip: "Download BYOS Stack (.zip)",
      btn_dl_services: "services.custom.json",
      btn_dl_profile: "eyeeh-profile.json",
      btn_dl_csv: "Export CSV",
      btn_dl_prom: "Prometheus (.prom)",
      btn_dl_md: "Markdown Report",
      lbl_cli_cmd: "CLI Generator Command",
      lbl_waf_expr: "R2 WAF Allowlist (ceh_waf_1)",
      btn_copy: "Copy",
      btn_back: "Back",
      btn_continue: "Continue",
      summary_heading: "Edition Summary",
      btn_jump_launch: "Go to Launch & Export",
      footer_last_update: "Last live preview:",
      poll_status: "Live preview refreshes every ~2m (pauses when hidden).",
      btn_pause_refresh: "Pause auto-refresh",
      footer_privacy_label: "Privacy:",
      footer_privacy_body: "This dashboard uses cookieless Cloudflare Web Analytics. No tracking cookies or personal data are collected. Builder drafts stay in your browser's local storage.",
      opt_dens_compact: "Compact cards",
      opt_dens_micro: "Micro NOC tiles",
      opt_dens_detailed: "Detailed cards",
      opt_cols_auto: "Auto",
      opt_scale_normal: "Normal",
      opt_scale_large: "Large (TV/NOC)",
      opt_sort_sev: "Severity first",
      opt_sort_lat: "Slowest latency",
      opt_sort_up: "Lowest uptime",
      opt_sort_cat: "By category",
      opt_sort_name: "Name (A-Z)",
      opt_rot_off: "Off",
      opt_tier_crit: "Critical (x3)",
      opt_tier_high: "High (x2)",
      opt_tier_supp: "Supporting (x1)",
      opt_adp_probe: "Direct Platform Probe",
      opt_adp_link: "Official Link Only"
    },
    fr: {
      doc_title: "EyeEh — Concepteur d'\u00e9dition de surveillance personnalis\u00e9e",
      skip_to_main: "Aller au contenu principal",
      tagline: "Atelier d'\u00e9dition sur mesure",
      nav_primary: "Navigation principale",
      nav_menu: "Menu",
      nav_status: "\u00c9tat",
      nav_sectors: "Secteurs",
      nav_network: "R\u00e9seau (CA)",
      nav_breaches: "Fuites",
      nav_knowledge: "Guides",
      nav_intelligence: "Renseignements",
      nav_builder: "Concepteur",
      lang_group: "Langue",
      theme_group: "Th\u00e8me de couleur",
      theme_system: "Syst\u00e8me",
      theme_light: "Clair",
      theme_dark: "Sombre",
      bc_nav: "Fil d'Ariane",
      bc_home: "EyeEh",
      page_heading: "Concepteur d'\u00e9dition personnalis\u00e9e",
      builder_intro: "Cr\u00e9ez une \u00e9dition EyeEh adapt\u00e9e \u00e0 tout secteur canadien, r\u00e9gion ou pile infonuagique en trois \u00e9tapes. Les brouillons restent dans votre navigateur jusqu'au partage ou \u00e0 l'exportation.",
      stepper_aria: "\u00c9tapes du concepteur",
      step1_short: "Mod\u00e8le et identit\u00e9",
      step2_short: "Services, r\u00e9gions et sondes",
      step3_short: "Aper\u00e7u, partage et export",
      step1_heading: "1. Choisir un mod\u00e8le et l'identit\u00e9",
      preset_legend: "Mod\u00e8le de d\u00e9part",
      saved_editions_h: "\u00c9ditions enregistr\u00e9es",
      saved_select_label: "Profil enregistr\u00e9",
      btn_load_saved: "Charger",
      btn_delete_saved: "Supprimer",
      identity_heading: "Identit\u00e9, objectifs SLA et origines BYOS",
      label_title: "Titre de l'\u00e9dition (max 48 car.)",
      label_subtitle: "Sous-titre d'\u00e9quipe / port\u00e9e",
      label_sla: "Cible SLA (%)",
      label_latency: "Budget de latence d\u00e9grad\u00e9e (ms)",
      label_site_origin: "Origine HTTPS du site BYOS",
      label_data_origin: "Origine HTTPS des donn\u00e9es BYOS",
      import_heading: "Importer un profil existant",
      import_label: "Importer eyeeh-profile.json (\u2264 64 Ko)",
      btn_reset_draft: "R\u00e9initialiser le brouillon",
      step2_heading: "2. Configurer services, r\u00e9gions canadiennes, affichage et points HTTPS",
      step2a_heading: "2a. Services surveill\u00e9s et criticit\u00e9",
      svc_search_label: "Filtrer les services",
      btn_select_cat: "Tout cocher (visibles)",
      btn_clear_svcs: "Tout d\u00e9cocher",
      cat_group: "Filtrer par cat\u00e9gorie",
      step2b_heading: "2b. Provinces, territoires et r\u00e9seaux prioritaires (Canada)",
      btn_regions_all: "Les 13",
      btn_regions_clear: "Effacer",
      step2b_note: "S\u00e9lectionnez les provinces et territoires pertinents. L'ordre g\u00e9ographique reste constant (YT\u2013NU, BC\u2013NL, NB\u2013NS).",
      asn_summary: "FAI et ASN canadiens prioritaires",
      step2c_heading: "2c. Affichage, mur NOC et mots-cl\u00e9s de fuites",
      lbl_density: "Densit\u00e9",
      lbl_cols: "Colonnes",
      lbl_scale: "\u00c9chelle",
      lbl_sort: "Ordre de tri",
      lbl_refresh: "Actualisation auto (\u2265 60 s)",
      lbl_rotate: "Rotation mur",
      lbl_noc: "Mode sombre NOC",
      lbl_kiosk: "Mode kiosque",
      lbl_w_banner: "Banni\u00e8re",
      lbl_w_kpis: "KPI",
      lbl_w_network: "R\u00e9seau",
      lbl_w_services: "Services",
      lbl_w_incidents: "Incidents",
      lbl_w_breaches: "Fuites",
      lbl_keywords: "Mots-cl\u00e9s fuites et avis (s\u00e9par\u00e9s par virgule, max 10)",
      step2d_heading: "2d. Points de terminaison HTTPS personnalis\u00e9s (export BYOS uniquement)",
      ep_policy_title: "Aucune sonde navigateur et protection anti-hame\u00e7onnage",
      ep_policy_detail: "Le collecteur public d'EyeEh ne sonde que les services valid\u00e9s (E6/E10). Vos points HTTPS personnalis\u00e9s restent locaux, s'exportent dans votre pile BYOS Cloudflare gratuite, ne figurent jamais dans les liens #custom= et ne sont jamais sond\u00e9s par le navigateur (CSP).",
      lbl_sector_preset_ep: "Importer un mod\u00e8le canadien BYOS v\u00e9rifi\u00e9",
      btn_add_preset_ep: "Ajouter mod\u00e8le",
      ep_lbl_name: "Nom du point",
      ep_lbl_slug: "Identifiant (optionnel)",
      ep_lbl_category: "Cat\u00e9gorie",
      ep_lbl_tier: "Criticit\u00e9",
      ep_lbl_adapter: "Adaptateur",
      ep_lbl_type: "Type de sonde",
      ep_lbl_method: "M\u00e9thode",
      ep_lbl_url: "URL HTTPS de sonde (:443)",
      ep_lbl_official: "URL officielle d'\u00e9tat / portail",
      ep_lbl_status: "Codes HTTP attendus",
      ep_lbl_ct: "Content-Type attendu (requis pour 401/403)",
      ep_lbl_body: "Jeton ou cl\u00e9 JSON attendue",
      btn_add_ep: "Valider et ajouter",
      step3_heading: "3. Aper\u00e7u en direct, lien partageable et pile BYOS",
      preview_heading: "Aper\u00e7u de disponibilit\u00e9 en direct",
      launch_heading: "Lancer et partager l'\u00e9dition sans \u00e9tat",
      btn_launch_custom: "Ouvrir l'\u00e9dition personnalis\u00e9e",
      btn_launch_wb: "Ouvrir le mur NOC",
      btn_launch_kiosk: "Ouvrir en kiosque",
      btn_save_browser: "Enregistrer dans le navigateur",
      lbl_share_url: "Lien partageable (exclut les points priv\u00e9s)",
      btn_copy_share: "Copier le lien",
      export_heading: "T\u00e9l\u00e9charger la pile BYOS gratuite et exports",
      export_note: "D\u00e9ployez votre propre instance Cloudflare Worker + D1 + R2 + Pages ou copiez les artefacts et commandes CLI.",
      btn_download_zip: "T\u00e9l\u00e9charger la pile BYOS (.zip)",
      btn_dl_services: "services.custom.json",
      btn_dl_profile: "eyeeh-profile.json",
      btn_dl_csv: "Exporter CSV",
      btn_dl_prom: "Prometheus (.prom)",
      btn_dl_md: "Rapport Markdown",
      lbl_cli_cmd: "Commande CLI",
      lbl_waf_expr: "Liste d'autorisation WAF R2 (ceh_waf_1)",
      btn_copy: "Copier",
      btn_back: "Pr\u00e9c\u00e9dent",
      btn_continue: "Continuer",
      summary_heading: "R\u00e9sum\u00e9 de l'\u00e9dition",
      btn_jump_launch: "Aller au lancement et export",
      footer_last_update: "Dernier aper\u00e7u :",
      poll_status: "Actualisation auto toutes les ~2 min (pause si l'onglet est masqu\u00e9).",
      btn_pause_refresh: "Mettre en pause",
      footer_privacy_label: "Confidentialit\u00e9 :",
      footer_privacy_body: "Ce tableau de bord utilise Cloudflare Web Analytics sans t\u00e9moins. Aucun t\u00e9moin de suivi ni donn\u00e9e personnelle n'est recueilli. Vos brouillons restent locaux.",
      opt_dens_compact: "Cartes compactes",
      opt_dens_micro: "Tuiles NOC micro",
      opt_dens_detailed: "Cartes d\u00e9taill\u00e9es",
      opt_cols_auto: "Auto",
      opt_scale_normal: "Normale",
      opt_scale_large: "Grande (TV/NOC)",
      opt_sort_sev: "Gravit\u00e9 d'abord",
      opt_sort_lat: "Latence \u00e9lev\u00e9e",
      opt_sort_up: "Disponibilit\u00e9 min.",
      opt_sort_cat: "Par cat\u00e9gorie",
      opt_sort_name: "Nom (A-Z)",
      opt_rot_off: "D\u00e9sactiv\u00e9e",
      opt_tier_crit: "Critique (x3)",
      opt_tier_high: "\u00c9lev\u00e9e (x2)",
      opt_tier_supp: "Soutien (x1)",
      opt_adp_probe: "Sonde directe plateforme",
      opt_adp_link: "Lien officiel uniquement"
    }
  };

  var state = {
    lang: "en",
    theme: "system",
    step: 1,
    sectors: [],
    regions: [],
    networks: [],
    catalogServices: [],
    liveServicesBySlug: Object.create(null),
    liveGeneratedAt: null,
    config: defaultBuilderConfig(),
    savedEditions: [],
    svcSearch: "",
    svcCategory: "all",
    poller: null
  };

  function isFr() { return state.lang === "fr"; }
  function t(en, fr) { return state.lang === "fr" ? fr : en; }
  function pick(obj, keyPrefix) {
    if (!obj) return "";
    if (obj[keyPrefix] && typeof obj[keyPrefix] === "object") {
      return isFr() && obj[keyPrefix].fr ? obj[keyPrefix].fr : (obj[keyPrefix].en || "");
    }
    var enVal = obj[keyPrefix + "_en"] || "";
    var frVal = obj[keyPrefix + "_fr"] || "";
    return isFr() && frVal ? frVal : enVal;
  }

  function announce(msg) {
    var node = getEl("announcer");
    if (!node || !msg) return;
    node.textContent = "";
    window.setTimeout(function () {
      node.textContent = msg;
    }, 30);
  }

  function setFieldError(inputEl, errEl, msg) {
    if (!inputEl || !errEl) return;
    var errId = errEl.id;
    var described = (inputEl.getAttribute("aria-describedby") || "").split(/\s+/).filter(function (id) {
      return id && id !== errId;
    });
    if (msg) {
      inputEl.setAttribute("aria-invalid", "true");
      errEl.textContent = msg;
      errEl.hidden = false;
      described.push(errId);
      inputEl.setAttribute("aria-describedby", described.join(" "));
    } else {
      inputEl.setAttribute("aria-invalid", "false");
      errEl.textContent = "";
      errEl.hidden = true;
      if (described.length > 0) inputEl.setAttribute("aria-describedby", described.join(" "));
      else inputEl.removeAttribute("aria-describedby");
    }
  }

  function copyWithFeedback(value, label, btn) {
    copyText(value).then(function (ok) {
      if (ok) {
        if (btn) applyCopyFeedback(btn, t("Copied", "Copi\u00e9"), btn.textContent);
        announce(t("Copied " + label + ".", label + " copi\u00e9."));
      } else {
        announce(t("Unable to copy automatically.", "Copie automatique impossible."));
      }
    });
  }

  function applyTheme(choice, announceChange) {
    state.theme = applyThemeChoice(choice, document, document.querySelectorAll(".theme-btn[data-theme-choice]"));
    if (announceChange) {
      announce(t("Color theme set to " + state.theme + ".", "Th\u00e8me r\u00e9gl\u00e9 sur " + state.theme + "."));
    }
  }

  function applyTranslations() {
    applyLangChoice(state.lang, document, document.querySelectorAll(".lang-btn[data-lang-choice]"));
    document.documentElement.lang = isFr() ? "fr-CA" : "en";
    var dict = I18N[state.lang] || I18N.en;
    document.title = dict.doc_title;
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var j = 0; j < nodes.length; j += 1) {
      var k = nodes[j].getAttribute("data-i18n");
      if (k && dict[k]) nodes[j].textContent = dict[k];
    }
    var ariaNodes = document.querySelectorAll("[data-i18n-aria]");
    for (var a = 0; a < ariaNodes.length; a += 1) {
      var ak = ariaNodes[a].getAttribute("data-i18n-aria");
      if (ak && dict[ak]) ariaNodes[a].setAttribute("aria-label", dict[ak]);
    }
    var setPh = function (id, en, fr) {
      var node = getEl(id);
      if (node) node.setAttribute("placeholder", t(en, fr));
    };
    setPh("svc-search", "Search service, slug, or ASN", "Rechercher service, identifiant ou ASN");
    setPh("edition-keywords-input", "bank, interac, healthcare, hospital", "banque, interac, sant\u00e9, h\u00f4pital");
    setPh("ep-label-input", "Acme Auth API", "API Auth Acme");
    setPh("ep-category-input", "Customer APIs", "API clients");
    renderAll();
  }

  function getCatalogSlugs() {
    return state.catalogServices.map(function (s) { return s.slug; });
  }

  function saveDraft() {
    var payload = JSON.stringify(toStorageEditionRecord(state.config));
    if (payload.length <= 16384) {
      writeStorage(DRAFT_STORAGE_KEY, payload);
    }
  }

  function loadSavedEditions() {
    var raw = readStorage(EDITIONS_STORAGE_KEY);
    if (!raw) return [];
    try {
      var parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      var allowed = getCatalogSlugs();
      return parsed.slice(0, 10).map(function (item) {
        return normalizeBuilderConfig(item, allowed);
      });
    } catch (_err) {
      return [];
    }
  }

  function persistSavedEditions() {
    if (state.savedEditions.length === 0) writeStorage(EDITIONS_STORAGE_KEY, null);
    else writeStorage(EDITIONS_STORAGE_KEY, JSON.stringify(state.savedEditions.slice(0, 10).map(toStorageEditionRecord)));
  }

  function getServiceTierMap() {
    var map = Object.create(null);
    ["critical", "high", "supporting"].forEach(function (tierName) {
      var arr = state.config.serviceTiers[tierName] || [];
      for (var i = 0; i < arr.length; i += 1) map[arr[i]] = tierName;
    });
    return map;
  }

  function getTotalSelectedCatalogCount() {
    var t = state.config.serviceTiers;
    return t.critical.length + t.high.length + t.supporting.length;
  }

  function applyBlueprint(blueprintId) {
    var allowed = getCatalogSlugs();
    if (blueprintId === "blank") {
      state.config = normalizeBuilderConfig({
        base: "blank",
        title: "Custom EyeEh Edition",
        provinces: PROVINCE_CODES.slice(),
        serviceTiers: { critical: [], high: [], supporting: [] }
      }, allowed);
    } else if (blueprintId === "all") {
      state.config = normalizeBuilderConfig({
        base: "all",
        title: "All Canada 33 Services",
        provinces: PROVINCE_CODES.slice(),
        serviceTiers: { critical: [], high: state.catalogServices.map(function (s) { return s.slug; }), supporting: [] }
      }, allowed);
    } else {
      var sec = state.sectors.find(function (s) { return s.slug === blueprintId; });
      if (!sec) return;
      var wp = sec.wallboard_preset || {};
      var wList = Array.isArray(wp.widgets) ? wp.widgets : ["b", "k", "n", "s", "i"];
      var reg = sec.regulatory || {};
      var bp = sec.breach_profile || {};
      state.config = normalizeBuilderConfig({
        base: sec.slug,
        title: (pick(sec, "name") || sec.slug).slice(0, 48),
        subtitle: pick(sec, "tagline").slice(0, 96),
        slaTargetPct: reg.sla_target_pct || 99.9,
        latencyBudgetMs: reg.latency_budget_ms || 2500,
        serviceTiers: sec.service_tiers || { critical: [], high: [], supporting: [] },
        provinces: sec.provinces || PROVINCE_CODES.slice(),
        asns: sec.priority_asns || [],
        keywords: bp.keywords || [],
        display: {
          density: wp.density || "compact",
          cols: wp.cols || "3",
          sort: wp.sort || "severity",
          refreshSec: Math.max(60, Number(wp.refreshSec) || 120),
          noc: Boolean(wp.noc),
          widgets: {
            banner: wList.indexOf("b") !== -1,
            kpis: wList.indexOf("k") !== -1,
            network: wList.indexOf("n") !== -1,
            services: true,
            incidents: wList.indexOf("i") !== -1,
            breaches: wList.indexOf("r") !== -1
          }
        }
      }, allowed);
    }
    saveDraft();
    renderAll();
    announce(t("Loaded blueprint: ", "Mod\u00e8le charg\u00e9 : ") + state.config.title);
  }

  function setServiceTier(slug, nextTier) {
    var tiers = state.config.serviceTiers;
    ["critical", "high", "supporting"].forEach(function (k) {
      tiers[k] = tiers[k].filter(function (s) { return s !== slug; });
    });
    if (nextTier === "critical" || nextTier === "high" || nextTier === "supporting") {
      if (getTotalSelectedCatalogCount() < MAX_SELECTED_SERVICES) {
        tiers[nextTier].push(slug);
      }
    }
    saveDraft();
    renderStep2Services();
    renderSummary();
    if (state.step === 3) renderStep3();
  }

  function showStep(stepNum) {
    var next = stepNum === 2 ? 2 : (stepNum === 3 ? 3 : 1);
    state.step = next;
    for (var i = 1; i <= 3; i += 1) {
      var sec = getEl("step-" + i);
      if (sec) sec.hidden = i !== next;
      var li = document.querySelector('#stepper .step[data-step="' + i + '"]');
      if (li) {
        if (i === next) li.setAttribute("aria-current", "step");
        else li.removeAttribute("aria-current");
      }
    }
    var backBtn = getEl("step-back-btn");
    var nextBtn = getEl("step-next-btn");
    if (backBtn) backBtn.disabled = next === 1;
    if (nextBtn) nextBtn.hidden = next === 3;
    if (next === 3) renderStep3();
    var h = getEl("step-" + next + "-h");
    if (h) h.focus();
    announce(t("Step " + next + " of 3", "\u00c9tape " + next + " sur 3"));
  }

  function renderStep1() {
    var grid = getEl("preset-grid");
    if (grid) {
      clearNode(grid);
      var choices = [
        { id: "blank", title: t("Blank Custom", "Vierge sur mesure"), meta: t("Start empty", "Partir de z\u00e9ro") },
        { id: "all", title: t("All 33 Services", "Les 33 services"), meta: t("Full CA catalog", "Catalogue complet") }
      ];
      for (var i = 0; i < state.sectors.length; i += 1) {
        var sec = state.sectors[i];
        var st = sec.service_tiers || { critical: [], high: [], supporting: [] };
        var count = (st.critical || []).length + (st.high || []).length + (st.supporting || []).length;
        choices.push({
          id: sec.slug,
          title: pick(sec, "name") || sec.slug,
          meta: count + t(" services \u00b7 ", " services \u00b7 ") + (st.critical || []).length + t(" critical", " critiques")
        });
      }
      for (var c = 0; c < choices.length; c += 1) {
        (function (ch) {
          var isSel = state.config.base === ch.id;
          var radio = el("input", {
            type: "radio",
            name: "blueprint",
            value: ch.id,
            checked: isSel
          });
          radio.addEventListener("change", function () {
            if (radio.checked) applyBlueprint(ch.id);
          });
          grid.appendChild(
            el("label", { class: "preset-card", "data-selected": isSel ? "true" : "false" }, [
              el("div", { class: "preset-card-head" }, [
                radio,
                el("span", { class: "preset-card-title" }, ch.title)
              ]),
              el("span", { class: "preset-card-meta" }, ch.meta),
              isSel ? el("span", { class: "preset-card-badge" }, t("\u2713 Selected", "\u2713 S\u00e9lectionn\u00e9")) : null
            ])
          );
        })(choices[c]);
      }
    }

    var savedBar = getEl("saved-editions-bar");
    var savedSel = getEl("saved-edition-select");
    if (savedBar && savedSel) {
      clearNode(savedSel);
      if (state.savedEditions.length === 0) {
        savedBar.hidden = true;
      } else {
        savedBar.hidden = false;
        for (var s = 0; s < state.savedEditions.length; s += 1) {
          savedSel.appendChild(el("option", { value: String(s) }, state.savedEditions[s].title));
        }
      }
    }

    var tIn = getEl("edition-title-input");
    if (tIn && tIn.value !== state.config.title) tIn.value = state.config.title;
    var sIn = getEl("edition-subtitle-input");
    if (sIn && sIn.value !== state.config.subtitle) sIn.value = state.config.subtitle;
    var slaIn = getEl("edition-sla-input");
    if (slaIn) slaIn.value = String(state.config.slaTargetPct);
    var latIn = getEl("edition-latency-input");
    if (latIn) latIn.value = String(state.config.latencyBudgetMs);
    var soIn = getEl("edition-site-origin");
    if (soIn && soIn.value !== state.config.siteOrigin) soIn.value = state.config.siteOrigin;
    var doIn = getEl("edition-data-origin");
    if (doIn && doIn.value !== state.config.dataOrigin) doIn.value = state.config.dataOrigin;
  }

  function renderStep2Services() {
    var totalSel = getTotalSelectedCatalogCount();
    var counter = getEl("svc-counter");
    if (counter) {
      counter.textContent = totalSel + " / " + MAX_SELECTED_SERVICES + t(" selected", " s\u00e9lectionn\u00e9s");
    }

    var catBar = getEl("svc-cat-bar");
    if (catBar) {
      clearNode(catBar);
      var cats = ["all"];
      var seenCat = Object.create(null);
      for (var c = 0; c < state.catalogServices.length; c += 1) {
        var catName = state.catalogServices[c].category;
        if (catName && !seenCat[catName]) {
          seenCat[catName] = true;
          cats.push(catName);
        }
      }
      for (var i = 0; i < cats.length; i += 1) {
        (function (cat) {
          var btn = el("button", {
            type: "button",
            class: "cat-btn",
            "aria-pressed": state.svcCategory === cat ? "true" : "false"
          }, cat === "all" ? t("All", "Tous") : cat);
          btn.addEventListener("click", function () {
            state.svcCategory = cat;
            renderStep2Services();
          });
          catBar.appendChild(btn);
        })(cats[i]);
      }
    }

    var listEl = getEl("svc-picker-list");
    if (!listEl) return;
    clearNode(listEl);
    var tierMap = getServiceTierMap();
    var needle = state.svcSearch.trim().toLowerCase();
    var atCap = totalSel >= MAX_SELECTED_SERVICES;

    for (var j = 0; j < state.catalogServices.length; j += 1) {
      var svc = state.catalogServices[j];
      if (state.svcCategory !== "all" && svc.category !== state.svcCategory) continue;
      if (needle) {
        var hay = (svc.display_name + " " + svc.slug + " " + svc.category).toLowerCase();
        if (hay.indexOf(needle) === -1) continue;
      }
      (function (item) {
        var curTier = tierMap[item.slug] || "excluded";
        var checked = curTier !== "excluded";
        var live = state.liveServicesBySlug[item.slug];
        var stMeta = deriveStatusMeta(live ? live.status : (item.adapter === "official_link_only" ? "link_only" : "unknown"));
        var cbId = "svc-chk-" + item.slug;

        var cbAttrs = {
          id: cbId,
          type: "checkbox",
          checked: checked
        };
        if (!checked && atCap) {
          cbAttrs["aria-disabled"] = "true";
        }
        var cb = el("input", cbAttrs);
        cb.addEventListener("change", function () {
          if (cb.checked && getTotalSelectedCatalogCount() >= MAX_SELECTED_SERVICES) {
            cb.checked = false;
            announce(t("Maximum 40 catalog services selected.", "Maximum de 40 services atteint."));
            return;
          }
          setServiceTier(item.slug, cb.checked ? "supporting" : "excluded");
        });

        var sel = el("select", {
          class: "svc-tier-select",
          "aria-label": t("Tier for ", "Criticit\u00e9 pour ") + item.display_name,
          disabled: !checked
        }, [
          el("option", { value: "critical", selected: curTier === "critical" }, t("Critical (x3)", "Critique (x3)")),
          el("option", { value: "high", selected: curTier === "high" }, t("High (x2)", "\u00c9lev\u00e9e (x2)")),
          el("option", { value: "supporting", selected: curTier === "supporting" }, t("Supporting (x1)", "Soutien (x1)")),
          el("option", { value: "excluded", selected: curTier === "excluded" }, t("Excluded", "Exclu"))
        ]);
        sel.addEventListener("change", function () {
          setServiceTier(item.slug, sel.value);
        });

        listEl.appendChild(
          el("li", { class: "svc-row" }, [
            el("div", { class: "svc-row-info" }, [
              cb,
              el("label", { for: cbId }, item.display_name),
              el("span", { class: "status-pill " + stMeta.pillClass }, [
                el("span", { class: "status-dot", "aria-hidden": "true" }),
                isFr() ? stMeta.fr : stMeta.en
              ])
            ]),
            el("div", { class: "tier-row-meta" }, [
              el("span", { class: "net-chip" }, item.category),
              sel
            ])
          ])
        );
      })(svc);
    }
  }

  function renderStep2RegionsAndNetworks() {
    var matrix = getEl("builder-region-matrix");
    if (matrix) {
      clearNode(matrix);
      var byCode = Object.create(null);
      for (var r = 0; r < state.regions.length; r += 1) {
        byCode[String(state.regions[r].code).toUpperCase()] = state.regions[r];
      }
      var selectedSet = Object.create(null);
      for (var p = 0; p < state.config.provinces.length; p += 1) {
        selectedSet[state.config.provinces[p]] = true;
      }
      for (var idx = 0; idx < CARTOGRAM_ORDER.length; idx += 1) {
        (function (code) {
          var reg = byCode[code] || { code: code, name_en: code, name_fr: code };
          var isOn = Boolean(selectedSet[code]);
          var regName = pick(reg, "name") || code;
          var btn = el("button", {
            type: "button",
            class: "region-tile",
            "data-state": isOn ? "operational" : "no_data",
            "aria-pressed": isOn ? "true" : "false"
          }, [
            el("div", { class: "region-tile-top" }, [
              el("span", { class: "region-code", "aria-hidden": "true" }, code)
            ]),
            el("span", { class: "region-name" }, regName),
            el("span", { class: "region-state" }, [
              el("span", { class: "region-glyph", "aria-hidden": "true" }, isOn ? "\u25CF" : "\u25CB"),
              el("span", { class: "region-count" }, isOn ? t("On", "Actif") : t("Off", "Exclu"))
            ])
          ]);
          btn.addEventListener("click", function () {
            var next = state.config.provinces.filter(function (x) { return x !== code; });
            if (!isOn) next.push(code);
            state.config.provinces = next.length > 0 ? next : [code];
            saveDraft();
            renderStep2RegionsAndNetworks();
            renderSummary();
          });
          matrix.appendChild(
            el("li", { class: "region-cell", "data-region": code.toLowerCase() }, btn)
          );
        })(CARTOGRAM_ORDER[idx]);
      }
    }

    var asnList = getEl("builder-asn-list");
    if (asnList) {
      clearNode(asnList);
      var asnSel = Object.create(null);
      for (var a = 0; a < state.config.asns.length; a += 1) asnSel[state.config.asns[a]] = true;
      for (var n = 0; n < state.networks.length; n += 1) {
        (function (net) {
          var cbId = "asn-chk-" + net.asn;
          var cb = el("input", { id: cbId, type: "checkbox", checked: Boolean(asnSel[net.asn]) });
          cb.addEventListener("change", function () {
            var next = state.config.asns.filter(function (x) { return x !== net.asn; });
            if (cb.checked) next.push(net.asn);
            state.config.asns = next;
            saveDraft();
            renderSummary();
          });
          asnList.appendChild(
            el("div", { class: "field-check" }, [
              cb,
              el("label", { for: cbId }, "AS" + net.asn + " " + net.name)
            ])
          );
        })(state.networks[n]);
      }
    }
  }

  function renderStep2DisplayAndEndpoints() {
    var d = state.config.display;
    var setVal = function (id, val) { var node = getEl(id); if (node) node.value = String(val); };
    var setChk = function (id, val) { var node = getEl(id); if (node) node.checked = Boolean(val); };
    setVal("wb-density-select", d.density);
    setVal("wb-cols-select", d.cols);
    setVal("wb-scale-select", d.scale);
    setVal("wb-sort-select", d.sort);
    setVal("wb-refresh-select", d.refreshSec);
    setVal("wb-rotate-select", d.rotateSec);
    setChk("wb-noc-check", d.noc);
    setChk("wb-kiosk-check", d.kiosk);
    setChk("w-banner-check", d.widgets.banner);
    setChk("w-kpis-check", d.widgets.kpis);
    setChk("w-network-check", d.widgets.network);
    setChk("w-services-check", d.widgets.services);
    setChk("w-incidents-check", d.widgets.incidents);
    setChk("w-breaches-check", d.widgets.breaches);

    var kwIn = getEl("edition-keywords-input");
    if (kwIn && kwIn.value !== state.config.keywords.join(", ")) {
      kwIn.value = state.config.keywords.join(", ");
    }

    var presetSel = getEl("sector-byos-select");
    if (presetSel && presetSel.options.length === 0) {
      var seenPreset = Object.create(null);
      for (var s = 0; s < state.sectors.length; s += 1) {
        var presets = state.sectors[s].byos_presets || [];
        for (var p = 0; p < presets.length; p += 1) {
          var ep = presets[p];
          if (!ep || !ep.slug || seenPreset[ep.slug]) continue;
          seenPreset[ep.slug] = true;
          presetSel.appendChild(
            el("option", { value: ep.slug }, ep.display_name + " (" + (pick(state.sectors[s], "name") || state.sectors[s].slug) + ")")
          );
        }
      }
    }

    var epList = getEl("custom-endpoints-list");
    if (epList) {
      clearNode(epList);
      var eps = state.config.customEndpoints || [];
      if (eps.length === 0) {
        epList.appendChild(el("li", { class: "section-note" }, t("No custom endpoints added yet.", "Aucun point personnalis\u00e9 ajout\u00e9.")));
      } else {
        for (var i = 0; i < eps.length; i += 1) {
          (function (ep, idx) {
            var curlCmd = ep.probe_endpoint ? buildCurlCommand(ep.probe_endpoint, ep.probe_config ? ep.probe_config.method : "GET") : null;
            var metaNodes = [
              el("span", { class: "net-chip" }, ep.tier),
              el("span", { class: "net-chip" }, ep.probe_type || "link_only")
            ];
            if (curlCmd) {
              var curlBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Copy curl test", "Copier test curl"));
              curlBtn.addEventListener("click", function () {
                copyWithFeedback(curlCmd, "curl command", curlBtn);
              });
              metaNodes.push(curlBtn);
            }
            var rmBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Remove", "Retirer"));
            rmBtn.addEventListener("click", function () {
              state.config.customEndpoints.splice(idx, 1);
              saveDraft();
              renderStep2DisplayAndEndpoints();
              renderSummary();
            });
            metaNodes.push(rmBtn);

            var rowChildren = [
              el("div", { class: "endpoint-row-head" }, [
                el("div", { class: "tier-row-main" }, [
                  el("strong", null, ep.display_name),
                  el("a", {
                    href: ep.probe_endpoint || ep.official_status_url,
                    target: "_blank",
                    rel: "noopener noreferrer",
                    class: "net-mono ext-link"
                  }, ep.probe_endpoint || ep.official_status_url)
                ]),
                el("div", { class: "tier-row-meta" }, metaNodes)
              ])
            ];
            if (curlCmd) {
              rowChildren.push(el("pre", { class: "endpoint-curl-block" }, el("code", null, curlCmd)));
            }
            epList.appendChild(el("li", { class: "endpoint-row" }, rowChildren));
          })(eps[i], i);
        }
      }
    }
  }

  function renderStep3() {
    var tierMap = getServiceTierMap();
    var previewServices = [];
    for (var i = 0; i < state.catalogServices.length; i += 1) {
      var catSvc = state.catalogServices[i];
      if (!tierMap[catSvc.slug]) continue;
      var live = state.liveServicesBySlug[catSvc.slug];
      previewServices.push(live ? Object.assign({}, catSvc, live) : Object.assign({}, catSvc, { status: catSvc.adapter === "official_link_only" ? "link_only" : "unknown" }));
    }
    var readiness = computeSectorReadiness(
      { service_tiers: state.config.serviceTiers, regulatory: { latency_budget_ms: state.config.latencyBudgetMs } },
      previewServices
    );

    var rCard = getEl("preview-readiness-card");
    var rVal = getEl("preview-readiness-value");
    var rBand = getEl("preview-readiness-band");
    var rMeter = getEl("preview-readiness-meter");
    var rMeta = getEl("preview-readiness-meta");
    if (rCard) rCard.setAttribute("data-band", readiness.band);
    if (rVal) rVal.textContent = readiness.score === null || readiness.band === "insufficient_data" ? "\u2014" : String(readiness.score);
    var bandText = "";
    if (rBand || rMeter) {
      var bm = readiness.bandMeta || BAND_META[readiness.band] || BAND_META.insufficient_data;
      bandText = isFr() ? bm.fr : bm.en;
      if (rBand) {
        rBand.setAttribute("data-band", readiness.band);
        clearNode(rBand);
        rBand.appendChild(el("span", { "aria-hidden": "true" }, bm.glyph));
        rBand.appendChild(document.createTextNode(" " + bandText));
      }
    }
    if (rMeter) {
      rMeter.value = readiness.score === null || readiness.band === "insufficient_data" ? 0 : readiness.score;
      rMeter.setAttribute("aria-valuetext", bandText + ", " + readiness.measuredCount + "/" + readiness.totalCount);
    }
    if (rMeta) {
      rMeta.textContent = readiness.measuredCount + " " + t("of", "sur") + " " + readiness.totalCount + t(" measured (" + readiness.coveragePct + "% coverage)", " mesur\u00e9s (" + readiness.coveragePct + " %)");
    }

    var tilesEl = getEl("preview-tiles");
    if (tilesEl) {
      clearNode(tilesEl);
      var tileSlice = previewServices.slice(0, 12);
      for (var j = 0; j < tileSlice.length; j += 1) {
        var svc = tileSlice[j];
        var meta = deriveStatusMeta(svc.status);
        tilesEl.appendChild(
          el("li", { class: "service-tile-micro service-tile-micro--" + meta.key }, [
            el("div", { class: "service-tile-micro-head" }, [
              el("strong", null, svc.display_name),
              el("span", { class: "status-pill " + meta.pillClass }, isFr() ? meta.fr : meta.en)
            ]),
            el("div", { class: "service-tile-micro-meta" }, [
              el("span", null, tierMap[svc.slug] || "supporting"),
              el("span", null, typeof svc.latency_ms === "number" ? svc.latency_ms + " ms" : "\u2014")
            ])
          ])
        );
      }
    }

    var share = buildCustomShareUrl(state.config, window.location.origin);
    var launchCustom = getEl("launch-custom-btn");
    if (launchCustom) launchCustom.setAttribute("href", "/sectors/custom/" + share.hash);
    var launchWb = getEl("launch-wallboard-btn");
    if (launchWb) launchWb.setAttribute("href", buildBuilderWallboardHref(state.config, false));
    var launchKiosk = getEl("launch-kiosk-btn");
    if (launchKiosk) launchKiosk.setAttribute("href", buildBuilderWallboardHref(state.config, true));

    var shareIn = getEl("share-url-input");
    var shareErr = getEl("share-url-err");
    if (shareIn) {
      shareIn.value = share.url;
      setFieldError(
        shareIn,
        shareErr,
        share.tooLong ? t("URL exceeds " + MAX_SHARE_URL_LEN + " chars — export JSON bundle instead.", "URL > " + MAX_SHARE_URL_LEN + " car. — utilisez l'export JSON.") : ""
      );
    }

    var bundle = buildByosBundleFiles(state.config, state.catalogServices, { networks: state.networks });
    var cliCode = getEl("cli-command-code");
    if (cliCode) cliCode.textContent = bundle.cliCommand;
    var wafCode = getEl("waf-expr-code");
    if (wafCode) wafCode.textContent = bundle.wafExpr;
  }

  function renderSummary() {
    var dl = getEl("summary-meta-list");
    if (dl) {
      clearNode(dl);
      var tCfg = state.config.serviceTiers;
      var epCount = (state.config.customEndpoints || []).length;
      var rows = [
        [t("Edition", "\u00c9dition"), state.config.title],
        [t("SLA / Latency", "SLA / Latence"), state.config.slaTargetPct + "% / " + state.config.latencyBudgetMs + " ms"],
        [t("Critical / High / Supp.", "Crit. / \u00c9l. / Sout."), tCfg.critical.length + " / " + tCfg.high.length + " / " + tCfg.supporting.length],
        [t("Custom Endpoints", "Points perso."), String(epCount)],
        [t("Regions (CA)", "R\u00e9gions (CA)"), state.config.provinces.length + " / 13"],
        [t("Priority ASNs", "ASN prioritaires"), String(state.config.asns.length)]
      ];
      for (var i = 0; i < rows.length; i += 1) {
        dl.appendChild(el("dt", null, rows[i][0]));
        dl.appendChild(el("dd", null, rows[i][1]));
      }
    }
    var bundle = buildByosBundleFiles(state.config, state.catalogServices, { networks: state.networks });
    var banner = getEl("summary-budget-banner");
    var bannerTxt = getEl("summary-budget-text");
    if (banner && bannerTxt) {
      var maxFetches = Math.max.apply(null, bundle.shardStats.fetches);
      var ok = bundle.serviceCount > 0 && bundle.serviceCount <= 45 && maxFetches <= 30 && !bundle.wafTooLong;
      banner.setAttribute("data-tone", ok ? "operational" : "degraded");
      bannerTxt.textContent = ok
        ? t("Free-tier ready: " + bundle.serviceCount + " services, max " + maxFetches + "/30 fetches/shard", "Pr\u00eat Free-tier : " + bundle.serviceCount + " services, max " + maxFetches + "/30 requ\u00eates/shard")
        : t("Select at least 1 service (max 45 total, within share link length limit)", "Choisissez au moins 1 service (max 45, dans la limite de longueur du lien)");
    }
    var summaryJumpBtn = getEl("summary-jump-launch-btn");
    if (summaryJumpBtn) {
      summaryJumpBtn.disabled = !ok;
      summaryJumpBtn.setAttribute("aria-disabled", ok ? "false" : "true");
    }
  }

  function renderAll() {
    renderStep1();
    renderStep2Services();
    renderStep2RegionsAndNetworks();
    renderStep2DisplayAndEndpoints();
    renderSummary();
    if (state.step === 3) renderStep3();
  }

  function bindEvents() {
    var langBtns = document.querySelectorAll(".lang-btn[data-lang-choice]");
    for (var l = 0; l < langBtns.length; l += 1) {
      langBtns[l].addEventListener("click", function (ev) {
        state.lang = ev.currentTarget.getAttribute("data-lang-choice") === "fr" ? "fr" : "en";
        writeStorage(LANG_STORAGE_KEY, state.lang === "en" ? null : state.lang);
        applyTranslations();
      });
    }

    var themeBtns = document.querySelectorAll(".theme-btn[data-theme-choice]");
    for (var tb = 0; tb < themeBtns.length; tb += 1) {
      themeBtns[tb].addEventListener("click", function (ev) {
        var c = ev.currentTarget.getAttribute("data-theme-choice");
        writeStorage(THEME_STORAGE_KEY, c === "system" ? null : c);
        applyTheme(c, true);
      });
    }

    var stepBtns = document.querySelectorAll("#stepper .step-btn[data-step-target]");
    for (var sb = 0; sb < stepBtns.length; sb += 1) {
      stepBtns[sb].addEventListener("click", function (ev) {
        showStep(Number(ev.currentTarget.getAttribute("data-step-target")));
      });
    }
    var backBtn = getEl("step-back-btn");
    if (backBtn) backBtn.addEventListener("click", function () { showStep(state.step - 1); });
    var nextBtn = getEl("step-next-btn");
    if (nextBtn) nextBtn.addEventListener("click", function () { showStep(state.step + 1); });
    var jumpBtn = getEl("summary-jump-launch-btn");
    if (jumpBtn) jumpBtn.addEventListener("click", function () { showStep(3); });

    var tIn = getEl("edition-title-input");
    if (tIn) {
      tIn.addEventListener("input", function () {
        var raw = tIn.value;
        var errEl = getEl("edition-title-err");
        if (hasProtectedOrRawId(raw)) {
          setFieldError(tIn, errEl, t("Contains restricted term or raw ID (E11/E12).", "Terme restreint ou identifiant brut (E11/E12)."));
          return;
        }
        setFieldError(tIn, errEl, "");
        state.config.title = sanitizeCleanText(raw, 48) || "Custom EyeEh Edition";
        saveDraft();
        renderSummary();
      });
    }

    var subIn = getEl("edition-subtitle-input");
    if (subIn) {
      subIn.addEventListener("input", function () {
        state.config.subtitle = sanitizeCleanText(subIn.value, 96);
        saveDraft();
      });
    }

    var slaIn = getEl("edition-sla-input");
    if (slaIn) {
      slaIn.addEventListener("change", function () {
        var n = Number(slaIn.value);
        var err = getEl("edition-sla-err");
        if (!Number.isFinite(n) || n < 90 || n > 99.99) {
          setFieldError(slaIn, err, t("Enter SLA between 90 and 99.99.", "SLA entre 90 et 99.99."));
          return;
        }
        setFieldError(slaIn, err, "");
        state.config.slaTargetPct = Math.round(n * 100) / 100;
        saveDraft();
        renderSummary();
      });
    }

    var latIn = getEl("edition-latency-input");
    if (latIn) {
      latIn.addEventListener("change", function () {
        var n = Number(latIn.value);
        var err = getEl("edition-latency-err");
        if (!Number.isFinite(n) || n < 200 || n > 10000) {
          setFieldError(latIn, err, t("Enter latency budget between 200 and 10000 ms.", "Latence entre 200 et 10000 ms."));
          return;
        }
        setFieldError(latIn, err, "");
        state.config.latencyBudgetMs = Math.round(n);
        saveDraft();
        renderSummary();
      });
    }

    var bindOrigin = function (id, errId, field) {
      var node = getEl(id);
      if (!node) return;
      node.addEventListener("change", function () {
        var safe = safeHttpsUrl(node.value);
        var errNode = getEl(errId);
        if (!safe) {
          setFieldError(node, errNode, t("Valid public HTTPS (:443) origin required.", "Origine HTTPS (:443) publique requise."));
          return;
        }
        setFieldError(node, errNode, "");
        state.config[field] = safe.replace(/\/+$/, "");
        saveDraft();
      });
    };
    bindOrigin("edition-site-origin", "edition-site-origin-err", "siteOrigin");
    bindOrigin("edition-data-origin", "edition-data-origin-err", "dataOrigin");

    var loadSavedBtn = getEl("load-saved-btn");
    if (loadSavedBtn) {
      loadSavedBtn.addEventListener("click", function () {
        var sel = getEl("saved-edition-select");
        var idx = sel ? Number(sel.value) : -1;
        if (idx >= 0 && state.savedEditions[idx]) {
          state.config = normalizeBuilderConfig(state.savedEditions[idx], getCatalogSlugs());
          saveDraft();
          renderAll();
          announce(t("Loaded saved edition.", "\u00c9dition charg\u00e9e."));
        }
      });
    }
    var delSavedBtn = getEl("delete-saved-btn");
    if (delSavedBtn) {
      delSavedBtn.addEventListener("click", function () {
        var sel = getEl("saved-edition-select");
        var idx = sel ? Number(sel.value) : -1;
        if (idx >= 0 && state.savedEditions[idx]) {
          state.savedEditions.splice(idx, 1);
          persistSavedEditions();
          renderStep1();
          announce(t("Deleted saved edition.", "\u00c9dition supprim\u00e9e."));
        }
      });
    }

    var importIn = getEl("import-profile-input");
    if (importIn) {
      importIn.addEventListener("change", function () {
        var errEl = getEl("import-profile-err");
        var file = importIn.files && importIn.files[0];
        if (!file) return;
        if (file.size > 65536) {
          setFieldError(importIn, errEl, t("Profile file must be <= 64 KB.", "Le fichier doit faire \u2264 64 Ko."));
          return;
        }
        file.text().then(function (txt) {
          var parsed = JSON.parse(txt);
          state.config = normalizeBuilderConfig(parsed, getCatalogSlugs());
          setFieldError(importIn, errEl, "");
          saveDraft();
          renderAll();
          announce(t("Imported profile: ", "Profil import\u00e9 : ") + state.config.title);
        }).catch(function () {
          setFieldError(importIn, errEl, t("Invalid eyeeh-profile.json file.", "Fichier eyeeh-profile.json invalide."));
        });
      });
    }

    var resetDraftBtn = getEl("reset-draft-btn");
    if (resetDraftBtn) {
      resetDraftBtn.addEventListener("click", function () {
        applyBlueprint("blank");
      });
    }

    var svcSearch = getEl("svc-search");
    if (svcSearch) {
      svcSearch.addEventListener("input", function () {
        state.svcSearch = svcSearch.value;
        renderStep2Services();
      });
    }

    var selCatBtn = getEl("svc-select-cat-btn");
    if (selCatBtn) {
      selCatBtn.addEventListener("click", function () {
        var tierMap = getServiceTierMap();
        var needle = state.svcSearch.trim().toLowerCase();
        for (var i = 0; i < state.catalogServices.length; i += 1) {
          if (getTotalSelectedCatalogCount() >= MAX_SELECTED_SERVICES) break;
          var svc = state.catalogServices[i];
          if (state.svcCategory !== "all" && svc.category !== state.svcCategory) continue;
          if (needle && (svc.display_name + " " + svc.slug).toLowerCase().indexOf(needle) === -1) continue;
          if (!tierMap[svc.slug]) {
            state.config.serviceTiers.supporting.push(svc.slug);
          }
        }
        saveDraft();
        renderStep2Services();
        renderSummary();
      });
    }

    var clearSvcsBtn = getEl("svc-clear-all-btn");
    if (clearSvcsBtn) {
      clearSvcsBtn.addEventListener("click", function () {
        state.config.serviceTiers = { critical: [], high: [], supporting: [] };
        saveDraft();
        renderStep2Services();
        renderSummary();
      });
    }

    var regAllBtn = getEl("regions-all-btn");
    if (regAllBtn) {
      regAllBtn.addEventListener("click", function () {
        state.config.provinces = PROVINCE_CODES.slice();
        saveDraft();
        renderStep2RegionsAndNetworks();
        renderSummary();
      });
    }
    var regClearBtn = getEl("regions-clear-btn");
    if (regClearBtn) {
      regClearBtn.addEventListener("click", function () {
        state.config.provinces = ["ON"];
        saveDraft();
        renderStep2RegionsAndNetworks();
        renderSummary();
      });
    }

    var bindDispSelect = function (id, key, isNum) {
      var node = getEl(id);
      if (!node) return;
      node.addEventListener("change", function () {
        state.config.display[key] = isNum ? Number(node.value) : node.value;
        saveDraft();
      });
    };
    bindDispSelect("wb-density-select", "density", false);
    bindDispSelect("wb-cols-select", "cols", false);
    bindDispSelect("wb-scale-select", "scale", false);
    bindDispSelect("wb-sort-select", "sort", false);
    bindDispSelect("wb-refresh-select", "refreshSec", true);
    bindDispSelect("wb-rotate-select", "rotateSec", true);

    var bindDispCheck = function (id, fn) {
      var node = getEl(id);
      if (!node) return;
      node.addEventListener("change", function () {
        fn(node.checked);
        saveDraft();
      });
    };
    bindDispCheck("wb-noc-check", function (v) { state.config.display.noc = v; });
    bindDispCheck("wb-kiosk-check", function (v) { state.config.display.kiosk = v; });
    bindDispCheck("w-banner-check", function (v) { state.config.display.widgets.banner = v; });
    bindDispCheck("w-kpis-check", function (v) { state.config.display.widgets.kpis = v; });
    bindDispCheck("w-network-check", function (v) { state.config.display.widgets.network = v; });
    bindDispCheck("w-services-check", function (v) { state.config.display.widgets.services = v; });
    bindDispCheck("w-incidents-check", function (v) { state.config.display.widgets.incidents = v; });
    bindDispCheck("w-breaches-check", function (v) { state.config.display.widgets.breaches = v; });

    var kwIn = getEl("edition-keywords-input");
    if (kwIn) {
      kwIn.addEventListener("change", function () {
        state.config.keywords = parseKeywordsList(kwIn.value);
        saveDraft();
      });
    }

    var addPresetBtn = getEl("add-byos-preset-btn");
    if (addPresetBtn) {
      addPresetBtn.addEventListener("click", function () {
        var sel = getEl("sector-byos-select");
        var slug = sel ? sel.value : "";
        var found = null;
        for (var s = 0; s < state.sectors.length && !found; s += 1) {
          var presets = state.sectors[s].byos_presets || [];
          for (var p = 0; p < presets.length; p += 1) {
            if (presets[p].slug === slug) {
              found = presets[p];
              break;
            }
          }
        }
        if (!found) return;
        var res = validateCustomEndpoint(Object.assign({}, found, { tier: "high" }));
        if (res.ok && res.normalized) {
          var dup = state.config.customEndpoints.some(function (x) { return x.slug === res.normalized.slug; });
          if (!dup && state.config.customEndpoints.length < MAX_CUSTOM_ENDPOINTS) {
            state.config.customEndpoints.push(res.normalized);
            saveDraft();
            renderStep2DisplayAndEndpoints();
            renderSummary();
            announce(t("Added BYOS preset: ", "Mod\u00e8le BYOS ajout\u00e9 : ") + res.normalized.display_name);
          }
        }
      });
    }

    var addEpBtn = getEl("add-ep-btn");
    if (addEpBtn) {
      addEpBtn.addEventListener("click", function () {
        var lblEl = getEl("ep-label-input");
        var urlEl = getEl("ep-url-input");
        var offUrlEl = getEl("ep-official-url-input");
        var ctEl = getEl("ep-ct-input");
        var bodyEl = getEl("ep-body-input");
        var errEl = getEl("ep-form-err");
        var clearAllEpErrors = function () {
          setFieldError(lblEl, errEl, "");
          setFieldError(urlEl, errEl, "");
          setFieldError(offUrlEl, errEl, "");
          setFieldError(ctEl, errEl, "");
          setFieldError(bodyEl, errEl, "");
        };
        var res = validateCustomEndpoint({
          label: lblEl ? lblEl.value : "",
          slug: getEl("ep-slug-input") ? getEl("ep-slug-input").value : "",
          category: getEl("ep-category-input") ? getEl("ep-category-input").value : "Custom Services",
          tier: getEl("ep-tier-select") ? getEl("ep-tier-select").value : "high",
          adapter: getEl("ep-adapter-select") ? getEl("ep-adapter-select").value : "platform_probe",
          probe_type: getEl("ep-type-select") ? getEl("ep-type-select").value : "api_health",
          method: getEl("ep-method-select") ? getEl("ep-method-select").value : "GET",
          probe_endpoint: urlEl ? urlEl.value : "",
          official_status_url: offUrlEl ? offUrlEl.value : "",
          expect_status: getEl("ep-status-input") ? getEl("ep-status-input").value : "200",
          expect_content_type: ctEl ? ctEl.value : "",
          expect_body_contains: bodyEl ? bodyEl.value : ""
        });
        if (!res.ok) {
          clearAllEpErrors();
          var fe = res.fieldErrors || {};
          var fullErr = res.errors.join(" ");
          var firstInvalid = null;
          var applyIf = function (flag, node) {
            if (flag && node) {
              setFieldError(node, errEl, fullErr);
              if (!firstInvalid) firstInvalid = node;
            }
          };
          applyIf(fe.label, lblEl);
          applyIf(fe.url, urlEl);
          applyIf(fe.official, offUrlEl);
          applyIf(fe.ct, ctEl);
          applyIf(fe.body, bodyEl);
          if (!firstInvalid && urlEl) {
            setFieldError(urlEl, errEl, fullErr);
            firstInvalid = urlEl;
          }
          if (firstInvalid && typeof firstInvalid.focus === "function") {
            firstInvalid.focus();
          }
          announce(fullErr);
          return;
        }
        var exists = state.config.customEndpoints.some(function (x) { return x.slug === res.normalized.slug; });
        if (exists) {
          clearAllEpErrors();
          setFieldError(lblEl || urlEl, errEl, t("Duplicate endpoint slug.", "Identifiant de point en double."));
          if (lblEl && typeof lblEl.focus === "function") lblEl.focus();
          return;
        }
        if (state.config.customEndpoints.length >= MAX_CUSTOM_ENDPOINTS) {
          clearAllEpErrors();
          setFieldError(urlEl, errEl, t("Maximum 15 custom endpoints reached.", "Maximum de 15 points personnalis\u00e9s atteint."));
          return;
        }
        clearAllEpErrors();
        state.config.customEndpoints.push(res.normalized);
        if (lblEl) lblEl.value = "";
        if (urlEl) urlEl.value = "";
        saveDraft();
        renderStep2DisplayAndEndpoints();
        renderSummary();
        announce(t("Validated and added endpoint: ", "Point valid\u00e9 et ajout\u00e9 : ") + res.normalized.display_name);
      });
    }

    var saveEdBtn = getEl("save-edition-btn");
    if (saveEdBtn) {
      saveEdBtn.addEventListener("click", function () {
        var copy = normalizeBuilderConfig(state.config, getCatalogSlugs());
        state.savedEditions = state.savedEditions.filter(function (x) { return x.title !== copy.title; });
        state.savedEditions.unshift(copy);
        state.savedEditions = state.savedEditions.slice(0, 10);
        persistSavedEditions();
        renderStep1();
        announce(t("Saved edition locally: ", "\u00c9dition enregistr\u00e9e : ") + copy.title);
      });
    }

    var copyShareBtn = getEl("copy-share-btn") || getEl("copy-share-url-btn");
    if (copyShareBtn) {
      copyShareBtn.addEventListener("click", function () {
        var shareIn = getEl("share-url-input");
        if (shareIn) copyWithFeedback(shareIn.value, t("edition share URL", "lien de l'\u00e9dition"), copyShareBtn);
      });
    }

    var dlZipBtn = getEl("download-zip-btn");
    if (dlZipBtn) {
      dlZipBtn.addEventListener("click", function () {
        var bundle = buildByosBundleFiles(state.config, state.catalogServices, { networks: state.networks });
        var bytes = buildStoreZip(bundle.files);
        triggerDownload("eyeeh-" + bundle.editionSlug + "-byos.zip", bytes, "application/zip");
        announce(t("Downloaded BYOS stack ZIP.", "Archive BYOS .zip t\u00e9l\u00e9charg\u00e9e."));
      });
    }

    var bindFileDownload = function (btnId, fileKey, mime) {
      var btn = getEl(btnId);
      if (!btn) return;
      btn.addEventListener("click", function () {
        var bundle = buildByosBundleFiles(state.config, state.catalogServices, { networks: state.networks });
        var baseName = fileKey.split("/").pop();
        triggerDownload(baseName, bundle.files[fileKey] || "", mime);
      });
    };
    bindFileDownload("download-services-btn", "services.custom.json", "application/json;charset=utf-8");
    bindFileDownload("download-profile-btn", "eyeeh-profile.json", "application/json;charset=utf-8");
    bindFileDownload("download-csv-btn", "exports/services.csv", "text/csv;charset=utf-8");
    bindFileDownload("download-prom-btn", "exports/eyeeh-metrics.prom", "text/plain;charset=utf-8");
    bindFileDownload("download-md-btn", "exports/status-report.md", "text/markdown;charset=utf-8");

    var copyCliBtn = getEl("copy-cli-btn");
    if (copyCliBtn) {
      copyCliBtn.addEventListener("click", function () {
        var code = getEl("cli-command-code");
        if (code) copyWithFeedback(code.textContent || "", "CLI command", copyCliBtn);
      });
    }
    var copyWafBtn = getEl("copy-waf-btn");
    if (copyWafBtn) {
      copyWafBtn.addEventListener("click", function () {
        var code = getEl("waf-expr-code");
        if (code) copyWithFeedback(code.textContent || "", "WAF expression", copyWafBtn);
      });
    }

    var pauseBtn = getEl("pause-refresh-btn");
    if (pauseBtn) {
      pauseBtn.addEventListener("click", function () {
        if (!state.poller) return;
        if (state.poller.isPaused()) {
          state.poller.resume();
        } else {
          state.poller.pause();
        }
        var next = state.poller.isPaused();
        pauseBtn.setAttribute("aria-pressed", next ? "true" : "false");
        pauseBtn.textContent = next ? t("Resume auto-refresh", "Reprendre") : t("Pause auto-refresh", "Mettre en pause");
      });
    }
  }

  function init() {
    state.lang = readSavedLang();
    applyTheme(readSavedTheme(), false);

    Promise.all([
      window.fetch(SECTORS_DATA_URL, { method: "GET" }).then(function (r) { return r.ok ? r.json() : { sectors: [] }; }).catch(function () { return { sectors: [] }; }),
      window.fetch(REGIONS_DATA_URL, { method: "GET" }).then(function (r) { return r.ok ? r.json() : { regions: [] }; }).catch(function () { return { regions: [] }; }),
      window.fetch(FALLBACK_CATALOG_URL, { method: "GET" }).then(function (r) { return r.ok ? r.json() : { services: [] }; }).catch(function () { return { services: [] }; })
    ]).then(function (results) {
      state.sectors = Array.isArray(results[0] && results[0].sectors) ? results[0].sectors : [];
      state.regions = Array.isArray(results[1] && results[1].regions) ? results[1].regions : [];
      state.catalogServices = Array.isArray(results[2] && results[2].services) ? results[2].services : [];

      var allowed = getCatalogSlugs();
      state.savedEditions = loadSavedEditions();

      var parsedHash = parseEditionHash(window.location.hash, allowed);
      var queryParams = new URLSearchParams(window.location.search || "");
      var qSector = String(queryParams.get("sector") || "").trim().toLowerCase();

      if (parsedHash) {
        state.config = normalizeBuilderConfig(parsedHash, allowed);
      } else if (qSector && state.sectors.some(function (s) { return s.slug === qSector; })) {
        applyBlueprint(qSector);
      } else {
        var rawDraft = readStorage(DRAFT_STORAGE_KEY);
        if (rawDraft) {
          try {
            state.config = normalizeBuilderConfig(JSON.parse(rawDraft), allowed);
          } catch (_err) {
            state.config = defaultBuilderConfig();
          }
        }
      }

      bindEvents();
      applyTranslations();

      state.poller = createPoller({
        url: STATUS_URL,
        baseMs: 120000,
        jitterMs: 30000,
        onData: function (snap) {
          if (snap && Array.isArray(snap.services)) {
            var map = Object.create(null);
            for (var i = 0; i < snap.services.length; i += 1) {
              if (snap.services[i] && snap.services[i].slug) {
                map[snap.services[i].slug] = snap.services[i];
              }
            }
            state.liveServicesBySlug = map;
            state.liveGeneratedAt = snap.generated_at || null;
            var lu = getEl("builder-last-updated");
            if (lu && state.liveGeneratedAt) lu.textContent = formatTimestamp(state.liveGeneratedAt, state.lang);
            renderStep2Services();
            if (state.step === 3) renderStep3();
          }
        }
      });
      state.poller.start();

      window.fetch(NETWORK_CA_URL, { method: "GET" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (netSnap) {
          if (netSnap && Array.isArray(netSnap.networks)) {
            state.networks = netSnap.networks;
            renderStep2RegionsAndNetworks();
          }
        })
        .catch(function () { /* Optional network metadata */ });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
