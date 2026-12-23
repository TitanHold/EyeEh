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

  /* =========================================================================
   * Sector Edition & Hub Pure Helpers
   * ========================================================================= */

  var VERIFICATION_META = {
    confirmed_breach: { en: "Confirmed Breach", fr: "Fuite confirmée", cls: "verif-pill--breach" },
    data_leak: { en: "Indexed Data Leak", fr: "Fuite indexée", cls: "verif-pill--leak" },
    ransomware_claim: { en: "Ransomware Claim (Unverified)", fr: "Allégation (non vérifiée)", cls: "verif-pill--claim" },
    regulator_notice: { en: "Regulator Notice", fr: "Avis de régulateur", cls: "verif-pill--regulator" },
    cyber_advisory: { en: "Federal Advisory", fr: "Avis fédéral", cls: "verif-pill--advisory" },
    exploited_cve: { en: "Actively Exploited CVE", fr: "CVE exploitée", cls: "verif-pill--cve" },
    news_report: { en: "News Report", fr: "Article de presse", cls: "verif-pill--news" }
  };

  var I18N = {
    en: {
      skip_to_main: "Skip to main content",
      tagline: "Canadian Sector Editions",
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
      bc_home: "EyeEh",
      bc_sectors: "Sectors",
      bc_custom: "Custom Edition",
      edition_bar_label: "Sector editions",
      edition_all_canada: "All Canada",
      edition_custom_cta: "+ Custom",
      hub_heading: "Canadian Industry Sector Editions",
      hub_intro: "Live service-health projections tailored to 10 Canadian economic sectors with weighted readiness scores, provincial & territorial telemetry across all 13 jurisdictions, and Canadian regulatory context.",
      hub_filter_province: "Province / Territory",
      hub_filter_all_provinces: "All Canada (10 provinces + 3 territories)",
      hub_filter_regime: "Regulatory Framework",
      hub_filter_all_regimes: "All frameworks",
      hub_filter_scope: "Edition state",
      hub_scope_all: "All 10 sectors",
      hub_scope_impacted: "Impacted now",
      hub_open_edition: "Open Edition",
      hub_customize: "Customize",
      hub_cta_title: "Build a Custom Canadian Edition",
      hub_cta_desc: "Select specific catalog services, assign Critical/High/Supporting weights, pick Canadian provinces and ASNs, and export a self-hosted BYOS bundle.",
      hub_cta_btn: "Open Custom Builder",
      hub_saved_heading: "Your Saved Local Editions",
      hub_saved_open: "Open saved edition",
      hub_showing: "Showing {shown} of {total} Canadian sector editions",
      hub_no_match: "No sector editions match your active filters.",
      readiness_heading: "Sector Readiness",
      readiness_why_btn: "How is this calculated?",
      readiness_formula_title: "Weighted Sector Readiness Method",
      readiness_formula_body: "Each measured service is weighted by tier criticality: Critical (\u00d73), High (\u00d72), Supporting (\u00d71). Scores: Operational 100%, Maintenance 90%, Degraded 50%, Partial Outage 25%, Major Outage 0%.",
      readiness_formula_gates: "Safety gates: Unknown, link-only, and vantage-held services are excluded from the score and reduce coverage. Coverage below 60% shows Insufficient Data (never a false green). Any Critical Major Outage caps score at 49 (Impaired); any Critical Partial Outage caps score at 89 (At risk).",
      readiness_excluded_heading: "Excluded / unmeasured services:",
      readiness_excluded_none: "All weighted services are currently measured.",
      readiness_meta: "{measured} of {total} weighted services measured ({cov}% coverage) \u00b7 SLA target {sla}%",
      btn_wallboard: "Wallboard",
      btn_kiosk: "Kiosk",
      btn_embed: "Embed & Export",
      btn_customize: "Customize in Builder",
      btn_edit_builder: "Edit in Builder",
      btn_close: "Close",
      btn_copy: "Copy",
      btn_copied: "Copied",
      btn_download_csv: "Download CSV",
      btn_download_json: "Download JSON",
      btn_download_prom: "Download Prometheus (.prom)",
      stale_banner: "Live status snapshot is unavailable or older than 15 minutes. Verify directly with official vendor status portals.",
      coverage_banner: "Partial measurement coverage ({cov}%). Unmeasured services are excluded rather than scored as operational.",
      critical_banner: "Critical-tier impact detected: {count} critical service(s) experiencing degraded or outage conditions.",
      custom_ignored_banner: "{count} unknown or invalid service slug(s) in the share link were ignored.",
      callout_impact_heading: "Why Outages Matter in This Sector",
      callout_regimes_heading: "Canadian Regulatory & Operational Context",
      callout_sla_label: "Target SLA",
      callout_latency_label: "Latency Budget",
      callout_disclaimer: "Informational context only \u2014 not legal advice. EyeEh does not assess your organization's compliance and is not affiliated with any monitored vendor or regulator.",
      kpi_heading: "Sector Status Summary",
      kpi_all: "All Sector Services",
      kpi_operational: "Operational",
      kpi_impacted: "Impacted",
      kpi_critical_impacted: "Critical Impacted",
      kpi_advisories: "Active Incidents",
      kpi_breaches: "Sector Breaches",
      tier_heading: "Services by Criticality Tier",
      tier_critical: "Critical Tier (\u00d73)",
      tier_high: "High Tier (\u00d72)",
      tier_supporting: "Supporting Tier (\u00d71)",
      tier_show_more: "Show supporting services ({count})",
      tier_show_less: "Collapse supporting services ({count})",
      tier_empty_filter: "No services in this edition match the active KPI filter.",
      tier_details: "Details",
      tier_budget_exceeded: "Over {budget} ms budget",
      conf_popover_title: "Status Confidence & Corroboration",
      conf_derived_note: "Derived in your browser from live probe, advisory, and Canadian network snapshots.",
      conf_backend_note: "Computed by EyeEh multi-signal accuracy engine ({score}/100).",
      conf_cause_label: "Correlated factor: ",
      sig_probe: "Direct probe",
      sig_advisory: "Vendor advisory",
      sig_dns: "DNS / DNSSEC",
      sig_network: "CA ISP / BGP",
      sig_agree: "Agrees",
      sig_disagree: "Disagrees",
      sig_stale: "Stale",
      sig_absent: "No signal",
      region_heading: "Canadian Provinces & Territories (10 + 3)",
      region_note: "Health is derived only from monitored Canadian networks, exchanges, and cloud regions mapped to each province or territory. \"No data\" means not measured \u2014 never a green light.",
      region_scope_sector: "Sector view",
      region_scope_all: "All monitored",
      region_view_matrix: "Matrix",
      region_view_table: "Table",
      region_sort_map: "Cartogram",
      region_sort_worst: "Worst first",
      region_detail_close: "Clear selection",
      region_detail_networks: "Monitored ISPs / ASNs",
      region_detail_ixps: "IXPs & Backhaul",
      region_detail_cloud: "Mapped Cloud Regions",
      region_detail_services: "Mapped Sector Services",
      region_detail_statutes: "Jurisdictional Frameworks",
      region_detail_none: "None mapped in current filter.",
      region_backhaul_prefix: "Backhaul: ",
      region_focus_sr: "sector focus region",
      region_tbl_caption: "Canadian Provincial & Territorial Health Summary",
      region_tbl_region: "Province / Territory",
      region_tbl_state: "State",
      region_tbl_asns: "Monitored ASNs",
      region_tbl_ixps: "IXPs",
      region_tbl_cloud: "Cloud Regions",
      region_tbl_impacted: "Impacted",
      incidents_heading: "Sector-Filtered Incidents & Advisories",
      incidents_empty: "No active or recent incidents recorded for services in this edition.",
      breaches_heading: "Sector-Relevant Canadian Breaches & Alerts",
      breaches_empty: "No Canadian breach or cyber advisory entries matched this sector profile.",
      breaches_corrob: "Corroborated by {n} sources",
      breaches_heuristic: "Heuristic match",
      private_heading: "Your Private Endpoints (Local Only)",
      private_note: "Stored only in this browser. EyeEh never probes custom endpoints and never includes them in shareable URLs (E6/E10).",
      private_pill: "Not monitored by EyeEh",
      custom_empty_title: "No Custom Edition Loaded",
      custom_empty_desc: "Create a tailored Canadian monitoring edition in the 3-step Custom Builder, or open one of the 10 built-in Canadian Sector Editions.",
      embed_dialog_title: "Embed & Export Sector Edition",
      embed_share_heading: "Shareable Edition Link",
      embed_downloads_heading: "Data & Ops Exports",
      embed_table_heading: "Multi-Service SVG Status Table (data.eyeeh.ca)",
      embed_feeds_heading: "Global RSS 2.0 & Atom Feeds (data.eyeeh.ca)",
      footer_last_update: "Last updated:",
      footer_poll_active: "Auto-refresh every 2m (pauses when tab is hidden).",
      footer_poll_paused: "Auto-refresh paused by user.",
      btn_pause_poll: "Pause auto-refresh",
      btn_resume_poll: "Resume auto-refresh",
      sr_new_tab: " (opens in new tab)",
      ann_lang: "Language set to English.",
      ann_theme: "Color theme set to {theme}.",
      ann_sorted_worst: "Regions sorted by severity.",
      ann_sorted_map: "Regions restored to Canadian cartogram layout."
    },
    fr: {
      skip_to_main: "Aller au contenu principal",
      tagline: "Éditions sectorielles canadiennes",
      nav_primary: "Navigation principale",
      nav_menu: "Menu",
      nav_status: "État",
      nav_sectors: "Secteurs",
      nav_network: "Réseau (CA)",
      nav_breaches: "Fuites",
      nav_knowledge: "Guides",
      nav_intelligence: "Renseignements",
      nav_builder: "Concepteur",
      lang_group: "Langue",
      theme_group: "Thème de couleur",
      theme_system: "Système",
      theme_light: "Clair",
      theme_dark: "Sombre",
      bc_home: "EyeEh",
      bc_sectors: "Secteurs",
      bc_custom: "Édition personnalisée",
      edition_bar_label: "Éditions sectorielles",
      edition_all_canada: "Tout le Canada",
      edition_custom_cta: "+ Personnaliser",
      hub_heading: "Éditions sectorielles canadiennes",
      hub_intro: "Projections en direct adaptées à 10 secteurs économiques canadiens avec indice de préparation pondéré, télémétrie pour les 13 provinces et territoires et contexte réglementaire canadien.",
      hub_filter_province: "Province / Territoire",
      hub_filter_all_provinces: "Tout le Canada (10 provinces + 3 territoires)",
      hub_filter_regime: "Cadre réglementaire",
      hub_filter_all_regimes: "Tous les cadres",
      hub_filter_scope: "État des éditions",
      hub_scope_all: "Les 10 secteurs",
      hub_scope_impacted: "Perturbés maintenant",
      hub_open_edition: "Ouvrir l'édition",
      hub_customize: "Personnaliser",
      hub_cta_title: "Créer une édition canadienne personnalisée",
      hub_cta_desc: "Sélectionnez vos services du catalogue, assignez les niveaux Critique/Élevé/Soutien, choisissez provinces et ASN, et exportez un ensemble autonome BYOS.",
      hub_cta_btn: "Ouvrir le concepteur",
      hub_saved_heading: "Vos éditions locales enregistrées",
      hub_saved_open: "Ouvrir l'édition enregistrée",
      hub_showing: "Affichage de {shown} sur {total} éditions sectorielles canadiennes",
      hub_no_match: "Aucune édition sectorielle ne correspond aux filtres actifs.",
      readiness_heading: "Préparation sectorielle",
      readiness_why_btn: "Comment est-ce calculé ?",
      readiness_formula_title: "Méthode de préparation sectorielle pondérée",
      readiness_formula_body: "Chaque service mesuré est pondéré selon sa criticité : Critique (\u00d73), Élevé (\u00d72), Soutien (\u00d71). Points : Opérationnel 100 %, Maintenance 90 %, Dégradé 50 %, Panne partielle 25 %, Panne majeure 0 %.",
      readiness_formula_gates: "Garde-fous : Les services inconnus, lien uniquement ou retenus sont exclus du calcul et réduisent la couverture. Sous 60 % de couverture, l'état affiche Données insuffisantes (jamais un faux vert). Une panne majeure critique plafonne le score à 49 (Perturbé) ; une panne partielle critique plafonne à 89 (À risque).",
      readiness_excluded_heading: "Services exclus / non mesurés :",
      readiness_excluded_none: "Tous les services pondérés sont actuellement mesurés.",
      readiness_meta: "{measured} sur {total} services pondérés mesurés (couverture {cov} %) \u00b7 Cible SLA {sla} %",
      btn_wallboard: "Mur NOC",
      btn_kiosk: "Kiosque",
      btn_embed: "Intégrer et exporter",
      btn_customize: "Personnaliser",
      btn_edit_builder: "Modifier dans le concepteur",
      btn_close: "Fermer",
      btn_copy: "Copier",
      btn_copied: "Copié",
      btn_download_csv: "Télécharger CSV",
      btn_download_json: "Télécharger JSON",
      btn_download_prom: "Télécharger Prometheus (.prom)",
      stale_banner: "L'instantané en direct est indisponible ou date de plus de 15 minutes. Vérifiez directement sur les portails officiels des fournisseurs.",
      coverage_banner: "Couverture de mesure partielle ({cov} %). Les services non mesurés sont exclus plutôt que comptés comme opérationnels.",
      critical_banner: "Impact critique détecté : {count} service(s) critique(s) en dégradation ou en panne.",
      custom_ignored_banner: "{count} identifiant(s) de service inconnu(s) dans le lien partagé ont été ignorés.",
      callout_impact_heading: "Pourquoi les pannes comptent dans ce secteur",
      callout_regimes_heading: "Contexte réglementaire et opérationnel canadien",
      callout_sla_label: "Cible SLA",
      callout_latency_label: "Budget de latence",
      callout_disclaimer: "Contexte informatif uniquement \u2014 ne constitue pas un avis juridique. EyeEh n'évalue pas la conformité de votre organisation et n'est affilié à aucun fournisseur ni régulateur.",
      kpi_heading: "Résumé de l'état sectoriel",
      kpi_all: "Tous les services",
      kpi_operational: "Opérationnels",
      kpi_impacted: "Perturbés",
      kpi_critical_impacted: "Critiques perturbés",
      kpi_advisories: "Incidents actifs",
      kpi_breaches: "Fuites sectorielles",
      tier_heading: "Services par niveau de criticité",
      tier_critical: "Niveau critique (\u00d73)",
      tier_high: "Niveau élevé (\u00d72)",
      tier_supporting: "Niveau de soutien (\u00d71)",
      tier_show_more: "Afficher les services de soutien ({count})",
      tier_show_less: "Replier les services de soutien ({count})",
      tier_empty_filter: "Aucun service de cette édition ne correspond au filtre actif.",
      tier_details: "Détails",
      tier_budget_exceeded: "Dépasse le budget de {budget} ms",
      conf_popover_title: "Confiance et corroboration de l'état",
      conf_derived_note: "Calculé dans votre navigateur à partir des sondes, avis et instantanés réseau canadiens.",
      conf_backend_note: "Calculé par le moteur de précision multi-signaux EyeEh ({score}/100).",
      conf_cause_label: "Facteur corrélé : ",
      sig_probe: "Sonde directe",
      sig_advisory: "Avis fournisseur",
      sig_dns: "DNS / DNSSEC",
      sig_network: "FAI / BGP CA",
      sig_agree: "Concorde",
      sig_disagree: "Diverge",
      sig_stale: "Ancien",
      sig_absent: "Aucun signal",
      region_heading: "Provinces et territoires du Canada (10 + 3)",
      region_note: "La santé provient uniquement des réseaux, points d'échange et régions infonuagiques surveillés pour chaque juridiction. « Aucune donnée » signifie non mesuré \u2014 jamais un feu vert.",
      region_scope_sector: "Vue secteur",
      region_scope_all: "Tout surveillé",
      region_view_matrix: "Matrice",
      region_view_table: "Tableau",
      region_sort_map: "Cartogramme",
      region_sort_worst: "Pire en premier",
      region_detail_close: "Effacer la sélection",
      region_detail_networks: "FAI / ASN surveillés",
      region_detail_ixps: "IXP et liaison",
      region_detail_cloud: "Régions infonuagiques",
      region_detail_services: "Services sectoriels associés",
      region_detail_statutes: "Cadres provinciaux / territoriaux",
      region_detail_none: "Aucun élément associé pour ce filtre.",
      region_backhaul_prefix: "Liaison : ",
      region_focus_sr: "région prioritaire du secteur",
      region_tbl_caption: "Résumé de santé des provinces et territoires canadiens",
      region_tbl_region: "Province / Territoire",
      region_tbl_state: "État",
      region_tbl_asns: "ASN surveillés",
      region_tbl_ixps: "IXP",
      region_tbl_cloud: "Régions nuagiques",
      region_tbl_impacted: "Perturbés",
      incidents_heading: "Incidents et avis filtrés pour le secteur",
      incidents_empty: "Aucun incident actif ou récent enregistré pour les services de cette édition.",
      breaches_heading: "Fuites et alertes canadiennes pertinentes",
      breaches_empty: "Aucune fuite ou alerte cyber canadienne ne correspond à ce profil sectoriel.",
      breaches_corrob: "Corroboré par {n} sources",
      breaches_heuristic: "Correspondance heuristique",
      private_heading: "Vos points de terminaison privés (local uniquement)",
      private_note: "Stockés uniquement dans ce navigateur. EyeEh ne sonde jamais les points personnalisés et ne les inclut jamais dans les liens partagés (E6/E10).",
      private_pill: "Non surveillé par EyeEh",
      custom_empty_title: "Aucune édition personnalisée chargée",
      custom_empty_desc: "Créez une édition de surveillance canadienne sur mesure dans le concepteur en 3 étapes, ou ouvrez l'une des 10 éditions sectorielles intégrées.",
      embed_dialog_title: "Intégrer et exporter l'édition sectorielle",
      embed_share_heading: "Lien partageable de l'édition",
      embed_downloads_heading: "Exports de données et d'exploitation",
      embed_table_heading: "Tableau de badges SVG multi-services (data.eyeeh.ca)",
      embed_feeds_heading: "Flux globaux RSS 2.0 et Atom (data.eyeeh.ca)",
      footer_last_update: "Dernière mise à jour :",
      footer_poll_active: "Actualisation auto toutes les 2 min (en pause lorsque l'onglet est masqué).",
      footer_poll_paused: "Actualisation automatique mise en pause.",
      btn_pause_poll: "Mettre en pause l'actualisation",
      btn_resume_poll: "Reprendre l'actualisation",
      sr_new_tab: " (s'ouvre dans un nouvel onglet)",
      ann_lang: "Langue réglée sur le français.",
      ann_theme: "Thème de couleur réglé sur {theme}.",
      ann_sorted_worst: "Régions triées par gravité.",
      ann_sorted_map: "Régions rétablies en cartogramme canadien."
    }
  };

  function filterIncidentsForSector(incidentsList, sectorSlugSet) {
    var list = Array.isArray(incidentsList) ? incidentsList : [];
    var out = [];
    for (var i = 0; i < list.length; i += 1) {
      var inc = list[i];
      if (!inc || typeof inc !== "object") {
        continue;
      }
      var slug = String(inc.service_slug || inc.serviceSlug || "").toLowerCase();
      if (!slug || (sectorSlugSet && !sectorSlugSet[slug])) {
        continue;
      }
      out.push(inc);
    }
    out.sort(function (a, b) {
      var aActive = !a.resolved_at && !a.resolvedAt ? 0 : 1;
      var bActive = !b.resolved_at && !b.resolvedAt ? 0 : 1;
      if (aActive !== bActive) return aActive - bActive;
      var aTime = Date.parse(String(a.updated_at || a.started_at || "")) || 0;
      var bTime = Date.parse(String(b.updated_at || b.started_at || "")) || 0;
      return bTime - aTime;
    });
    return out;
  }

  function matchBreachesForSector(breachesList, breachProfile) {
    var list = Array.isArray(breachesList) ? breachesList : [];
    var profile = breachProfile && typeof breachProfile === "object" ? breachProfile : {};
    var tags = Object.create(null);
    var rawTags = Array.isArray(profile.sector_tags) ? profile.sector_tags : [];
    for (var t = 0; t < rawTags.length; t += 1) {
      var tk = String(rawTags[t] || "").trim().toLowerCase();
      if (tk) tags[tk] = true;
    }

    var keywords = [];
    var rawKws = Array.isArray(profile.keywords) ? profile.keywords : [];
    for (var k = 0; k < rawKws.length; k += 1) {
      var kw = String(rawKws[k] || "").trim().toLowerCase();
      if (kw.length >= 2) keywords.push(kw);
    }

    var taggedMatches = [];
    var heuristicMatches = [];

    for (var i = 0; i < list.length; i += 1) {
      var item = list[i];
      if (!item || typeof item !== "object") {
        continue;
      }
      var isTagged = false;
      var itemSectors = Array.isArray(item.sectors) ? item.sectors : [];
      for (var s = 0; s < itemSectors.length; s += 1) {
        if (tags[String(itemSectors[s] || "").trim().toLowerCase()]) {
          isTagged = true;
          break;
        }
      }
      if (isTagged) {
        taggedMatches.push({ entry: item, matchKind: "tagged" });
        continue;
      }
      if (keywords.length === 0) {
        continue;
      }
      var haystack = [
        item.entity_name || item.title || "",
        item.summary || "",
        item.domain || "",
        Array.isArray(item.data_classes) ? item.data_classes.join(" ") : ""
      ].join(" ").toLowerCase();

      for (var j = 0; j < keywords.length; j += 1) {
        if (haystack.indexOf(keywords[j]) !== -1) {
          heuristicMatches.push({ entry: item, matchKind: "heuristic" });
          break;
        }
      }
    }

    function byDateDesc(a, b) {
      var ta = Date.parse(String(a.entry.reported_at || a.entry.breach_date || "")) || 0;
      var tb = Date.parse(String(b.entry.reported_at || b.entry.breach_date || "")) || 0;
      return tb - ta;
    }
    taggedMatches.sort(byDateDesc);
    heuristicMatches.sort(byDateDesc);

    var combined = taggedMatches.concat(heuristicMatches);
    return {
      items: combined,
      taggedCount: taggedMatches.length,
      heuristicCount: heuristicMatches.length,
      total: combined.length
    };
  }

  function buildSectorCsv(sectorName, rows, lang) {
    var headers = ["sector", "tier", "slug", "service", "status", "confidence", "latency_ms", "uptime_24h_pct", "official_status_url"];
    var lines = [headers.map(csvEscape).join(",")];
    var list = Array.isArray(rows) ? rows : [];
    for (var i = 0; i < list.length; i += 1) {
      var r = list[i];
      lines.push([
        sectorName,
        r.tier || "",
        r.slug || "",
        r.display_name || r.slug || "",
        r.status || "unknown",
        r.confidenceLevel || "none",
        isFiniteNum(r.latency_ms) ? Math.round(r.latency_ms) : "",
        isFiniteNum(r.uptime_24h_pct) ? r.uptime_24h_pct : "",
        r.official_status_url || ""
      ].map(csvEscape).join(","));
    }
    return lines.join("\n") + "\n";
  }

  function buildSectorTableSnippets(rows, lang) {
    var list = Array.isArray(rows) ? rows : [];
    var svcHdr = "Service";
    var tierHdr = lang === "fr" ? "Niveau" : "Tier";
    var statusHdr = lang === "fr" ? "Statut" : "Status";
    var mdLines = [
      "| " + svcHdr + " | " + tierHdr + " | " + statusHdr + " |",
      "| --- | --- | --- |"
    ];
    var htmlRows = [];
    for (var i = 0; i < list.length; i += 1) {
      var r = list[i];
      var safeSlug = typeof r.slug === "string" && SLUG_RE.test(r.slug) ? r.slug : "cloudflare";
      var badgeUrl = DATA_ORIGIN + "/badges/" + safeSlug + ".svg";
      var name = typeof r.display_name === "string" && r.display_name.trim() ? r.display_name.trim() : safeSlug;
      var tier = typeof r.tier === "string" ? r.tier : "supporting";
      var altText = name + (lang === "fr" ? " statut" : " status");
      mdLines.push(
        "| " + sanitizeMdCell(name) + " | " + sanitizeMdCell(tier) + " | [![" + sanitizeMdCell(altText) + "](" + badgeUrl + ")](" + PUBLIC_SITE_URL + "#service=" + safeSlug + ") |"
      );
      htmlRows.push(
        '    <tr><td>' + escapeAttr(name) + '</td><td>' + escapeAttr(tier) + '</td><td><a href="' + PUBLIC_SITE_URL + '#service=' + safeSlug + '"><img src="' + badgeUrl + '" alt="' + escapeAttr(altText) + '"></a></td></tr>'
      );
    }
    return {
      markdown: mdLines.join("\n"),
      html: '<table>\n  <thead><tr><th>' + escapeAttr(svcHdr) + '</th><th>' + escapeAttr(tierHdr) + '</th><th>' + escapeAttr(statusHdr) + '</th></tr></thead>\n  <tbody>\n' + htmlRows.join("\n") + '\n  </tbody>\n</table>'
    };
  }

  function buildSectorPrometheus(sectorSlug, readiness, rows) {
    var safeSector = SLUG_RE.test(String(sectorSlug || "")) ? String(sectorSlug) : "custom";
    var lines = [
      "# HELP eyeeh_sector_readiness_score Weighted sector readiness score (0-100, -1 when insufficient data)",
      "# TYPE eyeeh_sector_readiness_score gauge",
      'eyeeh_sector_readiness_score{sector="' + safeSector + '",band="' + (readiness ? readiness.band : "insufficient_data") + '"} ' +
        (readiness && readiness.band !== "insufficient_data" && isFiniteNum(readiness.score) ? readiness.score : -1),
      "# HELP eyeeh_sector_coverage_pct Weighted service measurement coverage percentage",
      "# TYPE eyeeh_sector_coverage_pct gauge",
      'eyeeh_sector_coverage_pct{sector="' + safeSector + '"} ' + (readiness && isFiniteNum(readiness.coveragePct) ? readiness.coveragePct : 0),
      "# HELP eyeeh_service_up Service operational indicator (1=operational/maintenance, 0=impacted/unknown)",
      "# TYPE eyeeh_service_up gauge"
    ];
    var list = Array.isArray(rows) ? rows : [];
    for (var i = 0; i < list.length; i += 1) {
      var r = list[i];
      if (!r || !SLUG_RE.test(String(r.slug || ""))) continue;
      var up = r.status === "operational" || r.status === "maintenance" ? 1 : 0;
      lines.push('eyeeh_service_up{sector="' + safeSector + '",service="' + r.slug + '",tier="' + (r.tier || "supporting") + '"} ' + up);
      if (isFiniteNum(r.latency_ms)) {
        lines.push('eyeeh_service_latency_ms{sector="' + safeSector + '",service="' + r.slug + '"} ' + Math.round(r.latency_ms));
      }
    }
    return lines.join("\n") + "\n";
  }

  function readLocalCustomEndpoints(preferredBase) {
    var out = [];
    var seenUrl = Object.create(null);

    function collectFromRecord(rec) {
      if (!rec || typeof rec !== "object" || !Array.isArray(rec.custom_endpoints)) {
        return;
      }
      for (var i = 0; i < rec.custom_endpoints.length && out.length < 15; i += 1) {
        var ep = rec.custom_endpoints[i];
        if (!ep || typeof ep !== "object") continue;
        var url = safeHttpsUrl(ep.url || ep.probe_endpoint || ep.official_status_url || "");
        if (!url || seenUrl[url]) continue;
        seenUrl[url] = true;
        out.push({
          label: sanitizePlainLabel(ep.label || ep.display_name || ep.slug || url, 48) || "Private Endpoint",
          url: url,
          tier: Object.prototype.hasOwnProperty.call(TIER_WEIGHTS, ep.tier) ? ep.tier : "supporting",
          kind: ep.kind === "probe_candidate" ? "probe_candidate" : "status_link"
        });
      }
    }

    var savedRaw = readStorage(SAVED_EDITIONS_STORAGE_KEY);
    if (savedRaw) {
      try {
        var parsedSaved = JSON.parse(savedRaw);
        if (Array.isArray(parsedSaved)) {
          for (var s = 0; s < parsedSaved.length; s += 1) {
            if (!preferredBase || parsedSaved[s].base === preferredBase || parsedSaved[s].id === preferredBase) {
              collectFromRecord(parsedSaved[s]);
            }
          }
          if (out.length === 0) {
            for (var s2 = 0; s2 < parsedSaved.length; s2 += 1) {
              collectFromRecord(parsedSaved[s2]);
            }
          }
        }
      } catch (_err) {
        /* ignore malformed localStorage */
      }
    }

    var draftRaw = readStorage(BUILDER_DRAFT_STORAGE_KEY);
    if (draftRaw) {
      try {
        collectFromRecord(JSON.parse(draftRaw));
      } catch (_err) {
        /* ignore malformed draft */
      }
    }

    return out;
  }

  function readSavedLocalEditions() {
    var raw = readStorage(SAVED_EDITIONS_STORAGE_KEY);
    if (!raw) {
      return [];
    }
    try {
      var parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.slice(0, 10) : [];
    } catch (_err) {
      return [];
    }
  }

  globalThis.__EYEEH_SECTOR_PURE__ = {
    DATA_ORIGIN: DATA_ORIGIN,
    PUBLIC_SITE_URL: PUBLIC_SITE_URL,
    MIN_POLL_MS: MIN_POLL_MS,
    STALE_THRESHOLD_MS: STALE_THRESHOLD_MS,
    MAX_CUSTOM_HASH_LEN: MAX_CUSTOM_HASH_LEN,
    TIER_WEIGHTS: TIER_WEIGHTS,
    STATE_SCORE: STATE_SCORE,
    REGION_CODES: REGION_CODES,
    CARTOGRAM_ORDER: CARTOGRAM_ORDER,
    STATUS_META: STATUS_META,
    BAND_META: BAND_META,
    CONFIDENCE_META: CONFIDENCE_META,
    I18N: I18N,
    el: el,
    safeHttpsUrl: safeHttpsUrl,
    safeInternalPath: safeInternalPath,
    isIpOrLocalHost: isIpOrLocalHost,
    csvEscape: csvEscape,
    csvCell: csvCell,
    escapeAttr: escapeAttr,
    sanitizeMdCell: sanitizeMdCell,
    computeStale: computeStale,
    formatAge: formatAge,
    deriveStatusMeta: deriveStatusMeta,
    createPoller: createPoller,
    computeSectorReadiness: computeSectorReadiness,
    computeReadiness: computeReadiness,
    mapServiceConfidence: mapServiceConfidence,
    deriveConfidence: deriveConfidence,
    parseCustomHash: parseCustomHash,
    buildCustomHash: buildCustomHash,
    buildWallboardHref: buildWallboardHref,
    computeRegionHealth: computeRegionHealth,
    computeAllRegionsHealth: computeAllRegionsHealth,
    filterIncidentsForSector: filterIncidentsForSector,
    matchBreachesForSector: matchBreachesForSector,
    buildSectorCsv: buildSectorCsv,
    buildSectorTableSnippets: buildSectorTableSnippets,
    buildSectorPrometheus: buildSectorPrometheus,
    readLocalCustomEndpoints: readLocalCustomEndpoints
  };

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  /* =========================================================================
   * Runtime Application State & DOM Rendering
   * ========================================================================= */

  var app = {
    mode: "none",
    sectorSlug: null,
    lang: "en",
    theme: "system",
    sectorsCfg: null,
    regionsCfg: null,
    statusSnap: null,
    fallbackMode: false,
    networkSnap: null,
    incidentsSnap: null,
    breachesSnap: null,
    customParsed: null,
    hubProvince: "all",
    hubRegime: "all",
    hubImpactOnly: false,
    kpiFilter: "all",
    supportingExpanded: false,
    regionScope: "sector",
    regionView: "matrix",
    regionSort: "map",
    selectedRegionCode: null,
    statusPoller: null,
    netPoller: null,
    lastAnnounceMs: 0,
    lastBand: null,
    currentSectorView: null,
    currentRows: [],
    currentReadiness: null
  };

  function tr(key, vars) {
    var dict = I18N[app.lang] || I18N.en;
    var text = Object.prototype.hasOwnProperty.call(dict, key)
      ? dict[key]
      : (Object.prototype.hasOwnProperty.call(I18N.en, key) ? I18N.en[key] : key);
    if (vars && typeof vars === "object") {
      var ks = Object.keys(vars);
      for (var i = 0; i < ks.length; i += 1) {
        text = text.replace("{" + ks[i] + "}", String(vars[ks[i]]));
      }
    }
    return text;
  }

  function announce(msg, force) {
    var node = getEl("announcer");
    if (!node || !msg) {
      return;
    }
    var now = Date.now();
    if (!force && now - app.lastAnnounceMs < 4000) {
      return;
    }
    app.lastAnnounceMs = now;
    node.textContent = "";
    window.setTimeout(function () {
      node.textContent = msg;
    }, 30);
  }

  function applyStaticI18n() {
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i += 1) {
      var key = nodes[i].getAttribute("data-i18n");
      if (key && Object.prototype.hasOwnProperty.call(I18N.en, key)) {
        nodes[i].textContent = tr(key);
      }
    }
    var ariaNodes = document.querySelectorAll("[data-i18n-aria]");
    for (var j = 0; j < ariaNodes.length; j += 1) {
      var aKey = ariaNodes[j].getAttribute("data-i18n-aria");
      if (aKey && Object.prototype.hasOwnProperty.call(I18N.en, aKey)) {
        ariaNodes[j].setAttribute("aria-label", tr(aKey));
      }
    }
  }

  function computeServiceUptime24h(svc) {
    if (!svc || !Array.isArray(svc.bars_24h) || svc.bars_24h.length === 0) {
      return null;
    }
    var ok = 0;
    var measured = 0;
    for (var i = 0; i < svc.bars_24h.length; i += 1) {
      var b = svc.bars_24h[i];
      var st = typeof b === "string" ? b : (b && typeof b.status === "string" ? b.status : "no_data");
      if (st === "no_data" || st === "unknown" || st === "link_only") {
        continue;
      }
      measured += 1;
      if (st === "operational" || st === "maintenance") {
        ok += 1;
      }
    }
    if (measured === 0) {
      return null;
    }
    return Math.round((1000 * ok) / measured) / 10;
  }

  function getCatalogSlugSet() {
    var set = Object.create(null);
    var svcs = app.statusSnap && Array.isArray(app.statusSnap.services) ? app.statusSnap.services : [];
    for (var i = 0; i < svcs.length; i += 1) {
      if (svcs[i] && typeof svcs[i].slug === "string") {
        set[svcs[i].slug.toLowerCase()] = true;
      }
    }
    return Object.keys(set).length > 0 ? Object.keys(set) : null;
  }

  function findSectorBySlug(slug) {
    var list = app.sectorsCfg && Array.isArray(app.sectorsCfg.sectors) ? app.sectorsCfg.sectors : [];
    for (var i = 0; i < list.length; i += 1) {
      if (list[i] && list[i].slug === slug) {
        return list[i];
      }
    }
    return null;
  }

  function buildActiveSectorView() {
    if (app.mode === "edition") {
      return findSectorBySlug(app.sectorSlug);
    }
    if (app.mode === "custom") {
      var catalogSlugs = getCatalogSlugSet();
      app.customParsed = parseCustomHash(window.location.hash, catalogSlugs);
      var cfg = app.customParsed.active ? app.customParsed.config : null;

      if (!cfg) {
        var saved = readSavedLocalEditions();
        if (saved.length > 0 && saved[0] && typeof saved[0] === "object") {
          var first = saved[0];
          cfg = {
            version: 1,
            base: first.base || "custom",
            title: sanitizePlainLabel(first.title || first.name_en || "Saved Custom Edition", 48),
            subtitle: sanitizePlainLabel(first.subtitle || "", 96),
            sla_target_pct: isFiniteNum(first.sla_target_pct) ? first.sla_target_pct : 99.9,
            latency_budget_ms: isFiniteNum(first.latency_budget_ms) ? first.latency_budget_ms : 2000,
            service_tiers: first.service_tiers || { critical: [], high: [], supporting: [] },
            provinces: Array.isArray(first.provinces) ? first.provinces : REGION_CODES.slice(),
            priority_asns: Array.isArray(first.priority_asns) ? first.priority_asns : [],
            keywords: Array.isArray(first.keywords) ? first.keywords : [],
            density: first.density || "compact",
            cols: first.cols || "3",
            sort: first.sort || "severity",
            refreshSec: isFiniteNum(first.refreshSec) ? Math.max(60, first.refreshSec) : 120,
            noc: Boolean(first.noc),
            kiosk: Boolean(first.kiosk)
          };
        }
      }
      if (!cfg) {
        return null;
      }

      var baseSector = cfg.base && cfg.base !== "custom" ? findSectorBySlug(cfg.base) : null;
      return {
        slug: "custom",
        code: baseSector ? baseSector.code : "CU",
        name_en: cfg.title,
        name_fr: cfg.title,
        tagline_en: cfg.subtitle || (baseSector ? baseSector.tagline_en : "Custom Canadian monitoring edition built in EyeEh."),
        tagline_fr: cfg.subtitle || (baseSector ? baseSector.tagline_fr : "Édition de surveillance canadienne personnalisée dans EyeEh."),
        description_en: baseSector ? baseSector.description_en : "Custom weighted service view configured for your Canadian operations.",
        description_fr: baseSector ? baseSector.description_fr : "Vue de services pondérée personnalisée pour vos opérations canadiennes.",
        regulatory: {
          summary_en: baseSector && baseSector.regulatory ? baseSector.regulatory.summary_en : "Custom operational SLA and latency thresholds configured locally.",
          summary_fr: baseSector && baseSector.regulatory ? baseSector.regulatory.summary_fr : "Seuils SLA et budgets de latence personnalisés configurés localement.",
          sla_target_pct: cfg.sla_target_pct,
          latency_budget_ms: cfg.latency_budget_ms,
          frameworks: baseSector && baseSector.regulatory && Array.isArray(baseSector.regulatory.frameworks) ? baseSector.regulatory.frameworks : []
        },
        service_tiers: cfg.service_tiers,
        provinces: cfg.provinces.length > 0 ? cfg.provinces : (baseSector ? baseSector.provinces : REGION_CODES.slice()),
        priority_asns: cfg.priority_asns.length > 0 ? cfg.priority_asns : (baseSector ? baseSector.priority_asns : []),
        priority_ixps: baseSector ? baseSector.priority_ixps : [],
        breach_profile: {
          sector_tags: baseSector && baseSector.breach_profile ? baseSector.breach_profile.sector_tags : [],
          keywords: cfg.keywords.length > 0 ? cfg.keywords : (baseSector && baseSector.breach_profile ? baseSector.breach_profile.keywords : [])
        },
        wallboard_preset: {
          noc: cfg.noc !== false,
          density: cfg.density || "compact",
          cols: cfg.cols || "3",
          sort: cfg.sort || "severity",
          refreshSec: Math.max(60, cfg.refreshSec || 120),
          widgets: ["b", "k", "s", "i", "r"]
        },
        baseSlug: cfg.base || "custom"
      };
    }
    return null;
  }

  function renderEditionBarStates() {
    var bar = getEl("edition-bar");
    if (!bar || !app.sectorsCfg || !Array.isArray(app.sectorsCfg.sectors)) {
      return;
    }
    var svcs = app.statusSnap && Array.isArray(app.statusSnap.services) ? app.statusSnap.services : [];
    var chips = bar.querySelectorAll(".edition-chip[data-sector]");
    for (var i = 0; i < chips.length; i += 1) {
      var chip = chips[i];
      var slug = chip.getAttribute("data-sector");
      var sec = findSectorBySlug(slug);
      if (!sec) continue;
      var nameNode = chip.querySelector(".edition-chip-name");
      if (nameNode) {
        nameNode.textContent = pickBilingual(sec, "name", app.lang);
      }
      var stateNode = chip.querySelector(".edition-chip-state");
      if (stateNode) {
        var readiness = computeSectorReadiness(sec, svcs);
        var bm = readiness.bandMeta;
        stateNode.setAttribute("data-band", readiness.band);
        clearNode(stateNode);
        stateNode.appendChild(el("span", { "aria-hidden": "true" }, bm.glyph));
        stateNode.appendChild(
          el("span", { class: "visually-hidden" }, ": " + (app.lang === "fr" ? bm.fr : bm.en))
        );
      }
    }
  }

  function scrollActiveEditionChip() {
    var active = document.querySelector("#edition-bar .edition-chip[aria-current=\"page\"]");
    if (!active || typeof active.scrollIntoView !== "function") {
      return;
    }
    var reduced = typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    try {
      active.scrollIntoView({ inline: "center", block: "nearest", behavior: reduced ? "auto" : "smooth" });
    } catch (_err) {
      /* ignore older engines */
    }
  }

  function updateFooterMeta() {
    var timeEl = getEl("last-updated");
    if (timeEl) {
      var iso = app.statusSnap && app.statusSnap.generated_at ? app.statusSnap.generated_at : null;
      timeEl.textContent = formatTimestamp(iso, app.lang);
      if (iso) {
        timeEl.setAttribute("datetime", iso);
      }
    }
    var pollText = getEl("poll-status");
    var pauseBtn = getEl("pause-poll-btn");
    var isPaused = Boolean(app.statusPoller && app.statusPoller.isPaused());
    if (pollText) {
      pollText.textContent = isPaused ? tr("footer_poll_paused") : tr("footer_poll_active");
    }
    if (pauseBtn) {
      pauseBtn.setAttribute("aria-pressed", isPaused ? "true" : "false");
      pauseBtn.textContent = isPaused ? tr("btn_resume_poll") : tr("btn_pause_poll");
    }
  }

  function renderStaleBanner() {
    var banner = getEl("stale-banner");
    var textEl = getEl("stale-banner-text");
    if (!banner) {
      return;
    }
    var staleInfo = computeStale(app.statusSnap && app.statusSnap.generated_at);
    var show = app.fallbackMode || !app.statusSnap || staleInfo.stale;
    if (show) {
      banner.removeAttribute("hidden");
      if (textEl) {
        textEl.textContent = tr("stale_banner");
      }
    } else {
      banner.setAttribute("hidden", "");
    }
  }

  /* =========================================================================
   * Hub Mode Renderer (/sectors/)
   * ========================================================================= */

  function populateHubFilters() {
    var provSel = getEl("hub-province-filter");
    if (provSel && app.regionsCfg && Array.isArray(app.regionsCfg.regions)) {
      var prevProv = app.hubProvince;
      clearNode(provSel);
      provSel.appendChild(el("option", { value: "all" }, tr("hub_filter_all_provinces")));
      var ordered = app.regionsCfg.regions.slice().sort(function (a, b) {
        return pickBilingual(a, "name", app.lang).localeCompare(pickBilingual(b, "name", app.lang));
      });
      for (var i = 0; i < ordered.length; i += 1) {
        provSel.appendChild(
          el("option", { value: ordered[i].code }, ordered[i].code + " \u2014 " + pickBilingual(ordered[i], "name", app.lang))
        );
      }
      provSel.value = prevProv;
    }

    var regSel = getEl("hub-regime-filter");
    if (regSel && app.sectorsCfg && Array.isArray(app.sectorsCfg.sectors)) {
      var prevReg = app.hubRegime;
      clearNode(regSel);
      regSel.appendChild(el("option", { value: "all" }, tr("hub_filter_all_regimes")));
      var seenCode = Object.create(null);
      var codes = [];
      for (var s = 0; s < app.sectorsCfg.sectors.length; s += 1) {
        var fws = app.sectorsCfg.sectors[s].regulatory && Array.isArray(app.sectorsCfg.sectors[s].regulatory.frameworks)
          ? app.sectorsCfg.sectors[s].regulatory.frameworks
          : [];
        for (var f = 0; f < fws.length; f += 1) {
          var code = String(fws[f].code || "").trim();
          if (code && !seenCode[code]) {
            seenCode[code] = true;
            codes.push(code);
          }
        }
      }
      codes.sort();
      for (var c = 0; c < codes.length; c += 1) {
        regSel.appendChild(el("option", { value: codes[c] }, codes[c]));
      }
      regSel.value = prevReg;
    }
  }

  function renderHub() {
    var grid = getEl("sector-hub-grid");
    var countEl = getEl("hub-results-count");
    if (!grid || !app.sectorsCfg || !Array.isArray(app.sectorsCfg.sectors)) {
      return;
    }

    var svcs = app.statusSnap && Array.isArray(app.statusSnap.services) ? app.statusSnap.services : [];
    var sectors = app.sectorsCfg.sectors.slice().sort(function (a, b) {
      return (Number(a.order) || 99) - (Number(b.order) || 99);
    });

    clearNode(grid);
    var shown = 0;

    for (var i = 0; i < sectors.length; i += 1) {
      var sec = sectors[i];
      var readiness = computeSectorReadiness(sec, svcs);

      if (app.hubProvince !== "all") {
        var provList = Array.isArray(sec.provinces) ? sec.provinces : [];
        if (provList.indexOf(app.hubProvince) === -1) {
          continue;
        }
      }
      if (app.hubRegime !== "all") {
        var fws = sec.regulatory && Array.isArray(sec.regulatory.frameworks) ? sec.regulatory.frameworks : [];
        var matchedFw = false;
        for (var f = 0; f < fws.length; f += 1) {
          if (String(fws[f].code || "").trim() === app.hubRegime) {
            matchedFw = true;
            break;
          }
        }
        if (!matchedFw) {
          continue;
        }
      }
      if (app.hubImpactOnly && readiness.band !== "watch" && readiness.band !== "at_risk" && readiness.band !== "impaired") {
        continue;
      }

      shown += 1;
      var secName = pickBilingual(sec, "name", app.lang);
      var secTag = pickBilingual(sec, "tagline", app.lang);
      var bm = readiness.bandMeta;
      var scoreText = readiness.band === "insufficient_data" || readiness.score === null
        ? (app.lang === "fr" ? bm.fr : bm.en)
        : (readiness.score + "/100 " + (app.lang === "fr" ? bm.fr : bm.en));

      var regimeItems = [];
      var regList = sec.regulatory && Array.isArray(sec.regulatory.frameworks) ? sec.regulatory.frameworks : [];
      for (var r = 0; r < Math.min(3, regList.length); r += 1) {
        regimeItems.push(el("li", { class: "regime-chip" }, String(regList[r].code || "")));
      }

      var card = el("article", { class: "sector-card", "data-band": readiness.band }, [
        el("div", { class: "sector-card-head" }, [
          el("div", { class: "sector-card-ident" }, [
            el("span", { class: "sector-code", "aria-hidden": "true" }, String(sec.code || "CA")),
            el("h2", { class: "sector-card-title" }, secName)
          ]),
          el("span", { class: "readiness-band", "data-band": readiness.band }, [
            el("span", { "aria-hidden": "true" }, bm.glyph),
            " " + scoreText
          ])
        ]),
        el("p", { class: "sector-card-tagline" }, secTag),
        el("div", { class: "sector-card-metrics" }, [
          el("span", null, readiness.totalCount + (app.lang === "fr" ? " services" : " services")),
          el("span", { "aria-hidden": "true" }, "\u00b7"),
          el("span", null, readiness.criticalTotal + (app.lang === "fr" ? " critiques" : " critical")),
          el("span", { "aria-hidden": "true" }, "\u00b7"),
          el("span", null, (app.lang === "fr" ? "Couverture " : "Coverage ") + readiness.coveragePct + "%")
        ]),
        el("ul", { class: "sector-card-regimes", role: "list" }, regimeItems),
        el("div", { class: "sector-card-actions" }, [
          el("a", { class: "btn btn-primary btn-small", href: "/sectors/" + sec.slug + "/" }, tr("hub_open_edition")),
          el("a", { class: "btn btn-secondary btn-small", href: "/builder/?sector=" + sec.slug }, tr("hub_customize"))
        ])
      ]);
      grid.appendChild(card);
    }

    if (shown === 0) {
      grid.appendChild(el("div", { class: "ed-empty-state" }, tr("hub_no_match")));
    }

    /* Final Custom Builder CTA card */
    grid.appendChild(
      el("article", { class: "sector-card sector-card--cta" }, [
        el("div", { class: "sector-card-ident" }, [
          el("span", { class: "sector-code", "aria-hidden": "true" }, "+"),
          el("h2", { class: "sector-card-title" }, tr("hub_cta_title"))
        ]),
        el("p", { class: "sector-card-tagline" }, tr("hub_cta_desc")),
        el("div", { class: "sector-card-actions" }, [
          el("a", { class: "btn btn-primary btn-small", href: "/builder/" }, tr("hub_cta_btn"))
        ])
      ])
    );

    if (countEl) {
      countEl.textContent = tr("hub_showing", { shown: shown, total: sectors.length });
    }

    /* Render locally saved editions if any exist */
    var savedSec = getEl("hub-saved-section");
    var savedList = getEl("hub-saved-list");
    var savedEditions = readSavedLocalEditions();
    if (savedSec && savedList) {
      clearNode(savedList);
      if (savedEditions.length > 0) {
        savedSec.removeAttribute("hidden");
        for (var se = 0; se < savedEditions.length; se += 1) {
          var item = savedEditions[se];
          var hashStr = buildCustomHash(item);
          savedList.appendChild(
            el("li", { class: "saved-edition-row" }, [
              el("strong", null, sanitizePlainLabel(item.title || item.id || "Custom Edition", 48)),
              el("a", { class: "btn btn-small btn-secondary", href: "/sectors/custom/" + hashStr }, tr("hub_saved_open"))
            ])
          );
        }
      } else {
        savedSec.setAttribute("hidden", "");
      }
    }

    renderStaleBanner();
    renderEditionBarStates();
    updateFooterMeta();
    document.title = "EyeEh \u2014 " + tr("hub_heading");
  }

  /* =========================================================================
   * Sector Edition & Custom Edition Renderers
   * ========================================================================= */

  function buildSectorServiceRows(sector) {
    var entries = normalizeTierEntries(sector);
    var bySlug = indexServicesBySlug(app.statusSnap && Array.isArray(app.statusSnap.services) ? app.statusSnap.services : []);
    var budgetMs = sector.regulatory && isFiniteNum(sector.regulatory.latency_budget_ms)
      ? sector.regulatory.latency_budget_ms
      : 2000;
    var rows = [];

    for (var i = 0; i < entries.length; i += 1) {
      var item = entries[i];
      var svc = bySlug[item.slug] || null;
      var eff = resolveEffectiveServiceStatus(svc);
      var statusKey = eff.held ? "unknown" : eff.status;
      var conf = mapServiceConfidence(svc, app.networkSnap);
      var latencyMs = svc && isFiniteNum(svc.latency_ms) ? Math.round(svc.latency_ms) : null;
      var uptime24 = computeServiceUptime24h(svc);
      var activeIncs = svc && Array.isArray(svc.active_incidents) ? svc.active_incidents.length : 0;

      rows.push({
        slug: item.slug,
        tier: item.tier,
        display_name: svc && svc.display_name ? svc.display_name : item.slug,
        category: svc && svc.category ? svc.category : "",
        canadian_focus: svc && svc.canadian_focus ? svc.canadian_focus : "",
        official_status_url: svc && svc.official_status_url ? svc.official_status_url : "",
        region_filters: svc && Array.isArray(svc.region_filters) ? svc.region_filters : [],
        status: statusKey,
        statusMeta: deriveStatusMeta(statusKey),
        held: eff.held,
        latency_ms: latencyMs,
        over_budget: latencyMs !== null && budgetMs > 0 && latencyMs > budgetMs,
        budget_ms: budgetMs,
        uptime_24h_pct: uptime24,
        active_incidents: activeIncs,
        confidence: conf,
        confidenceLevel: conf.level
      });
    }
    return rows;
  }

  function renderEditionHeroAndReadiness(sector, readiness) {
    var codeEl = getEl("sector-code");
    var titleEl = getEl("page-title");
    var bcEl = getEl("bc-sector");
    var taglineEl = getEl("sector-tagline");
    var regimesEl = getEl("sector-regimes");

    var name = pickBilingual(sector, "name", app.lang);
    var tagline = pickBilingual(sector, "tagline", app.lang);
    if (codeEl) codeEl.textContent = String(sector.code || "CA");
    if (titleEl) titleEl.textContent = name;
    if (bcEl) bcEl.textContent = name;
    if (taglineEl) taglineEl.textContent = tagline;

    if (regimesEl) {
      clearNode(regimesEl);
      var fws = sector.regulatory && Array.isArray(sector.regulatory.frameworks) ? sector.regulatory.frameworks : [];
      for (var i = 0; i < fws.length; i += 1) {
        var fw = fws[i];
        var label = String(fw.code || pickBilingual(fw, "name", app.lang));
        var validUrl = safeHttpsUrl(fw.url, fw.allowed_hosts);
        if (validUrl) {
          regimesEl.appendChild(
            el("li", null, [
              el("a", { class: "regime-chip ext-link", href: validUrl, target: "_blank", rel: "noopener noreferrer" }, [
                label,
                el("span", { class: "visually-hidden" }, tr("sr_new_tab"))
              ])
            ])
          );
        } else {
          regimesEl.appendChild(el("li", null, [el("span", { class: "regime-chip" }, label)]));
        }
      }
    }

    var card = getEl("readiness-card");
    var valEl = getEl("readiness-value");
    var bandEl = getEl("readiness-band");
    var meterEl = getEl("readiness-meter");
    var metaEl = getEl("readiness-meta");
    var whyEl = getEl("readiness-why");

    var bm = readiness.bandMeta;
    var bandText = app.lang === "fr" ? bm.fr : bm.en;
    var isInsufficient = readiness.band === "insufficient_data" || readiness.score === null;
    if (card) card.setAttribute("data-band", readiness.band);
    if (valEl) {
      valEl.textContent = isInsufficient ? "\u2014" : String(readiness.score);
    }
    if (bandEl) {
      bandEl.setAttribute("data-band", readiness.band);
      clearNode(bandEl);
      bandEl.appendChild(el("span", { "aria-hidden": "true" }, bm.glyph));
      bandEl.appendChild(document.createTextNode(" " + bandText));
    }
    if (meterEl) {
      var mVal = isInsufficient ? 0 : readiness.score;
      meterEl.setAttribute("value", String(mVal));
      meterEl.setAttribute(
        "aria-valuetext",
        (isInsufficient ? bandText : readiness.score + " / 100, " + bandText) +
          ", " + readiness.measuredCount + "/" + readiness.totalCount
      );
    }
    if (metaEl) {
      var slaPct = sector.regulatory && isFiniteNum(sector.regulatory.sla_target_pct) ? sector.regulatory.sla_target_pct : 99.9;
      metaEl.textContent = tr("readiness_meta", {
        measured: readiness.measuredCount,
        total: readiness.totalCount,
        cov: readiness.coveragePct,
        sla: slaPct
      });
    }

    if (whyEl) {
      clearNode(whyEl);
      whyEl.appendChild(el("h4", null, tr("readiness_formula_title")));
      whyEl.appendChild(el("p", null, tr("readiness_formula_body")));
      whyEl.appendChild(el("p", null, tr("readiness_formula_gates")));
      whyEl.appendChild(el("p", { class: "ed-popover-note" }, tr("readiness_excluded_heading")));
      if (readiness.excluded.length === 0) {
        whyEl.appendChild(el("p", { class: "ed-popover-note" }, tr("readiness_excluded_none")));
      } else {
        var exItems = [];
        for (var e = 0; e < readiness.excluded.length; e += 1) {
          exItems.push(
            el("li", { class: "ed-signal-item" }, [
              el("span", null, readiness.excluded[e].slug + " (" + readiness.excluded[e].tier + ")"),
              el("span", null, readiness.excluded[e].reason)
            ])
          );
        }
        whyEl.appendChild(el("ul", { class: "ed-signal-list" }, exItems));
      }
    }

    /* Wallboard, Kiosk, Builder action links */
    var allSlugs = [];
    var entries = normalizeTierEntries(sector);
    for (var s = 0; s < entries.length; s += 1) {
      allSlugs.push(entries[s].slug);
    }
    var wbPreset = sector.wallboard_preset && typeof sector.wallboard_preset === "object" ? sector.wallboard_preset : {};
    var wbLink = getEl("sector-wallboard-link");
    if (wbLink) {
      wbLink.setAttribute("href", buildWallboardHref({
        name: name,
        noc: wbPreset.noc !== false,
        kiosk: false,
        density: wbPreset.density || "compact",
        cols: wbPreset.cols || "3",
        sort: wbPreset.sort || "severity",
        slugs: allSlugs,
        refreshSec: wbPreset.refreshSec || 120,
        widgets: wbPreset.widgets || ["b", "k", "s", "i", "r"]
      }));
    }
    var kioskLink = getEl("sector-kiosk-link");
    if (kioskLink) {
      kioskLink.setAttribute("href", buildWallboardHref({
        name: name,
        noc: true,
        kiosk: true,
        density: wbPreset.density || "compact",
        cols: wbPreset.cols || "3",
        sort: wbPreset.sort || "severity",
        slugs: allSlugs,
        rotateSec: 30,
        refreshSec: wbPreset.refreshSec || 120,
        widgets: wbPreset.widgets || ["b", "k", "s", "i", "r"]
      }));
    }
    var builderLink = getEl("sector-builder-link");
    if (builderLink) {
      if (app.mode === "custom") {
        var curHash = window.location.hash && /^#custom=/i.test(window.location.hash) ? window.location.hash : buildCustomHash(app.customParsed && app.customParsed.config ? app.customParsed.config : {});
        builderLink.setAttribute("href", "/builder/" + curHash);
        builderLink.textContent = tr("btn_edit_builder");
      } else {
        builderLink.setAttribute("href", "/builder/?sector=" + sector.slug);
        builderLink.textContent = tr("btn_customize");
      }
    }

    if (app.lastBand !== null && app.lastBand !== readiness.band) {
      announce(name + ": " + bandText);
    }
    app.lastBand = readiness.band;
    document.title = "EyeEh \u2014 " + name;
  }

  function renderEditionBanners(readiness) {
    renderStaleBanner();

    var covBanner = getEl("coverage-banner");
    var covText = getEl("coverage-banner-text");
    if (covBanner) {
      if (readiness.coveragePct < 60 || readiness.criticalUnmeasured > 0) {
        covBanner.removeAttribute("hidden");
        if (covText) {
          covText.textContent = tr("coverage_banner", { cov: readiness.coveragePct });
        }
      } else {
        covBanner.setAttribute("hidden", "");
      }
    }

    var critBanner = getEl("critical-banner");
    var critText = getEl("critical-banner-text");
    if (critBanner) {
      if (readiness.hasCriticalMajor || readiness.hasCriticalPartial) {
        critBanner.removeAttribute("hidden");
        critBanner.setAttribute("data-tone", readiness.hasCriticalMajor ? "major_outage" : "partial_outage");
        if (critText) {
          critText.textContent = tr("critical_banner", { count: readiness.criticalImpacted });
        }
      } else {
        critBanner.setAttribute("hidden", "");
      }
    }

    var ignBanner = getEl("custom-ignored-banner");
    var ignText = getEl("custom-ignored-banner-text");
    if (ignBanner) {
      var ignoredN = app.customParsed && Array.isArray(app.customParsed.ignoredSlugs) ? app.customParsed.ignoredSlugs.length : 0;
      if (app.mode === "custom" && ignoredN > 0) {
        ignBanner.removeAttribute("hidden");
        if (ignText) {
          ignText.textContent = tr("custom_ignored_banner", { count: ignoredN });
        }
      } else {
        ignBanner.setAttribute("hidden", "");
      }
    }
  }

  function renderComplianceCallout(sector) {
    var box = getEl("sector-callout");
    if (!box) {
      return;
    }
    clearNode(box);

    var desc = pickBilingual(sector, "description", app.lang);
    var regSummary = sector.regulatory ? pickBilingual(sector.regulatory, "summary", app.lang) : "";
    var slaPct = sector.regulatory && isFiniteNum(sector.regulatory.sla_target_pct) ? sector.regulatory.sla_target_pct : 99.9;
    var latMs = sector.regulatory && isFiniteNum(sector.regulatory.latency_budget_ms) ? sector.regulatory.latency_budget_ms : 2000;
    var fws = sector.regulatory && Array.isArray(sector.regulatory.frameworks) ? sector.regulatory.frameworks : [];

    var leftCol = el("div", null, [
      el("h2", { id: "callout-heading" }, tr("callout_impact_heading")),
      el("p", null, desc),
      regSummary ? el("p", null, regSummary) : null,
      el("div", { class: "ed-sla-strip" }, [
        el("span", { class: "ed-sla-pill" }, tr("callout_sla_label") + ": " + slaPct + "%"),
        el("span", { class: "ed-sla-pill" }, tr("callout_latency_label") + ": \u2264 " + formatNumber(latMs, app.lang) + " ms")
      ])
    ]);

    var fwNodes = [];
    for (var i = 0; i < fws.length; i += 1) {
      var fw = fws[i];
      var fwName = pickBilingual(fw, "name", app.lang);
      var fwScope = pickBilingual(fw, "scope", app.lang);
      var validUrl = safeHttpsUrl(fw.url, fw.allowed_hosts);
      fwNodes.push(
        el("li", { class: "regime-list-item" }, [
          el("div", { class: "regime-list-head" }, [
            el("span", null, String(fw.code || "") + (fwName ? " \u2014 " + fwName : "")),
            validUrl
              ? el("a", { class: "ext-link", href: validUrl, target: "_blank", rel: "noopener noreferrer" }, [
                  app.lang === "fr" ? "Source" : "Official guidance",
                  el("span", { class: "visually-hidden" }, tr("sr_new_tab"))
                ])
              : null
          ]),
          fwScope ? el("p", { class: "regime-list-scope" }, fwScope) : null
        ])
      );
    }

    var rightCol = el("div", null, [
      el("h3", null, tr("callout_regimes_heading")),
      fwNodes.length > 0
        ? el("ul", { class: "regime-list", role: "list" }, fwNodes)
        : el("p", null, app.lang === "fr" ? "Aucun cadre spécifique sélectionné." : "No specific statutory framework selected.")
    ]);

    box.appendChild(el("div", { class: "ed-callout-grid" }, [leftCol, rightCol]));
    box.appendChild(el("p", { class: "ed-callout-disclaimer" }, tr("callout_disclaimer")));
  }

  function renderKpis(rows, incCount, breachCount) {
    var strip = getEl("sector-kpis");
    if (!strip) {
      return;
    }
    var opN = 0;
    var impN = 0;
    var critImpN = 0;
    for (var i = 0; i < rows.length; i += 1) {
      var st = rows[i].status;
      if (st === "operational" || st === "maintenance") {
        opN += 1;
      } else if (st === "degraded" || st === "partial_outage" || st === "major_outage") {
        impN += 1;
        if (rows[i].tier === "critical") {
          critImpN += 1;
        }
      }
    }

    var defs = [
      { key: "all", label: tr("kpi_all"), val: rows.length, cls: "kpi-card kpi-btn" },
      { key: "operational", label: tr("kpi_operational"), val: opN, cls: "kpi-card kpi-btn kpi-operational" },
      { key: "impacted", label: tr("kpi_impacted"), val: impN, cls: "kpi-card kpi-btn kpi-impacted" },
      { key: "critical_impacted", label: tr("kpi_critical_impacted"), val: critImpN, cls: "kpi-card kpi-btn kpi-impacted" },
      { key: "advisories", label: tr("kpi_advisories"), val: incCount, cls: "kpi-card kpi-btn kpi-advisories" },
      { key: "breaches", label: tr("kpi_breaches"), val: breachCount, cls: "kpi-card kpi-btn kpi-ca-incidents" }
    ];

    clearNode(strip);
    for (var d = 0; d < defs.length; d += 1) {
      (function (def) {
        var btn = el("button", {
          type: "button",
          class: def.cls,
          "data-kpi-filter": def.key,
          "aria-pressed": app.kpiFilter === def.key ? "true" : "false"
        }, [
          el("span", { class: "kpi-label" }, def.label),
          el("span", { class: "kpi-value" }, String(def.val))
        ]);
        btn.addEventListener("click", function () {
          if (def.key === "advisories") {
            var incSec = getEl("sector-incidents-section");
            if (incSec) incSec.scrollIntoView({ behavior: "auto", block: "start" });
            return;
          }
          if (def.key === "breaches") {
            var brSec = getEl("sector-breaches-section");
            if (brSec) brSec.scrollIntoView({ behavior: "auto", block: "start" });
            return;
          }
          app.kpiFilter = app.kpiFilter === def.key ? "all" : def.key;
          renderKpis(app.currentRows, incCount, breachCount);
          renderTiers(app.currentRows);
        });
        strip.appendChild(btn);
      })(defs[d]);
    }
  }

  function buildConfidencePopover(row) {
    var popId = "conf-pop-" + row.slug;
    var conf = row.confidence;
    var sigLabels = {
      probe: tr("sig_probe"),
      advisory: tr("sig_advisory"),
      dns: tr("sig_dns"),
      network: tr("sig_network")
    };
    var verdictLabels = {
      agree: tr("sig_agree"),
      disagree: tr("sig_disagree"),
      stale: tr("sig_stale"),
      absent: tr("sig_absent")
    };

    var sigNodes = [];
    for (var i = 0; i < conf.signals.length; i += 1) {
      var sig = conf.signals[i];
      var fam = sigLabels[sig.family] || sig.family;
      var vLabel = verdictLabels[sig.verdict] || sig.verdict;
      var ageText = isFiniteNum(sig.age_s) ? " (" + formatAge(sig.age_s * 1000, app.lang) + ")" : "";
      sigNodes.push(
        el("li", { class: "ed-signal-item" }, [
          el("strong", null, fam),
          el("span", null, vLabel + ageText)
        ])
      );
    }

    var children = [
      el("h4", null, tr("conf_popover_title") + " \u2014 " + row.display_name),
      el("p", null, conf.derived
        ? tr("conf_derived_note")
        : tr("conf_backend_note", { score: conf.score !== null ? conf.score : "\u2014" })),
      el("ul", { class: "ed-signal-list" }, sigNodes)
    ];

    if (conf.suspectedCause && conf.suspectedCause.label) {
      children.push(
        el("p", { class: "ed-popover-note" }, tr("conf_cause_label") + String(conf.suspectedCause.label))
      );
    }

    return {
      button: el("button", {
        type: "button",
        class: "conf-badge",
        "data-level": conf.level,
        popovertarget: popId
      }, [
        el("span", { "aria-hidden": "true" }, conf.meta.glyph),
        " " + (app.lang === "fr" ? conf.meta.fr : conf.meta.en) + " " + conf.independent + "/" + conf.of
      ]),
      popover: el("div", { id: popId, class: "ed-popover", popover: "auto" }, children)
    };
  }

  function renderTiers(rows) {
    var container = getEl("tier-groups");
    if (!container) {
      return;
    }
    clearNode(container);

    var filtered = [];
    for (var i = 0; i < rows.length; i += 1) {
      var r = rows[i];
      var isImp = r.status === "degraded" || r.status === "partial_outage" || r.status === "major_outage";
      if (app.kpiFilter === "operational" && r.status !== "operational" && r.status !== "maintenance") continue;
      if (app.kpiFilter === "impacted" && !isImp) continue;
      if (app.kpiFilter === "critical_impacted" && !(r.tier === "critical" && isImp)) continue;
      filtered.push(r);
    }

    if (filtered.length === 0) {
      container.appendChild(el("div", { class: "ed-empty-state" }, tr("tier_empty_filter")));
      return;
    }

    var tiers = [
      { key: "critical", title: tr("tier_critical"), cls: "tier tier--critical" },
      { key: "high", title: tr("tier_high"), cls: "tier tier--high" },
      { key: "supporting", title: tr("tier_supporting"), cls: "tier tier--supporting" }
    ];

    for (var t = 0; t < tiers.length; t += 1) {
      var tierDef = tiers[t];
      var bucket = [];
      var hasImpacted = false;
      for (var j = 0; j < filtered.length; j += 1) {
        if (filtered[j].tier === tierDef.key) {
          bucket.push(filtered[j]);
          if (filtered[j].status === "degraded" || filtered[j].status === "partial_outage" || filtered[j].status === "major_outage") {
            hasImpacted = true;
          }
        }
      }
      if (bucket.length === 0) {
        continue;
      }

      bucket.sort(function (a, b) {
        if (b.statusMeta.rank !== a.statusMeta.rank) {
          return b.statusMeta.rank - a.statusMeta.rank;
        }
        return a.display_name.localeCompare(b.display_name);
      });

      var listId = "tier-list-" + tierDef.key;
      var collapseEligible = tierDef.key === "supporting" && bucket.length > 6 && !hasImpacted;
      var isHidden = collapseEligible && !app.supportingExpanded;

      var listEl = el("ul", { id: listId, class: "tier-list", role: "list", hidden: isHidden }, bucket.map(function (row) {
        var stLabel = app.lang === "fr" ? row.statusMeta.fr : row.statusMeta.en;
        var confPair = buildConfidencePopover(row);
        var latCls = "latency-chip latency-chip--fast";
        if (row.over_budget || (row.latency_ms !== null && row.latency_ms >= 2000)) {
          latCls = "latency-chip latency-chip--slow";
        } else if (row.latency_ms !== null && row.latency_ms >= 1000) {
          latCls = "latency-chip latency-chip--elevated";
        }

        var regionTags = [];
        for (var rf = 0; rf < Math.min(2, row.region_filters.length); rf += 1) {
          regionTags.push(el("span", { class: "badge-ca" }, String(row.region_filters[rf])));
        }
        if (row.region_filters.length > 2) {
          regionTags.push(el("span", { class: "tier-badge" }, "+" + (row.region_filters.length - 2)));
        }

        return el("li", { class: "tier-row" }, [
          el("div", { class: "tier-row-main" }, [
            el("span", { class: "status-pill " + row.statusMeta.pillClass }, [
              el("span", { class: "status-dot", "aria-hidden": "true" }),
              stLabel
            ]),
            el("span", { class: "tier-row-name" }, row.display_name),
            regionTags
          ]),
          el("div", { class: "tier-row-meta" }, [
            confPair.button,
            confPair.popover,
            row.latency_ms !== null
              ? el("span", { class: latCls }, formatNumber(row.latency_ms, app.lang) + " ms")
              : null,
            row.over_budget
              ? el("span", { class: "tier-budget-alert" }, tr("tier_budget_exceeded", { budget: formatNumber(row.budget_ms, app.lang) }))
              : null,
            row.uptime_24h_pct !== null
              ? el("span", { class: "tier-uptime" }, "24h " + row.uptime_24h_pct + "%")
              : null,
            el("a", { class: "tier-details-link", href: "/#service=" + row.slug }, tr("tier_details") + " \u203a")
          ])
        ]);
      }));

      var headRight = [el("span", { class: "tier-badge" }, String(bucket.length))];
      if (collapseEligible) {
        (function (count, targetList) {
          var toggleBtn = el("button", {
            type: "button",
            class: "btn btn-small btn-secondary",
            "aria-expanded": app.supportingExpanded ? "true" : "false",
            "aria-controls": targetList.getAttribute("id")
          }, app.supportingExpanded ? tr("tier_show_less", { count: count }) : tr("tier_show_more", { count: count }));
          toggleBtn.addEventListener("click", function () {
            app.supportingExpanded = !app.supportingExpanded;
            renderTiers(app.currentRows);
          });
          headRight.push(toggleBtn);
        })(bucket.length, listEl);
      }

      container.appendChild(
        el("section", { class: tierDef.cls, "aria-labelledby": "tier-h-" + tierDef.key }, [
          el("div", { class: "tier-head" }, [
            el("h3", { id: "tier-h-" + tierDef.key }, tierDef.title),
            el("div", { class: "btn-group" }, headRight)
          ]),
          listEl
        ])
      );
    }
  }

  function renderRegions(sector) {
    var matrixEl = getEl("region-matrix");
    var tableWrap = getEl("region-table-wrap");
    var detailEl = getEl("region-detail");
    if (!matrixEl || !app.regionsCfg || !Array.isArray(app.regionsCfg.regions)) {
      return;
    }

    var slugSet = Object.create(null);
    var entries = normalizeTierEntries(sector);
    for (var i = 0; i < entries.length; i += 1) {
      slugSet[entries[i].slug] = true;
    }
    var asnSet = Object.create(null);
    var pAsns = Array.isArray(sector.priority_asns) ? sector.priority_asns : [];
    for (var a = 0; a < pAsns.length; a += 1) {
      asnSet[String(pAsns[a])] = true;
    }
    var focusSet = Object.create(null);
    var focusProvs = Array.isArray(sector.provinces) ? sector.provinces.slice(0, 4) : [];
    for (var fp = 0; fp < focusProvs.length; fp += 1) {
      focusSet[String(focusProvs[fp]).toUpperCase()] = true;
    }

    var healthList = computeAllRegionsHealth(app.regionsCfg.regions, app.networkSnap, app.statusSnap, {
      sectorOnly: app.regionScope === "sector",
      serviceSlugSet: slugSet,
      priorityAsnSet: Object.keys(asnSet).length > 0 ? asnSet : null,
      focusProvinceSet: focusSet
    });

    var displayList = healthList.slice();
    if (app.regionSort === "severity") {
      displayList.sort(function (x, y) {
        var rx = deriveStatusMeta(x.state).rank;
        var ry = deriveStatusMeta(y.state).rank;
        if (ry !== rx) return ry - rx;
        return y.impacted - x.impacted;
      });
    }

    matrixEl.setAttribute("data-sorted", app.regionSort);
    clearNode(matrixEl);

    var selectedObj = null;
    for (var k = 0; k < displayList.length; k += 1) {
      (function (reg) {
        var stMeta = deriveStatusMeta(reg.state);
        var regName = app.lang === "fr" ? reg.name_fr : reg.name_en;
        var stLabel = app.lang === "fr" ? stMeta.fr : stMeta.en;
        var isSel = app.selectedRegionCode === reg.code;
        if (isSel) {
          selectedObj = reg;
        }

        var countText = reg.measured === 0
          ? "\u2014"
          : (reg.impacted > 0 ? reg.impacted + "!" : String(reg.measured));

        var btn = el("button", {
          type: "button",
          class: "region-tile",
          "data-state": reg.state,
          "aria-pressed": isSel ? "true" : "false",
          "aria-controls": "region-detail"
        }, [
          el("span", { class: "region-tile-top" }, [
            el("span", { class: "region-code", "aria-hidden": "true" }, reg.code),
            reg.isFocus
              ? el("span", { class: "region-focus-badge" }, [
                  el("span", { "aria-hidden": "true" }, "\u2605"),
                  el("span", { class: "visually-hidden" }, " " + tr("region_focus_sr"))
                ])
              : null
          ]),
          el("span", { class: "region-name" }, regName),
          el("span", { class: "region-state" }, [
            el("span", { class: "region-glyph", "aria-hidden": "true" }, stMeta.glyph),
            el("span", { class: "region-count" }, countText)
          ]),
          el("span", { class: "visually-hidden" }, regName + ": " + stLabel + (reg.measured === 0 ? "" : " (" + reg.measured + ")"))
        ]);

        btn.addEventListener("click", function () {
          app.selectedRegionCode = app.selectedRegionCode === reg.code ? null : reg.code;
          if (app.mode === "edition" && typeof window.history !== "undefined" && typeof window.history.replaceState === "function") {
            var nextHash = app.selectedRegionCode ? "#region=" + app.selectedRegionCode.toLowerCase() : "";
            window.history.replaceState(null, "", window.location.pathname + window.location.search + nextHash);
          }
          renderRegions(sector);
        });

        matrixEl.appendChild(
          el("li", { class: "region-cell", "data-region": reg.code.toLowerCase() }, [btn])
        );
      })(displayList[k]);
    }

    /* Toggle Matrix vs Canonical Accessible Table */
    var matrixWrap = getEl("region-matrix-wrap");
    if (app.regionView === "table") {
      if (matrixWrap) matrixWrap.setAttribute("hidden", "");
      if (tableWrap) {
        tableWrap.removeAttribute("hidden");
        renderRegionTable(tableWrap, displayList);
      }
    } else {
      if (matrixWrap) matrixWrap.removeAttribute("hidden");
      if (tableWrap) tableWrap.setAttribute("hidden", "");
    }

    /* Region Detail Panel */
    if (detailEl) {
      if (selectedObj && app.regionView === "matrix") {
        detailEl.removeAttribute("hidden");
        renderRegionDetail(detailEl, selectedObj, sector);
      } else {
        detailEl.setAttribute("hidden", "");
      }
    }
  }

  function renderRegionTable(wrap, list) {
    clearNode(wrap);
    var rows = list.map(function (reg) {
      var stMeta = deriveStatusMeta(reg.state);
      var regName = app.lang === "fr" ? reg.name_fr : reg.name_en;
      var stLabel = app.lang === "fr" ? stMeta.fr : stMeta.en;
      var ixpText = reg.ixps.length > 0
        ? reg.ixps.join(", ")
        : (reg.backhaul_ixps.length > 0 ? tr("region_backhaul_prefix") + reg.backhaul_ixps.join(", ") : "\u2014");
      var cloudText = reg.cloud.length > 0
        ? reg.cloud.map(function (c) { return c.label; }).join(", ")
        : "\u2014";

      return el("tr", null, [
        el("th", { scope: "row" }, reg.code + " \u2014 " + regName),
        el("td", { "data-label": tr("region_tbl_state") }, [
          el("span", { class: "status-pill " + stMeta.pillClass }, [
            el("span", { class: "status-dot", "aria-hidden": "true" }),
            stLabel
          ])
        ]),
        el("td", { "data-label": tr("region_tbl_asns") }, String(reg.networks.length)),
        el("td", { "data-label": tr("region_tbl_ixps") }, ixpText),
        el("td", { "data-label": tr("region_tbl_cloud") }, cloudText),
        el("td", { "data-label": tr("region_tbl_impacted") }, reg.measured === 0 ? "\u2014" : String(reg.impacted))
      ]);
    });

    wrap.appendChild(
      el("table", { class: "region-table" }, [
        el("caption", { id: "region-table-caption" }, tr("region_tbl_caption")),
        el("thead", null, [
          el("tr", null, [
            el("th", { scope: "col" }, tr("region_tbl_region")),
            el("th", { scope: "col" }, tr("region_tbl_state")),
            el("th", { scope: "col" }, tr("region_tbl_asns")),
            el("th", { scope: "col" }, tr("region_tbl_ixps")),
            el("th", { scope: "col" }, tr("region_tbl_cloud")),
            el("th", { scope: "col" }, tr("region_tbl_impacted"))
          ])
        ]),
        el("tbody", null, rows)
      ])
    );
  }

  function renderRegionDetail(detailEl, reg, sector) {
    clearNode(detailEl);
    var regName = app.lang === "fr" ? reg.name_fr : reg.name_en;
    var stMeta = deriveStatusMeta(reg.state);
    var stLabel = app.lang === "fr" ? stMeta.fr : stMeta.en;

    var closeBtn = el("button", { type: "button", id: "region-detail-close", class: "btn-link" }, tr("region_detail_close"));
    closeBtn.addEventListener("click", function () {
      app.selectedRegionCode = null;
      renderRegions(sector);
    });

    var netItems = reg.networks.map(function (n) {
      var m = deriveStatusMeta(n.status);
      return el("li", null, [
        el("a", { href: "/network/#asn=" + n.asn }, "AS" + n.asn + " " + n.name),
        el("span", { class: "status-pill " + m.pillClass }, m.glyph + " " + (app.lang === "fr" ? m.fr : m.en))
      ]);
    });

    var ixpItems = [];
    for (var i = 0; i < reg.ixps.length; i += 1) {
      ixpItems.push(el("li", null, [el("a", { href: "/network/" }, reg.ixps[i])]));
    }
    for (var b = 0; b < reg.backhaul_ixps.length; b += 1) {
      ixpItems.push(el("li", null, [el("span", null, tr("region_backhaul_prefix") + reg.backhaul_ixps[b])]));
    }
    if (reg.cf_pops.length > 0) {
      ixpItems.push(el("li", null, [el("span", null, "Cloudflare PoPs: " + reg.cf_pops.join(", "))]));
    }

    var cloudItems = reg.cloud.map(function (c) {
      var m = deriveStatusMeta(c.status);
      return el("li", null, [
        el("a", { href: "/#service=" + c.provider_slug }, c.label),
        el("span", { class: "status-pill " + m.pillClass }, m.glyph + " " + (app.lang === "fr" ? m.fr : m.en))
      ]);
    });

    var svcItems = reg.services.map(function (s) {
      var m = deriveStatusMeta(s.status);
      return el("li", null, [
        el("a", { href: "/#service=" + s.slug }, s.display_name),
        el("span", { class: "status-pill " + m.pillClass }, m.glyph + " " + (app.lang === "fr" ? m.fr : m.en))
      ]);
    });

    var statutes = app.lang === "fr" ? reg.statutes_fr : reg.statutes_en;
    var statItems = statutes.map(function (st) {
      return el("li", null, st);
    });

    detailEl.appendChild(
      el("div", { class: "region-detail-head" }, [
        el("h3", { id: "region-detail-title" }, reg.code + " \u2014 " + regName + " (" + stLabel + ")"),
        closeBtn
      ])
    );

    detailEl.appendChild(
      el("div", { class: "region-detail-grid" }, [
        el("div", { class: "region-detail-col" }, [
          el("h4", null, tr("region_detail_networks")),
          netItems.length > 0
            ? el("ul", { class: "region-detail-list", role: "list" }, netItems)
            : el("p", { class: "ed-popover-note" }, tr("region_detail_none"))
        ]),
        el("div", { class: "region-detail-col" }, [
          el("h4", null, tr("region_detail_ixps")),
          ixpItems.length > 0
            ? el("ul", { class: "region-detail-list", role: "list" }, ixpItems)
            : el("p", { class: "ed-popover-note" }, tr("region_detail_none"))
        ]),
        el("div", { class: "region-detail-col" }, [
          el("h4", null, tr("region_detail_cloud")),
          cloudItems.length > 0
            ? el("ul", { class: "region-detail-list", role: "list" }, cloudItems)
            : el("p", { class: "ed-popover-note" }, tr("region_detail_none"))
        ]),
        el("div", { class: "region-detail-col" }, [
          el("h4", null, tr("region_detail_services")),
          svcItems.length > 0
            ? el("ul", { class: "region-detail-list", role: "list" }, svcItems)
            : el("p", { class: "ed-popover-note" }, tr("region_detail_none"))
        ]),
        statItems.length > 0
          ? el("div", { class: "region-detail-col" }, [
              el("h4", null, tr("region_detail_statutes")),
              el("ul", { class: "region-detail-list", role: "list" }, statItems)
            ])
          : null
      ])
    );
  }

  function renderSectorIncidentsAndBreaches(sector) {
    var incListEl = getEl("sector-incidents-list");
    var brListEl = getEl("sector-breaches-list");

    var slugSet = Object.create(null);
    var entries = normalizeTierEntries(sector);
    for (var i = 0; i < entries.length; i += 1) {
      slugSet[entries[i].slug] = true;
    }

    var rawIncs = [];
    if (app.incidentsSnap && Array.isArray(app.incidentsSnap.incidents)) {
      rawIncs = app.incidentsSnap.incidents;
    } else if (app.statusSnap && Array.isArray(app.statusSnap.active_incidents)) {
      rawIncs = app.statusSnap.active_incidents;
    }
    var matchedIncs = filterIncidentsForSector(rawIncs, slugSet);

    if (incListEl) {
      clearNode(incListEl);
      if (matchedIncs.length === 0) {
        incListEl.appendChild(el("div", { class: "ed-empty-state" }, tr("incidents_empty")));
      } else {
        var ul = el("ul", { class: "ed-feed-list", role: "list" });
        for (var j = 0; j < Math.min(12, matchedIncs.length); j += 1) {
          var inc = matchedIncs[j];
          var link = safeHttpsUrl(inc.vendor_url || inc.url || "");
          var stMeta = deriveStatusMeta(inc.impact || inc.status || "degraded");
          ul.appendChild(
            el("li", { class: "ed-feed-item" }, [
              el("div", { class: "ed-feed-item-head" }, [
                el("span", { class: "status-pill " + stMeta.pillClass }, stMeta.glyph + " " + (app.lang === "fr" ? stMeta.fr : stMeta.en)),
                el("strong", null, String(inc.service_name || inc.service_slug || ""))
              ]),
              el("p", { class: "ed-feed-item-title" }, String(inc.title || "")),
              inc.summary ? el("p", { class: "ed-feed-item-summary" }, String(inc.summary)) : null,
              el("div", { class: "ed-feed-item-meta" }, [
                el("span", null, formatTimestamp(inc.updated_at || inc.started_at, app.lang)),
                link
                  ? el("a", { class: "ext-link", href: link, target: "_blank", rel: "noopener noreferrer" }, [
                      app.lang === "fr" ? "Avis fournisseur" : "Vendor notice",
                      el("span", { class: "visually-hidden" }, tr("sr_new_tab"))
                    ])
                  : null
              ])
            ])
          );
        }
        incListEl.appendChild(ul);
      }
    }

    var rawBreaches = app.breachesSnap && Array.isArray(app.breachesSnap.entries) ? app.breachesSnap.entries : [];
    var matchedBreaches = matchBreachesForSector(rawBreaches, sector.breach_profile);

    if (brListEl) {
      clearNode(brListEl);
      if (matchedBreaches.total === 0) {
        brListEl.appendChild(el("div", { class: "ed-empty-state" }, tr("breaches_empty")));
      } else {
        var bUl = el("ul", { class: "ed-feed-list", role: "list" });
        for (var k = 0; k < Math.min(12, matchedBreaches.items.length); k += 1) {
          var rec = matchedBreaches.items[k];
          var b = rec.entry;
          var vMeta = VERIFICATION_META[b.verification_status] || VERIFICATION_META.news_report;
          var corrobCount = Array.isArray(b.corroborated_by) ? b.corroborated_by.length : 0;
          var srcUrl = safeHttpsUrl(b.source_url || b.url || "");

          bUl.appendChild(
            el("li", { class: "ed-feed-item" }, [
              el("div", { class: "ed-feed-item-head" }, [
                el("span", { class: "verif-pill " + vMeta.cls }, app.lang === "fr" ? vMeta.fr : vMeta.en),
                corrobCount > 0
                  ? el("span", { class: "corrob-badge" }, tr("breaches_corrob", { n: corrobCount + 1 }))
                  : null,
                rec.matchKind === "heuristic"
                  ? el("span", { class: "heuristic-pill" }, tr("breaches_heuristic"))
                  : null
              ]),
              el("p", { class: "ed-feed-item-title" }, String(b.entity_name || b.title || "")),
              b.summary ? el("p", { class: "ed-feed-item-summary" }, String(b.summary).slice(0, 260)) : null,
              el("div", { class: "ed-feed-item-meta" }, [
                el("span", null, formatTimestamp(b.reported_at || b.breach_date, app.lang)),
                srcUrl
                  ? el("a", { class: "ext-link", href: srcUrl, target: "_blank", rel: "noopener noreferrer" }, [
                      app.lang === "fr" ? "Voir la source" : "View source",
                      el("span", { class: "visually-hidden" }, tr("sr_new_tab"))
                    ])
                  : null
              ])
            ])
          );
        }
        brListEl.appendChild(bUl);
      }
    }

    return { incCount: matchedIncs.length, breachCount: matchedBreaches.total };
  }

  function renderPrivateEndpoints(sector) {
    var secEl = getEl("private-endpoints-section");
    var listEl = getEl("private-endpoints-list");
    if (!secEl || !listEl) {
      return;
    }
    if (app.mode !== "custom") {
      secEl.setAttribute("hidden", "");
      return;
    }
    var eps = readLocalCustomEndpoints(sector && sector.baseSlug ? sector.baseSlug : null);
    if (eps.length === 0) {
      secEl.setAttribute("hidden", "");
      return;
    }
    secEl.removeAttribute("hidden");
    clearNode(listEl);
    for (var i = 0; i < eps.length; i += 1) {
      var ep = eps[i];
      listEl.appendChild(
        el("li", { class: "private-endpoint-row" }, [
          el("div", { class: "tier-row-main" }, [
            el("span", { class: "status-pill status-pill--link_only" }, tr("private_pill")),
            el("strong", null, ep.label),
            el("span", { class: "tier-badge" }, ep.tier)
          ]),
          el("a", { class: "btn btn-small btn-secondary ext-link", href: ep.url, target: "_blank", rel: "noopener noreferrer" }, [
            app.lang === "fr" ? "Ouvrir le lien" : "Open URL",
            el("span", { class: "visually-hidden" }, tr("sr_new_tab"))
          ])
        ])
      );
    }
  }

  function populateEmbedDialog() {
    var body = getEl("sector-embed-body");
    var titleEl = getEl("sector-embed-title");
    var sector = app.currentSectorView;
    if (!body || !sector) {
      return;
    }
    if (titleEl) {
      titleEl.textContent = tr("embed_dialog_title");
    }
    clearNode(body);

    var secName = pickBilingual(sector, "name", app.lang);
    var shareUrl = window.location.href;
    var snippets = buildSectorTableSnippets(app.currentRows, app.lang);

    var shareInput = el("input", {
      type: "text",
      readonly: true,
      class: "ed-share-input",
      value: shareUrl,
      "aria-label": tr("embed_share_heading")
    });
    var copyShareBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, tr("btn_copy"));
    copyShareBtn.addEventListener("click", function () {
      copyText(shareUrl).then(function (ok) {
        if (ok) applyCopyFeedback(copyShareBtn, tr("btn_copied"), tr("btn_copy"));
      });
    });

    var csvBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, tr("btn_download_csv"));
    csvBtn.addEventListener("click", function () {
      triggerDownload(
        "eyeeh-" + sector.slug + "-edition.csv",
        buildSectorCsv(secName, app.currentRows, app.lang),
        "text/csv;charset=utf-8"
      );
    });

    var jsonBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, tr("btn_download_json"));
    jsonBtn.addEventListener("click", function () {
      var payload = {
        schema: "eyeeh-sector-export/1",
        exported_at: new Date().toISOString(),
        sector: sector.slug,
        name: secName,
        readiness: app.currentReadiness,
        services: app.currentRows.map(function (r) {
          return {
            slug: r.slug,
            tier: r.tier,
            display_name: r.display_name,
            status: r.status,
            confidence: r.confidenceLevel,
            latency_ms: r.latency_ms,
            uptime_24h_pct: r.uptime_24h_pct
          };
        })
      };
      triggerDownload(
        "eyeeh-" + sector.slug + "-edition.json",
        JSON.stringify(payload, null, 2) + "\n",
        "application/json;charset=utf-8"
      );
    });

    var promBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, tr("btn_download_prom"));
    promBtn.addEventListener("click", function () {
      triggerDownload(
        "eyeeh-" + sector.slug + ".prom",
        buildSectorPrometheus(sector.slug, app.currentReadiness, app.currentRows),
        "text/plain;charset=utf-8"
      );
    });

    var copyMdBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, tr("btn_copy"));
    copyMdBtn.addEventListener("click", function () {
      copyText(snippets.markdown).then(function (ok) {
        if (ok) applyCopyFeedback(copyMdBtn, tr("btn_copied"), tr("btn_copy"));
      });
    });

    var copyHtmlBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, tr("btn_copy"));
    copyHtmlBtn.addEventListener("click", function () {
      copyText(snippets.html).then(function (ok) {
        if (ok) applyCopyFeedback(copyHtmlBtn, tr("btn_copied"), tr("btn_copy"));
      });
    });

    var feeds = [
      { label: "Service Status RSS 2.0 (/rss.xml)", url: DATA_ORIGIN + "/rss.xml" },
      { label: "Service Status Atom (/feed.xml)", url: DATA_ORIGIN + "/feed.xml" },
      { label: "Canadian Network RSS 2.0 (/network.xml)", url: DATA_ORIGIN + "/network.xml" },
      { label: "Breaches & Advisories RSS 2.0 (/breaches.xml)", url: DATA_ORIGIN + "/breaches.xml" }
    ];

    var feedNodes = feeds.map(function (fd) {
      var btn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, tr("btn_copy"));
      btn.addEventListener("click", function () {
        copyText(fd.url).then(function (ok) {
          if (ok) applyCopyFeedback(btn, tr("btn_copied"), tr("btn_copy"));
        });
      });
      return el("li", { class: "endpoint-item" }, [
        el("a", { href: fd.url, rel: "noopener noreferrer" }, fd.label),
        btn
      ]);
    });

    body.appendChild(
      el("section", { class: "dialog-section" }, [
        el("h3", null, tr("embed_share_heading")),
        el("div", { class: "ed-share-row" }, [shareInput, copyShareBtn])
      ])
    );

    body.appendChild(
      el("section", { class: "dialog-section" }, [
        el("h3", null, tr("embed_downloads_heading")),
        el("div", { class: "ed-export-bar" }, [csvBtn, jsonBtn, promBtn])
      ])
    );

    body.appendChild(
      el("section", { class: "dialog-section" }, [
        el("h3", null, tr("embed_table_heading")),
        el("div", { class: "snippet-block" }, [
          el("div", { class: "snippet-header" }, [el("span", { class: "snippet-label" }, "Markdown"), copyMdBtn]),
          el("pre", { class: "snippet-code" }, [el("code", null, snippets.markdown)])
        ]),
        el("div", { class: "snippet-block" }, [
          el("div", { class: "snippet-header" }, [el("span", { class: "snippet-label" }, "HTML"), copyHtmlBtn]),
          el("pre", { class: "snippet-code" }, [el("code", null, snippets.html)])
        ])
      ])
    );

    body.appendChild(
      el("section", { class: "dialog-section" }, [
        el("h3", null, tr("embed_feeds_heading")),
        el("ul", { class: "endpoint-list", role: "list" }, feedNodes)
      ])
    );
  }

  function renderEditionPage() {
    var sector = buildActiveSectorView();
    var contentWrap = getEl("edition-content");
    var emptyWrap = getEl("custom-empty-state");

    if (!sector) {
      if (contentWrap) contentWrap.setAttribute("hidden", "");
      if (emptyWrap) {
        emptyWrap.removeAttribute("hidden");
        clearNode(emptyWrap);
        emptyWrap.appendChild(el("h2", null, tr("custom_empty_title")));
        emptyWrap.appendChild(el("p", null, tr("custom_empty_desc")));
        emptyWrap.appendChild(
          el("div", { class: "readiness-actions" }, [
            el("a", { class: "btn btn-primary", href: "/builder/" }, tr("hub_cta_btn")),
            el("a", { class: "btn btn-secondary", href: "/sectors/" }, tr("hub_heading"))
          ])
        );
      }
      renderEditionBarStates();
      updateFooterMeta();
      return;
    }

    if (contentWrap) contentWrap.removeAttribute("hidden");
    if (emptyWrap) emptyWrap.setAttribute("hidden", "");

    app.currentSectorView = sector;
    var svcs = app.statusSnap && Array.isArray(app.statusSnap.services) ? app.statusSnap.services : [];
    var readiness = computeSectorReadiness(sector, svcs);
    var rows = buildSectorServiceRows(sector);
    app.currentReadiness = readiness;
    app.currentRows = rows;

    renderEditionHeroAndReadiness(sector, readiness);
    renderEditionBanners(readiness);
    renderComplianceCallout(sector);
    renderTiers(rows);
    renderRegions(sector);
    var counts = renderSectorIncidentsAndBreaches(sector);
    renderKpis(rows, counts.incCount, counts.breachCount);
    renderPrivateEndpoints(sector);
    renderEditionBarStates();
    updateFooterMeta();
  }

  function renderActiveView() {
    applyStaticI18n();
    if (app.mode === "hub") {
      populateHubFilters();
      renderHub();
    } else if (app.mode === "edition" || app.mode === "custom") {
      renderEditionPage();
    }
  }

  /* =========================================================================
   * Event Wiring & Data Loading
   * ========================================================================= */

  function bindGlobalShellControls() {
    var langBtns = document.querySelectorAll(".lang-btn[data-lang-choice]");
    for (var i = 0; i < langBtns.length; i += 1) {
      langBtns[i].addEventListener("click", function (evt) {
        var next = evt.currentTarget.getAttribute("data-lang-choice");
        app.lang = applyLangChoice(next, document, langBtns);
        writeStorage(LANG_STORAGE_KEY, app.lang);
        renderActiveView();
        announce(tr("ann_lang"), true);
      });
    }

    var themeBtns = document.querySelectorAll(".theme-btn[data-theme-choice]");
    for (var j = 0; j < themeBtns.length; j += 1) {
      themeBtns[j].addEventListener("click", function (evt) {
        var next = evt.currentTarget.getAttribute("data-theme-choice");
        app.theme = applyThemeChoice(next, document, themeBtns);
        writeStorage(THEME_STORAGE_KEY, app.theme);
        announce(tr("ann_theme", { theme: app.theme }), true);
      });
    }

    var pauseBtn = getEl("pause-poll-btn");
    if (pauseBtn) {
      pauseBtn.addEventListener("click", function () {
        if (!app.statusPoller) return;
        if (app.statusPoller.isPaused()) {
          app.statusPoller.resume();
          if (app.netPoller) app.netPoller.resume();
        } else {
          app.statusPoller.pause();
          if (app.netPoller) app.netPoller.pause();
        }
        updateFooterMeta();
      });
    }
  }

  function bindHubControls() {
    var provSel = getEl("hub-province-filter");
    if (provSel) {
      provSel.addEventListener("change", function () {
        app.hubProvince = provSel.value || "all";
        renderHub();
      });
    }
    var regSel = getEl("hub-regime-filter");
    if (regSel) {
      regSel.addEventListener("change", function () {
        app.hubRegime = regSel.value || "all";
        renderHub();
      });
    }
    var impactBtns = document.querySelectorAll("[data-hub-impact]");
    for (var i = 0; i < impactBtns.length; i += 1) {
      impactBtns[i].addEventListener("click", function (evt) {
        var choice = evt.currentTarget.getAttribute("data-hub-impact");
        app.hubImpactOnly = choice === "impacted";
        for (var k = 0; k < impactBtns.length; k += 1) {
          impactBtns[k].setAttribute("aria-pressed", impactBtns[k].getAttribute("data-hub-impact") === choice ? "true" : "false");
        }
        renderHub();
      });
    }
  }

  function bindEditionControls() {
    var embedBtn = getEl("sector-embed-btn");
    var embedDialog = getEl("sector-embed-dialog");
    if (embedDialog) {
      setupDialogLightDismissFallback(embedDialog);
    }
    if (embedBtn && embedDialog) {
      embedBtn.addEventListener("click", function () {
        populateEmbedDialog();
        if (typeof embedDialog.showModal === "function") {
          embedDialog.showModal();
        }
      });
    }

    var scopeBtns = document.querySelectorAll("[data-region-scope]");
    for (var s = 0; s < scopeBtns.length; s += 1) {
      scopeBtns[s].addEventListener("click", function (evt) {
        app.regionScope = evt.currentTarget.getAttribute("data-region-scope") === "all" ? "all" : "sector";
        for (var k = 0; k < scopeBtns.length; k += 1) {
          scopeBtns[k].setAttribute("aria-pressed", scopeBtns[k].getAttribute("data-region-scope") === app.regionScope ? "true" : "false");
        }
        if (app.currentSectorView) renderRegions(app.currentSectorView);
      });
    }

    var viewBtns = document.querySelectorAll("[data-region-view]");
    for (var v = 0; v < viewBtns.length; v += 1) {
      viewBtns[v].addEventListener("click", function (evt) {
        app.regionView = evt.currentTarget.getAttribute("data-region-view") === "table" ? "table" : "matrix";
        for (var k = 0; k < viewBtns.length; k += 1) {
          viewBtns[k].setAttribute("aria-pressed", viewBtns[k].getAttribute("data-region-view") === app.regionView ? "true" : "false");
        }
        if (app.currentSectorView) renderRegions(app.currentSectorView);
      });
    }

    var sortBtn = getEl("region-sort-btn");
    if (sortBtn) {
      sortBtn.addEventListener("click", function () {
        app.regionSort = app.regionSort === "severity" ? "map" : "severity";
        sortBtn.setAttribute("aria-pressed", app.regionSort === "severity" ? "true" : "false");
        sortBtn.textContent = app.regionSort === "severity" ? tr("region_sort_map") : tr("region_sort_worst");
        if (app.currentSectorView) renderRegions(app.currentSectorView);
        announce(app.regionSort === "severity" ? tr("ann_sorted_worst") : tr("ann_sorted_map"), true);
      });
    }

    var matrixEl = getEl("region-matrix");
    if (matrixEl) {
      matrixEl.addEventListener("keydown", function (evt) {
        if (evt.key === "Escape" && app.selectedRegionCode) {
          app.selectedRegionCode = null;
          if (app.currentSectorView) renderRegions(app.currentSectorView);
        }
      });
    }

    window.addEventListener("hashchange", function () {
      if (app.mode === "custom") {
        renderEditionPage();
      } else if (app.mode === "edition") {
        var m = /^#region=([a-z]{2})$/i.exec(window.location.hash || "");
        if (m && REGION_CODES.indexOf(m[1].toUpperCase()) !== -1) {
          app.selectedRegionCode = m[1].toUpperCase();
          if (app.currentSectorView) renderRegions(app.currentSectorView);
        }
      }
    });
  }

  function fetchStaticJson(url) {
    return window.fetch(url, { method: "GET" }).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    });
  }

  function init() {
    var mainEl = getEl("main-content");
    if (!mainEl) {
      return;
    }
    if (mainEl.getAttribute("data-sector-hub") === "true") {
      app.mode = "hub";
    } else {
      var slug = mainEl.getAttribute("data-sector-slug");
      if (slug === "custom") {
        app.mode = "custom";
        app.sectorSlug = "custom";
      } else if (slug && SLUG_RE.test(slug)) {
        app.mode = "edition";
        app.sectorSlug = slug;
        writeStorage(EDITION_STORAGE_KEY, slug);
        var m = /^#region=([a-z]{2})$/i.exec(window.location.hash || "");
        if (m && REGION_CODES.indexOf(m[1].toUpperCase()) !== -1) {
          app.selectedRegionCode = m[1].toUpperCase();
        }
      } else {
        return;
      }
    }

    app.theme = applyThemeChoice(readSavedTheme(), document, document.querySelectorAll(".theme-btn[data-theme-choice]"));
    app.lang = applyLangChoice(readSavedLang(), document, document.querySelectorAll(".lang-btn[data-lang-choice]"));
    applyStaticI18n();
    bindGlobalShellControls();

    if (app.mode === "hub") {
      bindHubControls();
    } else {
      bindEditionControls();
      scrollActiveEditionChip();
    }

    Promise.all([
      fetchStaticJson(SECTORS_DATA_URL).catch(function () { return null; }),
      fetchStaticJson(REGIONS_DATA_URL).catch(function () { return null; })
    ]).then(function (configs) {
      app.sectorsCfg = configs[0];
      app.regionsCfg = configs[1];
      renderActiveView();

      app.statusPoller = createPoller({
        url: STATUS_URL,
        baseMs: 120000,
        jitterMs: 30000,
        onData: function (data) {
          app.statusSnap = data;
          app.fallbackMode = false;
          renderActiveView();
        },
        onError: function () {
          if (!app.statusSnap) {
            fetchStaticJson(FALLBACK_CATALOG_URL)
              .then(function (fb) {
                app.statusSnap = fb;
                app.fallbackMode = true;
                renderActiveView();
              })
              .catch(function () {
                app.fallbackMode = true;
                renderActiveView();
              });
          } else {
            app.fallbackMode = true;
            renderStaleBanner();
          }
        }
      });
      app.statusPoller.start();

      app.netPoller = createPoller({
        url: NETWORK_CA_URL,
        baseMs: 300000,
        jitterMs: 30000,
        onData: function (data) {
          app.networkSnap = data;
          renderActiveView();
        },
        onError: function () {
          /* non-fatal; tiles remain honest no_data if unmeasured */
        }
      });
      app.netPoller.start();

      if (app.mode === "edition" || app.mode === "custom") {
        fetchStaticJson(INCIDENTS_URL)
          .then(function (data) {
            app.incidentsSnap = data;
            renderEditionPage();
          })
          .catch(function () { /* fallback to status.json active_incidents */ });

        fetchStaticJson(BREACHES_URL)
          .then(function (data) {
            app.breachesSnap = data;
            renderEditionPage();
          })
          .catch(function () { /* non-fatal */ });
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else if (typeof document.getElementById === "function") {
    init();
  }
})();
