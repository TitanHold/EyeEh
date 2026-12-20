(function () {
  "use strict";

  var DATA_ORIGIN = "https://eyeeh-data.titanhold.ca";
  var DEFAULT_DATA_URL = DATA_ORIGIN + "/v1/status.json";
  var FALLBACK_CATALOG_URL = "/assets/data/catalog-fallback.json";
  var PUBLIC_SITE_URL = "https://eyeeh.titanhold.ca/";
  var STALE_THRESHOLD_MS = 15 * 60 * 1000;
  var BASE_POLL_MS = 60 * 1000;
  var POLL_JITTER_MS = 15 * 1000;
  var ERROR_BACKOFF_MS = [30000, 60000, 120000, 300000];
  var THEME_STORAGE_KEY = "eyeeh-theme";

  var CATEGORY_ORDER = [
    "Productivity, Cloud & Identity",
    "Network, Storage & Physical Security",
    "Canadian POS, Payments & E-Commerce",
    "Canadian Accounting, Payroll & HR",
    "Canadian Telecom & ISP Backbones",
    "Canadian Shipping, Logistics & Gov Portals"
  ];

  var STATUS_META = {
    operational: {
      key: "operational",
      label: "Operational",
      glyph: "\u25CF",
      rank: 0,
      pillClass: "status-pill--operational",
      barClass: "spark-bar--operational"
    },
    degraded: {
      key: "degraded",
      label: "Degraded",
      glyph: "\u25C6",
      rank: 3,
      pillClass: "status-pill--degraded",
      barClass: "spark-bar--degraded"
    },
    partial_outage: {
      key: "partial_outage",
      label: "Partial Outage",
      glyph: "\u25B2",
      rank: 4,
      pillClass: "status-pill--partial_outage",
      barClass: "spark-bar--partial_outage"
    },
    major_outage: {
      key: "major_outage",
      label: "Major Outage",
      glyph: "\u25A0",
      rank: 5,
      pillClass: "status-pill--major_outage",
      barClass: "spark-bar--major_outage"
    },
    maintenance: {
      key: "maintenance",
      label: "Maintenance",
      glyph: "\u25CB",
      rank: 2,
      pillClass: "status-pill--maintenance",
      barClass: "spark-bar--maintenance"
    },
    unknown: {
      key: "unknown",
      label: "Unknown",
      glyph: "?",
      rank: 1,
      pillClass: "status-pill--unknown",
      barClass: "spark-bar--unknown"
    },
    link_only: {
      key: "link_only",
      label: "See vendor",
      glyph: "\u2197",
      rank: -1,
      pillClass: "status-pill--link_only",
      barClass: "spark-bar--link_only"
    }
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

  var FORBIDDEN_TAGS = {
    script: true,
    style: true,
    iframe: true,
    object: true,
    embed: true
  };

  var SAFE_FRAGMENT_RE = /^#[A-Za-z0-9][A-Za-z0-9_-]*$/;
  var TAG_NAME_RE = /^[a-z][a-z0-9-]*$/i;
  var CONTROL_OR_SLASH_RE = /[\u0000-\u001f\u007f\\]/;
  var SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;
  var IPV4_LABEL_RE = /^(?:\d+|0x[0-9a-f]+)$/i;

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
    var allNumeric = true;
    for (var i = 0; i < labels.length; i += 1) {
      if (!IPV4_LABEL_RE.test(labels[i])) {
        allNumeric = false;
        break;
      }
    }
    return allNumeric;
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

  function resolveDataUrl(search, origin) {
    if (typeof search !== "string" || typeof origin !== "string" || !origin) {
      return DEFAULT_DATA_URL;
    }
    var params;
    try {
      params = new URLSearchParams(search);
    } catch (_err) {
      return DEFAULT_DATA_URL;
    }
    var candidate = params.get("data");
    if (!candidate) {
      return DEFAULT_DATA_URL;
    }
    if (
      candidate.length > 256 ||
      candidate.charAt(0) !== "/" ||
      candidate.charAt(1) === "/" ||
      CONTROL_OR_SLASH_RE.test(candidate) ||
      candidate.indexOf("..") !== -1
    ) {
      return DEFAULT_DATA_URL;
    }
    try {
      var resolved = new URL(candidate, origin);
      if (resolved.origin !== origin || resolved.pathname.charAt(0) !== "/") {
        return DEFAULT_DATA_URL;
      }
      return resolved.pathname + resolved.search;
    } catch (_err) {
      return DEFAULT_DATA_URL;
    }
  }

  function deriveStatusMeta(status) {
    if (typeof status === "string" && Object.prototype.hasOwnProperty.call(STATUS_META, status)) {
      return STATUS_META[status];
    }
    return STATUS_META.unknown;
  }

  function formatAge(ms) {
    if (typeof ms !== "number" || !Number.isFinite(ms)) {
      return "unknown";
    }
    var safeMs = ms < 0 ? 0 : ms;
    var totalMinutes = Math.floor(safeMs / 60000);
    if (totalMinutes < 1) {
      return "just now";
    }
    if (totalMinutes < 60) {
      return totalMinutes + "m ago";
    }
    var hours = Math.floor(totalMinutes / 60);
    var remMinutes = totalMinutes % 60;
    if (hours < 24) {
      return remMinutes > 0 ? hours + "h " + remMinutes + "m ago" : hours + "h ago";
    }
    var days = Math.floor(hours / 24);
    return days + "d ago";
  }

  function computeStale(generatedAtIso, nowMs) {
    var now = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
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
      stale: ageMs > STALE_THRESHOLD_MS,
      ageMs: ageMs,
      ageLabel: formatAge(ageMs)
    };
  }

  function computeNextBackoffMs(consecutiveErrors) {
    var idx = typeof consecutiveErrors === "number" && consecutiveErrors > 0
      ? Math.min(Math.floor(consecutiveErrors) - 1, ERROR_BACKOFF_MS.length - 1)
      : 0;
    return ERROR_BACKOFF_MS[idx];
  }

  function parseFilterHash(hash) {
    var result = {
      category: "all",
      status: "all",
      caOnly: false,
      query: ""
    };
    if (typeof hash !== "string" || !hash || hash === "#") {
      return result;
    }
    var raw = hash.charAt(0) === "#" ? hash.slice(1) : hash;
    var params;
    try {
      params = new URLSearchParams(raw);
    } catch (_err) {
      return result;
    }
    var cat = params.get("cat");
    if (cat && CATEGORY_ORDER.indexOf(cat) !== -1) {
      result.category = cat;
    }
    var status = params.get("status");
    if (status && Object.prototype.hasOwnProperty.call(STATUS_META, status)) {
      result.status = status;
    }
    if (params.get("ca") === "1") {
      result.caOnly = true;
    }
    var q = params.get("q");
    if (typeof q === "string") {
      result.query = q.slice(0, 80);
    }
    return result;
  }

  function buildFilterHash(filterState) {
    var params = new URLSearchParams();
    if (filterState.category && filterState.category !== "all") {
      params.set("cat", filterState.category);
    }
    if (filterState.status && filterState.status !== "all") {
      params.set("status", filterState.status);
    }
    if (filterState.caOnly) {
      params.set("ca", "1");
    }
    if (filterState.query && filterState.query.trim()) {
      params.set("q", filterState.query.trim().slice(0, 80));
    }
    var encoded = params.toString();
    return encoded ? "#" + encoded : "";
  }

  function buildBadgeSnippets(slug, displayName) {
    var safeSlug = typeof slug === "string" && SLUG_RE.test(slug) ? slug : "cloudflare";
    var badgeUrl = DATA_ORIGIN + "/badges/" + safeSlug + ".svg";
    var label = typeof displayName === "string" && displayName.trim() ? displayName.trim() : safeSlug;
    var altText = label + " status";
    return {
      slug: safeSlug,
      badgeUrl: badgeUrl,
      markdown: "[![" + altText + "](" + badgeUrl + ")](" + PUBLIC_SITE_URL + ")",
      html: '<a href="' + PUBLIC_SITE_URL + '"><img src="' + badgeUrl + '" alt="' + escapeAttr(altText) + '"></a>'
    };
  }

  function escapeAttr(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/"/g, "&quot;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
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
          var okHref = SAFE_FRAGMENT_RE.test(strHref) ? strHref : safeHttpsUrl(strHref);
          if (!okHref) {
            throw new Error("Unsafe URL for attribute " + key);
          }
          validated.push([key, okHref, false]);
        } else if (Object.prototype.hasOwnProperty.call(SRC_ONLY_ATTRS, lowerKey)) {
          var okSrc = safeHttpsUrl(String(value));
          if (!okSrc) {
            throw new Error("Unsafe URL for attribute " + key);
          }
          validated.push([key, okSrc, false]);
        } else if (value === true) {
          validated.push([key, "", true]);
        } else {
          validated.push([key, String(value), false]);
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

  globalThis.__EYEEH_PURE__ = {
    DATA_ORIGIN: DATA_ORIGIN,
    DEFAULT_DATA_URL: DEFAULT_DATA_URL,
    STALE_THRESHOLD_MS: STALE_THRESHOLD_MS,
    CATEGORY_ORDER: CATEGORY_ORDER.slice(),
    safeHttpsUrl: safeHttpsUrl,
    resolveDataUrl: resolveDataUrl,
    el: el,
    deriveStatusMeta: deriveStatusMeta,
    formatAge: formatAge,
    computeStale: computeStale,
    computeNextBackoffMs: computeNextBackoffMs,
    parseFilterHash: parseFilterHash,
    buildFilterHash: buildFilterHash,
    buildBadgeSnippets: buildBadgeSnippets,
    normalizeBarStatus: normalizeBarStatus,
    normalizeIncident: normalizeIncident,
    deriveCaIncidentCount: deriveCaIncidentCount
  };

  function normalizeBarStatus(entry) {
    var status = null;
    if (typeof entry === "string") {
      status = entry;
    } else if (entry && typeof entry === "object" && typeof entry.status === "string") {
      status = entry.status;
    }
    if (status === "no_data") {
      return "no_data";
    }
    if (status !== null) {
      return deriveStatusMeta(status).key;
    }
    return "no_data";
  }

  function normalizeIncident(raw, svc) {
    if (!raw || typeof raw !== "object") {
      return null;
    }
    var allowedHosts = svc && Array.isArray(svc.allowed_hosts) && svc.allowed_hosts.length > 0
      ? svc.allowed_hosts
      : undefined;
    var rawUrl = raw.vendor_url || raw.url || "";
    var fallbackUrl = svc ? safeHttpsUrl(svc.official_status_url) : null;
    var safeUrl = safeHttpsUrl(rawUrl, allowedHosts) || fallbackUrl;
    var impactMeta = deriveStatusMeta(raw.impact || raw.severity || "unknown");
    var startedAt = raw.started_at || raw.started_at_ms || null;
    var updatedAt = raw.updated_at || raw.updated_at_ms || startedAt;
    var resolvedAt = raw.resolved_at || raw.resolved_at_ms || null;
    var rawSlug = typeof raw.slug === "string" && raw.slug
      ? raw.slug
      : (typeof raw.service_slug === "string" && raw.service_slug ? raw.service_slug : (svc ? svc.slug : ""));
    var rawId = typeof raw.incident_id === "string" && raw.incident_id
      ? raw.incident_id
      : (typeof raw.id === "string" && raw.id ? raw.id : (rawSlug || "svc") + ":" + String(raw.title || ""));
    return {
      id: rawId,
      serviceSlug: rawSlug,
      serviceName: svc ? svc.display_name : (typeof raw.service_name === "string" ? raw.service_name : ""),
      title: typeof raw.title === "string" ? raw.title.slice(0, 160) : "Service incident",
      summary: typeof raw.summary === "string" ? raw.summary.slice(0, 400) : "",
      impact: impactMeta.key === "link_only" ? "unknown" : impactMeta.key,
      status: typeof raw.status === "string" ? raw.status : "investigating",
      source: raw.source === "vendor_advisory" ? "vendor_advisory" : "platform_probe",
      aiAnalysis: normalizeAiAnalysis(raw.ai_analysis),
      vendorUrl: safeUrl,
      regions: Array.isArray(raw.regions) ? raw.regions.filter(function (r) { return typeof r === "string"; }) : [],
      caImpacted: raw.ca_impacted === true || raw.ca_impacted === 1,
      startedAt: startedAt,
      updatedAt: updatedAt,
      resolvedAt: resolvedAt
    };
  }

  function normalizeAiAnalysis(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return null;
    }
    var summary = typeof raw.summary === "string" ? raw.summary.slice(0, 280) : "";
    if (!summary) {
      return null;
    }
    return {
      summary: summary,
      likelyLayer: typeof raw.likely_layer === "string" ? raw.likely_layer.slice(0, 24) : "Unknown",
      canadianSmbImpact: typeof raw.canadian_smb_impact === "string" ? raw.canadian_smb_impact.slice(0, 240) : "",
      mitigations: Array.isArray(raw.mitigations)
        ? raw.mitigations.filter(function (m) { return typeof m === "string" && m.trim(); }).slice(0, 3)
        : [],
      model: typeof raw.model === "string" ? raw.model.slice(0, 80) : "granite-4.0-h-micro"
    };
  }

  function deriveCaIncidentCount(payload, incidents, fallbackMode) {
    if (
      !fallbackMode &&
      payload &&
      payload.summary &&
      typeof payload.summary === "object" &&
      typeof payload.summary.ca_impacted_incidents === "number" &&
      Number.isFinite(payload.summary.ca_impacted_incidents)
    ) {
      return payload.summary.ca_impacted_incidents;
    }
    var count = 0;
    for (var i = 0; i < incidents.length; i += 1) {
      if (incidents[i].caImpacted && !incidents[i].resolvedAt) {
        count += 1;
      }
    }
    return count;
  }

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  /* ------------------------------------------------------------------------
   * Browser Dashboard Controller
   * ---------------------------------------------------------------------- */

  var state = {
    services: [],
    incidents: [],
    breaches: [],
    breachFilter: "all",
    breachesLoaded: false,
    breachesError: false,
    generatedAt: null,
    globalStatus: "unknown",
    caImpactedCount: 0,
    fallbackActive: false,
    dataUrl: resolveDataUrl(window.location.search, window.location.origin),
    filters: parseFilterHash(window.location.hash),
    theme: "system",
    pollTimer: null,
    consecutiveErrors: 0,
    lastFetchAttemptMs: 0,
    inFlight: false,
    lastBannerSignature: "",
    selectedBadgeSlug: "cloudflare"
  };

  var refs = {};

  function getEl(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function announce(message) {
    if (!refs.announcer || !message) {
      return;
    }
    refs.announcer.textContent = "";
    window.setTimeout(function () {
      refs.announcer.textContent = message;
    }, 30);
  }

  function formatTimestamp(isoOrMs) {
    if (isoOrMs === null || isoOrMs === undefined || isoOrMs === 0 || isoOrMs === "") {
      return null;
    }
    var ms = typeof isoOrMs === "number" ? isoOrMs : Date.parse(String(isoOrMs));
    if (!Number.isFinite(ms) || ms <= 0) {
      return null;
    }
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
      return new Date(ms).toISOString();
    }
  }

  function readStoredTheme() {
    try {
      var val = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (val === "light" || val === "dark" || val === "system") {
        return val;
      }
    } catch (_err) {
      /* Storage may be restricted in private mode */
    }
    return "system";
  }

  function saveStoredTheme(choice) {
    try {
      if (choice === "system") {
        window.localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        window.localStorage.setItem(THEME_STORAGE_KEY, choice);
      }
    } catch (_err) {
      /* Ignore storage quota or access errors */
    }
  }

  function applyTheme(choice, announceChange) {
    state.theme = choice === "light" || choice === "dark" ? choice : "system";
    if (state.theme === "system") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", state.theme);
    }
    for (var i = 0; i < refs.themeBtns.length; i += 1) {
      var btn = refs.themeBtns[i];
      var isCurrent = btn.getAttribute("data-theme-choice") === state.theme;
      btn.setAttribute("aria-pressed", isCurrent ? "true" : "false");
    }
    if (announceChange) {
      announce("Color theme set to " + state.theme + ".");
    }
  }

  function setupDialogs() {
    var dialogs = document.querySelectorAll("dialog");
    for (var i = 0; i < dialogs.length; i += 1) {
      (function (dialog) {
        dialog.addEventListener("close", function () {
          dialog.returnValue = "";
        });
      })(dialogs[i]);
    }

    if (typeof HTMLDialogElement !== "undefined" && !("closedBy" in HTMLDialogElement.prototype)) {
      var outside = function (event, dialog) {
        var rect = dialog.getBoundingClientRect();
        return (
          event.clientX < rect.left ||
          event.clientX > rect.right ||
          event.clientY < rect.top ||
          event.clientY > rect.bottom
        );
      };
      var dismissable = document.querySelectorAll('dialog[closedby="any"]');
      for (var j = 0; j < dismissable.length; j += 1) {
        (function (dialog) {
          var pressedOutside = false;
          dialog.addEventListener("pointerdown", function (event) {
            pressedOutside = outside(event, dialog);
          });
          dialog.addEventListener("pointerup", function (event) {
            if (pressedOutside && outside(event, dialog)) {
              dialog.close();
            }
          });
        })(dismissable[j]);
      }
    }
  }

  var PROBE_TYPE_LABELS = {
    oidc_discovery: "OIDC Discovery",
    api_health: "API Health Endpoint",
    api_auth_gateway: "Auth-Gated API Gateway",
    service_ping: "Service Ping",
    auth_portal: "Auth Portal"
  };

  function safeHostname(url) {
    if (!url) {
      return "";
    }
    try {
      return new URL(url).hostname.toLowerCase();
    } catch (_err) {
      return "";
    }
  }

  function sanitizeStringArray(raw) {
    if (!Array.isArray(raw)) {
      return [];
    }
    var out = [];
    for (var i = 0; i < raw.length; i += 1) {
      if (typeof raw[i] === "string" && raw[i].trim()) {
        out.push(raw[i].trim());
      }
    }
    return out;
  }

  function normalizeNetwork(raw) {
    var src = raw && typeof raw === "object" ? raw : {};
    var asns = [];
    if (Array.isArray(src.asns)) {
      for (var i = 0; i < src.asns.length; i += 1) {
        var item = src.asns[i];
        if (item && typeof item === "object" && typeof item.asn === "number" && Number.isInteger(item.asn) && item.asn > 0) {
          asns.push({
            asn: item.asn,
            holder: typeof item.holder === "string" ? item.holder : "",
            role: typeof item.role === "string" ? item.role : "origin"
          });
        }
      }
    }
    return {
      service_hosts: sanitizeStringArray(src.service_hosts),
      asns: asns,
      ip_ranges_url: safeHttpsUrl(src.ip_ranges_url),
      ip_ranges_docs_url: safeHttpsUrl(src.ip_ranges_docs_url),
      observed_prefixes: sanitizeStringArray(src.observed_prefixes),
      authoritative_ns: sanitizeStringArray(src.authoritative_ns),
      dns_cert_targets: sanitizeStringArray(src.dns_cert_targets),
      bgp_monitor_ready: src.bgp_monitor_ready === true
    };
  }

  function normalizeService(raw, fallbackMode) {
    var adapter = typeof raw.adapter === "string" ? raw.adapter : "official_link_only";
    var rawStatus = fallbackMode
      ? (adapter === "official_link_only" ? "link_only" : "unknown")
      : (typeof raw.status === "string" ? raw.status : (adapter === "official_link_only" ? "link_only" : "unknown"));
    var statusMeta = deriveStatusMeta(rawStatus);
    var officialUrl = safeHttpsUrl(raw.official_status_url);
    var probeEndpoint = safeHttpsUrl(raw.probe_endpoint);
    var probeDocsUrl = safeHttpsUrl(raw.probe_docs_url);
    var probeType = typeof raw.probe_type === "string" ? raw.probe_type : null;
    var latencyMs = typeof raw.latency_ms === "number" && Number.isFinite(raw.latency_ms) && raw.latency_ms >= 0
      ? Math.round(raw.latency_ms)
      : null;
    var httpStatus = typeof raw.http_status === "number" && Number.isInteger(raw.http_status)
      ? raw.http_status
      : null;
    var rawBars = Array.isArray(raw.bars_24h) ? raw.bars_24h : [];
    var bars = [];
    for (var i = 0; i < 24; i += 1) {
      if (i < rawBars.length) {
        bars.push(normalizeBarStatus(rawBars[i]));
      } else {
        bars.push(adapter === "official_link_only" ? "link_only" : "no_data");
      }
    }
    var svc = {
      slug: typeof raw.slug === "string" ? raw.slug : "",
      display_name: typeof raw.display_name === "string" ? raw.display_name : "",
      category: typeof raw.category === "string" ? raw.category : CATEGORY_ORDER[0],
      canadian_focus: typeof raw.canadian_focus === "string" ? raw.canadian_focus : "",
      official_status_url: officialUrl,
      allowed_hosts: Array.isArray(raw.allowed_hosts) ? raw.allowed_hosts : null,
      adapter: adapter,
      probe_endpoint: probeEndpoint,
      probe_type: probeType,
      probe_docs_url: probeDocsUrl,
      latency_ms: latencyMs,
      http_status: httpStatus,
      network: normalizeNetwork(raw.network),
      region_filters: Array.isArray(raw.region_filters) ? raw.region_filters : [],
      region_summary: raw.region_summary && typeof raw.region_summary === "object" ? raw.region_summary : {},
      status: statusMeta.key,
      status_detail: typeof raw.status_detail === "string" ? raw.status_detail : "",
      last_checked_at: raw.last_checked_at || null,
      last_changed_at: raw.last_changed_at || null,
      uptime_24h_pct: typeof raw.uptime_24h_pct === "number" && Number.isFinite(raw.uptime_24h_pct)
        ? raw.uptime_24h_pct
        : null,
      bars_24h: bars,
      active_incidents: []
    };
    if (Array.isArray(raw.active_incidents)) {
      for (var j = 0; j < raw.active_incidents.length; j += 1) {
        var norm = normalizeIncident(raw.active_incidents[j], svc);
        if (norm) {
          svc.active_incidents.push(norm);
        }
      }
    }
    return svc;
  }

  function applySnapshot(payload, fallbackMode) {
    if (!payload || typeof payload !== "object" || !Array.isArray(payload.services)) {
      throw new Error("Invalid snapshot payload");
    }
    var services = [];
    var bySlug = {};
    for (var i = 0; i < payload.services.length; i += 1) {
      var svc = normalizeService(payload.services[i], fallbackMode);
      if (svc.slug && svc.official_status_url) {
        services.push(svc);
        bySlug[svc.slug] = svc;
      }
    }

    var seenIds = {};
    var incidents = [];
    for (var s = 0; s < services.length; s += 1) {
      var svcInc = services[s].active_incidents;
      for (var k = 0; k < svcInc.length; k += 1) {
        if (!seenIds[svcInc[k].id]) {
          seenIds[svcInc[k].id] = true;
          incidents.push(svcInc[k]);
        }
      }
    }
    if (Array.isArray(payload.incidents)) {
      for (var m = 0; m < payload.incidents.length; m += 1) {
        var rawInc = payload.incidents[m];
        var incSlug = rawInc && (typeof rawInc.slug === "string" && rawInc.slug ? rawInc.slug : rawInc.service_slug);
        var owner = incSlug ? bySlug[incSlug] : null;
        var norm = normalizeIncident(rawInc, owner);
        if (norm && !seenIds[norm.id]) {
          seenIds[norm.id] = true;
          incidents.push(norm);
        }
      }
    }

    incidents.sort(function (a, b) {
      var rankDiff = deriveStatusMeta(b.impact).rank - deriveStatusMeta(a.impact).rank;
      if (rankDiff !== 0) {
        return rankDiff;
      }
      var ta = Date.parse(String(a.updatedAt || "")) || (typeof a.updatedAt === "number" ? a.updatedAt : 0);
      var tb = Date.parse(String(b.updatedAt || "")) || (typeof b.updatedAt === "number" ? b.updatedAt : 0);
      return tb - ta;
    });

    state.services = services;
    state.incidents = incidents;
    state.fallbackActive = fallbackMode;
    state.generatedAt = fallbackMode ? null : (typeof payload.generated_at === "string" ? payload.generated_at : null);

    var worstStatus = "operational";
    var anyMonitored = false;
    for (var w = 0; w < services.length; w += 1) {
      if (services[w].adapter === "official_link_only") {
        continue;
      }
      anyMonitored = true;
      if (deriveStatusMeta(services[w].status).rank > deriveStatusMeta(worstStatus).rank) {
        worstStatus = services[w].status;
      }
    }
    if (fallbackMode || !anyMonitored) {
      state.globalStatus = "unknown";
    } else if (typeof payload.global_status === "string" && Object.prototype.hasOwnProperty.call(STATUS_META, payload.global_status)) {
      state.globalStatus = payload.global_status;
    } else {
      state.globalStatus = worstStatus;
    }

    state.caImpactedCount = deriveCaIncidentCount(payload, incidents, fallbackMode);

    populateBadgeSelector();
    renderAll();
  }

  function populateBadgeSelector() {
    if (!refs.badgeSelect) {
      return;
    }
    var current = state.selectedBadgeSlug;
    clearNode(refs.badgeSelect);
    for (var i = 0; i < state.services.length; i += 1) {
      var svc = state.services[i];
      refs.badgeSelect.appendChild(
        el("option", { value: svc.slug, selected: svc.slug === current }, svc.display_name)
      );
    }
    if (state.services.length > 0) {
      var exists = state.services.some(function (s) { return s.slug === current; });
      if (!exists) {
        state.selectedBadgeSlug = state.services[0].slug;
      }
      refs.badgeSelect.value = state.selectedBadgeSlug;
      updateBadgePreview(state.selectedBadgeSlug);
    }
  }

  function updateBadgePreview(slug) {
    state.selectedBadgeSlug = slug;
    var svc = state.services.find(function (s) { return s.slug === slug; });
    var snippets = buildBadgeSnippets(slug, svc ? svc.display_name : slug);
    if (refs.badgePreviewImg) {
      refs.badgePreviewImg.setAttribute("src", snippets.badgeUrl);
      refs.badgePreviewImg.setAttribute("alt", (svc ? svc.display_name : slug) + " status badge");
    }
    if (refs.badgeMdCode) {
      refs.badgeMdCode.textContent = snippets.markdown;
    }
    if (refs.badgeHtmlCode) {
      refs.badgeHtmlCode.textContent = snippets.html;
    }
  }

  function renderBannerAndKpis() {
    var opCount = 0;
    var impactedCount = 0;
    var maintCount = 0;
    var linkOnlyCount = 0;
    for (var i = 0; i < state.services.length; i += 1) {
      var st = state.services[i].status;
      if (st === "operational") {
        opCount += 1;
      } else if (st === "degraded" || st === "partial_outage" || st === "major_outage") {
        impactedCount += 1;
      } else if (st === "maintenance") {
        maintCount += 1;
      } else if (st === "link_only") {
        linkOnlyCount += 1;
      }
    }

    refs.kpiOp.textContent = String(opCount);
    refs.kpiImpacted.textContent = String(impactedCount);
    refs.kpiMaint.textContent = String(maintCount);
    refs.kpiLinkOnly.textContent = String(linkOnlyCount);
    refs.kpiCaIncidents.textContent = String(state.caImpactedCount);

    var bannerTitle;
    var bannerDetail;
    var tone = state.globalStatus;
    var glyph = deriveStatusMeta(tone).glyph;

    if (state.fallbackActive) {
      tone = "unknown";
      glyph = deriveStatusMeta("unknown").glyph;
      bannerTitle = "Official Vendor Links Ready (Fallback Mode)";
      bannerDetail = "Live status snapshot is not yet reachable. Use each card's official vendor link to check current status.";
    } else if (tone === "operational") {
      bannerTitle = "All Monitored Canadian Business Services Operational";
      bannerDetail = opCount + " polled services operational, " + linkOnlyCount + " link-only portals listed directly.";
    } else if (tone === "degraded") {
      bannerTitle = "Minor Service Degradation Detected";
      bannerDetail = impactedCount + " service(s) experiencing degraded performance. Review affected cards below.";
    } else if (tone === "partial_outage") {
      bannerTitle = "Partial Service Outage Detected";
      bannerDetail = impactedCount + " service(s) reporting degraded or partial outage conditions.";
    } else if (tone === "major_outage") {
      bannerTitle = "Major Service Outage Detected";
      bannerDetail = impactedCount + " service(s) reporting significant disruption. Verify vendor updates below.";
    } else if (tone === "maintenance") {
      bannerTitle = "Scheduled Maintenance Underway";
      bannerDetail = maintCount + " service(s) currently in maintenance window.";
    } else {
      bannerTitle = "Status Feed Initializing";
      bannerDetail = "Monitoring " + state.services.length + " services from official vendor feeds.";
    }

    var sig = tone + "|" + bannerTitle + "|" + bannerDetail;
    if (sig !== state.lastBannerSignature) {
      state.lastBannerSignature = sig;
      refs.globalBanner.setAttribute("data-tone", tone);
      refs.globalBannerGlyph.textContent = glyph;
      refs.globalBannerTitle.textContent = bannerTitle;
      refs.globalBannerDetail.textContent = bannerDetail;
    }

    if (state.fallbackActive) {
      refs.staleBanner.hidden = false;
      refs.staleBannerText.textContent = "Live status snapshot not yet reachable — showing official vendor links.";
      refs.lastUpdated.textContent = "Unavailable (fallback catalog active)";
      refs.lastUpdated.removeAttribute("datetime");
    } else {
      var staleInfo = computeStale(state.generatedAt, Date.now());
      if (staleInfo.stale) {
        refs.staleBanner.hidden = false;
        refs.staleBannerText.textContent = "Status snapshot may be stale (generated " + staleInfo.ageLabel + "). Confirm critical services on official vendor portals.";
      } else {
        refs.staleBanner.hidden = true;
      }
      var formatted = formatTimestamp(state.generatedAt);
      if (formatted && state.generatedAt) {
        refs.lastUpdated.textContent = formatted + " (" + staleInfo.ageLabel + ")";
        refs.lastUpdated.setAttribute("datetime", state.generatedAt);
      } else {
        refs.lastUpdated.textContent = "—";
        refs.lastUpdated.removeAttribute("datetime");
      }
    }
  }

  function serviceMatchesFilters(svc) {
    var f = state.filters;
    if (f.category !== "all" && svc.category !== f.category) {
      return false;
    }
    if (f.status !== "all" && svc.status !== f.status) {
      return false;
    }
    if (f.caOnly) {
      var hasCaIncident = svc.active_incidents.some(function (inc) {
        return inc.caImpacted && !inc.resolvedAt;
      });
      if (!hasCaIncident) {
        return false;
      }
    }
    if (f.query && f.query.trim()) {
      var needle = f.query.trim().toLowerCase();
      var asnText = svc.network.asns.map(function (a) {
        return "AS" + a.asn + " " + a.asn + " " + a.holder + " " + a.role;
      }).join(" ");
      var haystack = [
        svc.display_name,
        svc.slug,
        svc.category,
        svc.canadian_focus,
        svc.region_filters.join(" "),
        svc.probe_endpoint || "",
        asnText,
        svc.network.service_hosts.join(" "),
        svc.network.observed_prefixes.join(" "),
        svc.network.authoritative_ns.join(" ")
      ].join(" ").toLowerCase();
      if (haystack.indexOf(needle) === -1) {
        return false;
      }
    }
    return true;
  }

  function syncFilterControls() {
    for (var i = 0; i < refs.catBtns.length; i += 1) {
      var btn = refs.catBtns[i];
      var cat = btn.getAttribute("data-category");
      btn.setAttribute("aria-pressed", cat === state.filters.category ? "true" : "false");
    }
    refs.statusSelect.value = state.filters.status;
    refs.caOnlyCheck.checked = state.filters.caOnly;
    if (refs.searchInput.value !== state.filters.query) {
      refs.searchInput.value = state.filters.query;
    }
    var hasActive =
      state.filters.category !== "all" ||
      state.filters.status !== "all" ||
      state.filters.caOnly ||
      Boolean(state.filters.query.trim());
    refs.clearFiltersBtn.hidden = !hasActive;
  }

  function updateHashFromFilters() {
    var nextHash = buildFilterHash(state.filters);
    if (window.location.hash !== nextHash) {
      var nextUrl = window.location.pathname + window.location.search + nextHash;
      try {
        window.history.replaceState(null, "", nextUrl);
      } catch (_err) {
        /* Ignore history restrictions */
      }
    }
  }

  function buildSparkline(svc) {
    var counts = {
      operational: 0,
      degraded: 0,
      partial_outage: 0,
      major_outage: 0,
      maintenance: 0,
      unknown: 0,
      link_only: 0,
      no_data: 0
    };
    var bars = [];
    for (var i = 0; i < 24; i += 1) {
      var barKey = svc.bars_24h[i];
      if (barKey === "no_data") {
        counts.no_data += 1;
        bars.push(el("span", { class: "spark-bar spark-bar--no_data", "aria-hidden": "true" }));
      } else {
        var meta = deriveStatusMeta(barKey);
        counts[meta.key] += 1;
        bars.push(el("span", { class: "spark-bar " + meta.barClass, "aria-hidden": "true" }));
      }
    }
    var summaryParts = [];
    if (counts.link_only === 24) {
      summaryParts.push("Official link-only portal, not probed");
    } else {
      if (counts.operational > 0) summaryParts.push(counts.operational + " operational");
      if (counts.degraded > 0) summaryParts.push(counts.degraded + " degraded");
      if (counts.partial_outage > 0) summaryParts.push(counts.partial_outage + " partial outage");
      if (counts.major_outage > 0) summaryParts.push(counts.major_outage + " major outage");
      if (counts.maintenance > 0) summaryParts.push(counts.maintenance + " maintenance");
      if (counts.unknown > 0) summaryParts.push(counts.unknown + " unknown");
      if (counts.no_data > 0) summaryParts.push(counts.no_data + " no data");
    }
    var uptimeText = svc.adapter === "official_link_only"
      ? "Link-only"
      : (svc.uptime_24h_pct !== null ? svc.uptime_24h_pct.toFixed(1) + "%" : "—");
    return el("div", { class: "spark-row" }, [
      el("div", { class: "sparkline", role: "img", "aria-label": svc.display_name + " 24-hour history: " + summaryParts.join(", ") }, bars),
      el("span", { class: "uptime-pct" }, uptimeText)
    ]);
  }

  function buildServiceCard(svc) {
    var meta = deriveStatusMeta(svc.status);
    var activeCount = svc.active_incidents.length;
    var hasCaAlert = svc.active_incidents.some(function (inc) { return inc.caImpacted && !inc.resolvedAt; });
    var hasVendorAdvisory = svc.active_incidents.some(function (inc) { return inc.source === "vendor_advisory" && !inc.resolvedAt; });
    var metaText;
    if (svc.adapter === "official_link_only") {
      metaText = "Link-only (BGP/network metadata tracked) — never probed.";
    } else if (svc.last_checked_at) {
      var parts = [];
      var probeHost = safeHostname(svc.probe_endpoint);
      if (probeHost) {
        parts.push(probeHost);
      }
      if (svc.http_status !== null) {
        parts.push("HTTP " + svc.http_status);
      }
      if (svc.latency_ms !== null) {
        parts.push(svc.latency_ms + "ms");
      }
      parts.push("Checked " + formatAge(Date.now() - (Date.parse(svc.last_checked_at) || 0)));
      metaText = parts.join(" \u00B7 ");
    } else {
      metaText = svc.status_detail || "Awaiting next scheduled shard check.";
    }

    var netChips = [];
    for (var n = 0; n < svc.network.asns.length; n += 1) {
      var asnObj = svc.network.asns[n];
      netChips.push(
        el("span", { class: "net-chip" }, "AS" + asnObj.asn)
      );
    }
    if (svc.network.bgp_monitor_ready) {
      netChips.push(el("span", { class: "net-chip net-chip--bgp" }, "BGP-ready"));
    }

    var actions = [
      el("button", {
        type: "button",
        class: "btn btn-small btn-secondary",
        "data-details-slug": svc.slug,
        "aria-label": (activeCount > 0 ? "Details (" + activeCount + ")" : "Details") + " for " + svc.display_name
      }, activeCount > 0 ? "Details (" + activeCount + ")" : "Details")
    ];
    actions.push(
      el("a", {
        class: "btn btn-small btn-secondary",
        href: svc.official_status_url,
        target: "_blank",
        rel: "noopener noreferrer"
      }, [
        "Official status",
        el("span", { class: "visually-hidden" }, " for " + svc.display_name)
      ])
    );
    actions.push(
      el("button", {
        type: "button",
        class: "btn btn-small btn-secondary",
        "data-badge-slug": svc.slug,
        "aria-label": "Badge snippet for " + svc.display_name
      }, "Badge")
    );

    return el("li", { class: "service-card", "data-slug": svc.slug }, [
      el("div", { class: "service-card-head" }, [
        el("h4", { class: "service-name" }, svc.display_name),
        el("span", { class: "status-pill " + meta.pillClass }, [
          el("span", { class: "status-dot", "aria-hidden": "true" }),
          meta.label
        ])
      ]),
      el("p", { class: "service-focus" }, svc.canadian_focus),
      netChips.length > 0 ? el("div", { class: "card-network-row" }, netChips) : null,
      hasVendorAdvisory ? el("span", { class: "badge-advisory" }, "Vendor advisory") : null,
      hasCaAlert ? el("span", { class: "badge-flag" }, "Canada-impacted incident") : null,
      buildSparkline(svc),
      el("p", { class: "service-meta-line" }, metaText),
      el("div", { class: "service-card-actions" }, actions)
    ]);
  }

  function renderServiceGrid() {
    clearNode(refs.serviceGrid);
    var filtered = state.services.filter(serviceMatchesFilters);
    refs.resultsCount.textContent = "Showing " + filtered.length + " of " + state.services.length + " services";

    if (filtered.length === 0) {
      refs.serviceGrid.appendChild(
        el("p", { class: "empty-state" }, "No services match the current filters. Reset filters to view all 33 Canadian business services.")
      );
      return;
    }

    var grouped = {};
    for (var i = 0; i < filtered.length; i += 1) {
      var svc = filtered[i];
      if (!grouped[svc.category]) {
        grouped[svc.category] = [];
      }
      grouped[svc.category].push(svc);
    }

    for (var c = 0; c < CATEGORY_ORDER.length; c += 1) {
      var category = CATEGORY_ORDER[c];
      var items = grouped[category];
      if (!items || items.length === 0) {
        continue;
      }
      var cards = items.map(buildServiceCard);
      refs.serviceGrid.appendChild(
        el("div", { class: "category-group" }, [
          el("h3", { class: "category-group-title" }, [
            el("span", null, category),
            el("span", { class: "category-count" }, items.length + (items.length === 1 ? " service" : " services"))
          ]),
          el("ul", { class: "service-list", role: "list" }, cards)
        ])
      );
    }
  }

  function buildAiAnalysisCard(ai) {
    if (!ai) {
      return null;
    }
    var children = [
      el("div", { class: "ai-analysis-head" }, [
        el("span", null, "AI Outage Analysis"),
        el("span", { class: "net-chip" }, "Layer: " + ai.likelyLayer)
      ]),
      el("p", { class: "ai-analysis-text" }, ai.summary)
    ];
    if (ai.canadianSmbImpact) {
      children.push(el("p", { class: "ai-analysis-text" }, "Canadian SMB impact: " + ai.canadianSmbImpact));
    }
    if (ai.mitigations.length > 0) {
      children.push(
        el("ul", { class: "ai-analysis-list" }, ai.mitigations.map(function (m) {
          return el("li", null, m);
        }))
      );
    }
    children.push(el("p", { class: "ai-analysis-foot" }, "AI-assisted analysis (Cloudflare Workers AI \u00B7 " + ai.model + ")"));
    return el("div", { class: "ai-analysis-card" }, children);
  }

  function buildSourcePill(source) {
    var isAdv = source === "vendor_advisory";
    return el(
      "span",
      { class: "source-pill " + (isAdv ? "source-pill--vendor_advisory" : "source-pill--platform_probe") },
      isAdv ? "Vendor Advisory" : "Direct Probe"
    );
  }

  function renderBreaches() {
    if (!refs.breachesList) {
      return;
    }
    clearNode(refs.breachesList);
    if (!state.breachesLoaded) {
      refs.breachesList.appendChild(el("p", { class: "empty-state" }, "Loading Canadian entity breaches and cyber advisories\u2026"));
      return;
    }
    if (state.breachesError) {
      refs.breachesList.appendChild(el("p", { class: "empty-state" }, "Breaches and advisories feed is temporarily unreachable. Use the official source links above."));
      return;
    }
    var visible = state.breaches.filter(function (b) {
      if (state.breachFilter === "breaches") {
        return b.source === "hibp";
      }
      if (state.breachFilter === "advisories") {
        return b.source === "cccs" || b.source === "oipc_ab";
      }
      return true;
    });
    if (visible.length === 0) {
      refs.breachesList.appendChild(el("p", { class: "empty-state" }, "No breaches or advisories match the selected filter."));
      return;
    }
    for (var i = 0; i < visible.length; i += 1) {
      var b = visible[i];
      var sev = b.severity === "critical" || b.severity === "high" || b.severity === "medium" ? b.severity : "low";
      var sourceLabel = b.source === "hibp" ? "HIBP (CC BY 4.0)" : (b.source === "cccs" ? "CCCS Alert" : "OIPC Alberta");
      var metaParts = [sourceLabel];
      if (b.domain) metaParts.push(b.domain);
      if (b.breach_date) metaParts.push(b.breach_date);
      if (typeof b.pwn_count === "number" && b.pwn_count > 0) {
        metaParts.push(b.pwn_count.toLocaleString("en-CA") + " accounts");
      }
      var safeRef = safeHttpsUrl(b.reference_url);
      var classes = Array.isArray(b.data_classes) ? b.data_classes.slice(0, 8) : [];
      refs.breachesList.appendChild(
        el("article", { class: "breach-card breach-card--" + sev }, [
          el("div", { class: "incident-head" }, [
            el("h3", { class: "incident-title" }, b.title || b.entity_name || "Security notice"),
            el("span", { class: "source-pill" }, sev.toUpperCase())
          ]),
          el("p", { class: "breach-meta" }, metaParts.join(" \u00B7 ")),
          b.summary ? el("p", { class: "incident-summary" }, b.summary) : null,
          b.ai_summary ? el("p", { class: "ai-analysis-text" }, "AI takeaway: " + b.ai_summary) : null,
          classes.length > 0
            ? el("div", { class: "data-class-row" }, classes.map(function (c) {
                return el("span", { class: "data-class-chip" }, String(c));
              }))
            : null,
          safeRef
            ? el("p", { class: "breach-meta" }, el("a", {
                href: safeRef,
                target: "_blank",
                rel: "noopener noreferrer"
              }, b.source === "hibp" ? "View on Have I Been Pwned" : "View official notice"))
            : null
        ])
      );
    }
  }

  function fetchBreaches() {
    window.fetch(DATA_ORIGIN + "/v1/breaches.json", { method: "GET" })
      .then(function (res) {
        if (!res.ok) {
          throw new Error("HTTP " + res.status);
        }
        return res.json();
      })
      .then(function (data) {
        state.breaches = data && Array.isArray(data.breaches) ? data.breaches : [];
        state.breachesError = false;
        state.breachesLoaded = true;
        renderBreaches();
      })
      .catch(function () {
        state.breaches = [];
        state.breachesError = true;
        state.breachesLoaded = true;
        renderBreaches();
      });
  }

  function renderIncidents() {
    clearNode(refs.incidentsList);
    if (state.incidents.length === 0) {
      var msg = state.fallbackActive
        ? "Live incident feed is not yet reachable. Check individual official vendor portals above."
        : "No active or recent incidents or vendor advisories reported.";
      refs.incidentsList.appendChild(el("p", { class: "empty-state" }, msg));
      return;
    }

    var svcMap = {};
    for (var s = 0; s < state.services.length; s += 1) {
      svcMap[state.services[s].slug] = state.services[s];
    }

    var visible = state.incidents.filter(function (inc) {
      var svc = svcMap[inc.serviceSlug];
      if (state.filters.caOnly && !inc.caImpacted) {
        return false;
      }
      if (state.filters.category !== "all" && svc && svc.category !== state.filters.category) {
        return false;
      }
      if (state.filters.query.trim()) {
        var needle = state.filters.query.trim().toLowerCase();
        var blob = [inc.title, inc.summary, inc.serviceName, inc.regions.join(" ")].join(" ").toLowerCase();
        if (blob.indexOf(needle) === -1) {
          return false;
        }
      }
      return true;
    });

    if (visible.length === 0) {
      refs.incidentsList.appendChild(el("p", { class: "empty-state" }, "No incidents match the active filters."));
      return;
    }

    for (var i = 0; i < visible.length; i += 1) {
      var inc = visible[i];
      var meta = deriveStatusMeta(inc.impact);
      var updatedLabel = formatTimestamp(inc.updatedAt) || "Recent";
      var metaParts = [inc.serviceName || inc.serviceSlug, inc.status, "Updated " + updatedLabel];
      if (inc.caImpacted) {
        metaParts.push("Canada-impacted");
      }
      if (inc.regions.length > 0) {
        metaParts.push(inc.regions.slice(0, 4).join(", "));
      }
      refs.incidentsList.appendChild(
        el("article", { class: "incident-item incident-item--" + meta.key }, [
          el("div", { class: "incident-head" }, [
            el("h3", { class: "incident-title" }, inc.title),
            el("div", { class: "card-network-row" }, [
              buildSourcePill(inc.source),
              el("span", { class: "status-pill " + meta.pillClass }, [
                el("span", { class: "status-dot", "aria-hidden": "true" }),
                meta.label
              ])
            ])
          ]),
          el("p", { class: "incident-meta" }, metaParts.join(" \u00B7 ")),
          inc.summary ? el("p", { class: "incident-summary" }, inc.summary) : null,
          buildAiAnalysisCard(inc.aiAnalysis),
          inc.vendorUrl
            ? el("p", { class: "incident-meta" }, [
              el("a", {
                href: inc.vendorUrl,
                target: "_blank",
                rel: "noopener noreferrer"
              }, [
                "View official vendor notice",
                el("span", { class: "visually-hidden" }, " for " + inc.title)
              ])
            ])
            : null
        ])
      );
    }
  }

  function renderAll() {
    syncFilterControls();
    renderBannerAndKpis();
    renderServiceGrid();
    renderIncidents();
  }

  function openServiceDetails(slug) {
    var svc = state.services.find(function (s) { return s.slug === slug; });
    if (!svc || !refs.incidentDialog) {
      return;
    }
    var meta = deriveStatusMeta(svc.status);
    refs.incidentDialogTitle.textContent = svc.display_name + " — Status Details";
    clearNode(refs.incidentDialogBody);

    var probeTypeLabel = svc.probe_type
      ? (PROBE_TYPE_LABELS[svc.probe_type] || svc.probe_type)
      : "None (official link only)";
    var lastRespParts = [];
    if (svc.http_status !== null) {
      lastRespParts.push("HTTP " + svc.http_status);
    }
    if (svc.latency_ms !== null) {
      lastRespParts.push(svc.latency_ms + "ms");
    }

    var details = el("dl", { class: "detail-meta-list" }, [
      el("dt", null, "Current status"),
      el("dd", null, [
        el("span", { class: "status-pill " + meta.pillClass }, [
          el("span", { class: "status-dot", "aria-hidden": "true" }),
          meta.label
        ])
      ]),
      el("dt", null, "Category"),
      el("dd", null, svc.category),
      el("dt", null, "Canadian focus"),
      el("dd", null, svc.canadian_focus),
      el("dt", null, "Probe type"),
      el("dd", null, probeTypeLabel),
      el("dt", null, "Probed endpoint"),
      el("dd", null, svc.probe_endpoint
        ? el("span", null, [
            el("a", {
              href: svc.probe_endpoint,
              target: "_blank",
              rel: "noopener noreferrer",
              class: "net-mono"
            }, svc.probe_endpoint),
            svc.probe_docs_url
              ? el("span", null, [
                  " (",
                  el("a", {
                    href: svc.probe_docs_url,
                    target: "_blank",
                    rel: "noopener noreferrer"
                  }, "docs"),
                  ")"
                ])
              : null
          ])
        : "Not probed (official link only)"),
      el("dt", null, "Last response"),
      el("dd", null, lastRespParts.length > 0 ? lastRespParts.join(" \u00B7 ") : "—"),
      el("dt", null, "Region filters"),
      el("dd", null, svc.region_filters.length > 0 ? svc.region_filters.join(", ") : "Global / All regions"),
      el("dt", null, "Last checked"),
      el("dd", null, svc.adapter === "official_link_only" ? "Never probed (official link only)" : (formatTimestamp(svc.last_checked_at) || "—")),
      el("dt", null, "Last changed"),
      el("dd", null, formatTimestamp(svc.last_changed_at) || "—"),
      el("dt", null, "Official status page"),
      el("dd", null, el("a", {
        href: svc.official_status_url,
        target: "_blank",
        rel: "noopener noreferrer"
      }, svc.official_status_url))
    ]);

    refs.incidentDialogBody.appendChild(details);

    if (svc.status_detail) {
      refs.incidentDialogBody.appendChild(
        el("section", { class: "dialog-section" }, [
          el("h2", null, "Status Note"),
          el("p", null, svc.status_detail)
        ])
      );
    }

    var net = svc.network;
    var netRows = [];
    if (net.asns.length > 0) {
      netRows.push(el("dt", null, "ASNs & roles"));
      netRows.push(
        el("dd", null, el("ul", { class: "net-list", role: "list" }, net.asns.map(function (a) {
          return el("li", null, [
            el("span", { class: "net-chip" }, "AS" + a.asn),
            " " + (a.holder || "Unknown holder") + " (" + a.role + ")"
          ]);
        })))
      );
    }
    netRows.push(el("dt", null, "BGP monitor ready"));
    netRows.push(el("dd", null, net.bgp_monitor_ready ? "Yes (own ASN or official IP ranges)" : "Shared cloud edge only"));
    if (net.observed_prefixes.length > 0) {
      netRows.push(el("dt", null, "Observed prefixes"));
      netRows.push(
        el("dd", null, el("div", { class: "card-network-row" }, net.observed_prefixes.map(function (p) {
          return el("code", { class: "net-chip net-mono" }, p);
        })))
      );
    }
    if (net.ip_ranges_url || net.ip_ranges_docs_url) {
      var ipLinks = [];
      if (net.ip_ranges_url) {
        ipLinks.push(el("a", { href: net.ip_ranges_url, target: "_blank", rel: "noopener noreferrer" }, "Official IP ranges feed"));
      }
      if (net.ip_ranges_docs_url) {
        if (ipLinks.length > 0) {
          ipLinks.push(" \u00B7 ");
        }
        ipLinks.push(el("a", { href: net.ip_ranges_docs_url, target: "_blank", rel: "noopener noreferrer" }, "Network documentation"));
      }
      netRows.push(el("dt", null, "Published IP ranges"));
      netRows.push(el("dd", null, ipLinks));
    }
    if (net.authoritative_ns.length > 0) {
      netRows.push(el("dt", null, "Authoritative NS"));
      netRows.push(
        el("dd", null, el("div", { class: "card-network-row" }, net.authoritative_ns.map(function (ns) {
          return el("code", { class: "net-chip net-mono" }, ns);
        })))
      );
    }
    if (net.dns_cert_targets.length > 0) {
      netRows.push(el("dt", null, "DNS / TLS targets"));
      netRows.push(
        el("dd", null, el("div", { class: "card-network-row" }, net.dns_cert_targets.map(function (host) {
          return el("code", { class: "net-chip net-mono" }, host);
        })))
      );
    }
    refs.incidentDialogBody.appendChild(
      el("section", { class: "dialog-section" }, [
        el("h2", null, "Network, BGP & DNS Metadata"),
        el("dl", { class: "detail-meta-list" }, netRows)
      ])
    );

    var regionKeys = Object.keys(svc.region_summary || {});
    if (regionKeys.length > 0) {
      var regionRows = [];
      for (var r = 0; r < regionKeys.length; r += 1) {
        regionRows.push(el("dt", null, regionKeys[r]));
        regionRows.push(el("dd", null, String(svc.region_summary[regionKeys[r]])));
      }
      refs.incidentDialogBody.appendChild(
        el("section", { class: "dialog-section" }, [
          el("h2", null, "Regional Summary"),
          el("dl", { class: "detail-meta-list" }, regionRows)
        ])
      );
    }

    var incSection = el("section", { class: "dialog-section" }, [
      el("h2", null, "Active Incidents")
    ]);
    if (svc.active_incidents.length === 0) {
      incSection.appendChild(el("p", { class: "dialog-note" }, "No active incidents currently reported for this service."));
    } else {
      for (var i = 0; i < svc.active_incidents.length; i += 1) {
        var inc = svc.active_incidents[i];
        var incMeta = deriveStatusMeta(inc.impact);
        incSection.appendChild(
          el("article", { class: "incident-item incident-item--" + incMeta.key }, [
            el("div", { class: "incident-head" }, [
              el("h3", { class: "incident-title" }, inc.title),
              buildSourcePill(inc.source)
            ]),
            el("p", { class: "incident-meta" }, incMeta.label + " \u00B7 " + inc.status + (inc.caImpacted ? " \u00B7 Canada-impacted" : "")),
            inc.summary ? el("p", { class: "incident-summary" }, inc.summary) : null,
            buildAiAnalysisCard(inc.aiAnalysis),
            inc.vendorUrl
              ? el("p", { class: "incident-meta" }, el("a", {
                href: inc.vendorUrl,
                target: "_blank",
                rel: "noopener noreferrer"
              }, "Official vendor incident notice"))
              : null
          ])
        );
      }
    }
    refs.incidentDialogBody.appendChild(incSection);
    refs.incidentDialog.showModal();
  }

  function openEmbedDialog(preselectSlug) {
    if (!refs.embedDialog) {
      return;
    }
    if (preselectSlug && SLUG_RE.test(preselectSlug)) {
      state.selectedBadgeSlug = preselectSlug;
      if (refs.badgeSelect) {
        refs.badgeSelect.value = preselectSlug;
      }
      updateBadgePreview(preselectSlug);
    }
    refs.embedDialog.showModal();
  }

  function copyText(text, label) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      announce("Clipboard unavailable. Select and copy the " + label + " manually.");
      return;
    }
    navigator.clipboard.writeText(text).then(function () {
      announce("Copied " + label + " to clipboard.");
    }).catch(function () {
      announce("Could not copy " + label + ". Select and copy manually.");
    });
  }

  function clearPollTimer() {
    if (state.pollTimer !== null) {
      window.clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function scheduleNextPoll(delayMs) {
    clearPollTimer();
    if (document.hidden) {
      refs.pollStatus.textContent = "Auto-refresh paused while this tab is hidden.";
      return;
    }
    var wait = typeof delayMs === "number"
      ? delayMs
      : BASE_POLL_MS + Math.floor(Math.random() * (POLL_JITTER_MS + 1));
    refs.pollStatus.textContent = "Auto-refreshing every ~" + Math.round(wait / 1000) + "s (pauses when tab is hidden).";
    state.pollTimer = window.setTimeout(function () {
      fetchSnapshot(false);
    }, wait);
  }

  function loadFallbackCatalog() {
    return window.fetch(FALLBACK_CATALOG_URL, { method: "GET" })
      .then(function (res) {
        if (!res.ok) {
          throw new Error("Fallback catalog HTTP " + res.status);
        }
        return res.json();
      })
      .then(function (data) {
        applySnapshot(data, true);
      });
  }

  function fetchSnapshot(manual) {
    if (state.inFlight) {
      return;
    }
    state.inFlight = true;
    state.lastFetchAttemptMs = Date.now();
    if (manual) {
      refs.refreshBtn.disabled = true;
      refs.refreshBtn.textContent = "Refreshing\u2026";
    }

    window.fetch(state.dataUrl, { method: "GET" })
      .then(function (res) {
        if (!res.ok) {
          throw new Error("HTTP " + res.status);
        }
        return res.json();
      })
      .then(function (data) {
        state.consecutiveErrors = 0;
        applySnapshot(data, false);
        if (manual) {
          announce("Status snapshot refreshed.");
        }
        scheduleNextPoll();
      })
      .catch(function () {
        state.consecutiveErrors += 1;
        var backoff = computeNextBackoffMs(state.consecutiveErrors);
        var recover = state.services.length === 0 ? loadFallbackCatalog() : Promise.resolve();
        recover.then(function () {
          if (state.services.length > 0 && !state.fallbackActive) {
            refs.staleBanner.hidden = false;
            refs.staleBannerText.textContent = "Unable to refresh live snapshot — displaying previously loaded data.";
          }
          if (manual) {
            announce("Live status endpoint unreachable. Showing available official vendor links.");
          }
        }).catch(function () {
          refs.staleBanner.hidden = false;
          refs.staleBannerText.textContent = "Live status snapshot and fallback catalog are currently unreachable.";
        }).finally(function () {
          scheduleNextPoll(backoff);
        });
      })
      .finally(function () {
        state.inFlight = false;
        if (manual) {
          refs.refreshBtn.disabled = false;
          refs.refreshBtn.textContent = "Refresh";
        }
      });
  }

  function bindEvents() {
    for (var t = 0; t < refs.themeBtns.length; t += 1) {
      refs.themeBtns[t].addEventListener("click", function (event) {
        var choice = event.currentTarget.getAttribute("data-theme-choice");
        saveStoredTheme(choice);
        applyTheme(choice, true);
      });
    }

    if (typeof window.matchMedia === "function") {
      var mql = window.matchMedia("(prefers-color-scheme: dark)");
      if (typeof mql.addEventListener === "function") {
        mql.addEventListener("change", function () {
          if (state.theme === "system") {
            applyTheme("system", false);
          }
        });
      }
    }

    for (var c = 0; c < refs.catBtns.length; c += 1) {
      refs.catBtns[c].addEventListener("click", function (event) {
        state.filters.category = event.currentTarget.getAttribute("data-category") || "all";
        updateHashFromFilters();
        renderAll();
      });
    }

    refs.statusSelect.addEventListener("change", function () {
      state.filters.status = refs.statusSelect.value || "all";
      updateHashFromFilters();
      renderAll();
    });

    refs.caOnlyCheck.addEventListener("change", function () {
      state.filters.caOnly = refs.caOnlyCheck.checked;
      updateHashFromFilters();
      renderAll();
    });

    var searchTimer = null;
    refs.searchInput.addEventListener("input", function () {
      state.filters.query = refs.searchInput.value;
      updateHashFromFilters();
      if (searchTimer !== null) {
        window.clearTimeout(searchTimer);
      }
      searchTimer = window.setTimeout(function () {
        renderServiceGrid();
        renderIncidents();
        syncFilterControls();
      }, 120);
    });

    refs.clearFiltersBtn.addEventListener("click", function () {
      state.filters = { category: "all", status: "all", caOnly: false, query: "" };
      updateHashFromFilters();
      renderAll();
      announce("Filters reset. Showing all " + state.services.length + " services.");
    });

    for (var bf = 0; bf < refs.breachFilterBtns.length; bf += 1) {
      refs.breachFilterBtns[bf].addEventListener("click", function (event) {
        var choice = event.currentTarget.getAttribute("data-breach-filter") || "all";
        state.breachFilter = choice;
        for (var j = 0; j < refs.breachFilterBtns.length; j += 1) {
          refs.breachFilterBtns[j].setAttribute(
            "aria-pressed",
            refs.breachFilterBtns[j].getAttribute("data-breach-filter") === choice ? "true" : "false"
          );
        }
        renderBreaches();
      });
    }

    refs.refreshBtn.addEventListener("click", function () {
      fetchSnapshot(true);
      fetchBreaches();
    });

    refs.openEmbedBtn.addEventListener("click", function () {
      openEmbedDialog(state.selectedBadgeSlug);
    });

    refs.serviceGrid.addEventListener("click", function (event) {
      var target = event.target;
      if (!(target instanceof Element)) {
        return;
      }
      var detailsBtn = target.closest("[data-details-slug]");
      if (detailsBtn) {
        openServiceDetails(detailsBtn.getAttribute("data-details-slug"));
        return;
      }
      var badgeBtn = target.closest("[data-badge-slug]");
      if (badgeBtn) {
        openEmbedDialog(badgeBtn.getAttribute("data-badge-slug"));
      }
    });

    refs.badgeSelect.addEventListener("change", function () {
      updateBadgePreview(refs.badgeSelect.value);
    });

    refs.copyMdBtn.addEventListener("click", function () {
      copyText(refs.badgeMdCode.textContent || "", "Markdown badge snippet");
    });

    refs.copyHtmlBtn.addEventListener("click", function () {
      copyText(refs.badgeHtmlCode.textContent || "", "HTML badge snippet");
    });

    var copyBtns = document.querySelectorAll(".copy-btn[data-copy-value]");
    for (var i = 0; i < copyBtns.length; i += 1) {
      copyBtns[i].addEventListener("click", function (event) {
        var btn = event.currentTarget;
        copyText(
          btn.getAttribute("data-copy-value") || "",
          btn.getAttribute("data-copy-label") || "endpoint URL"
        );
      });
    }

    window.addEventListener("hashchange", function () {
      state.filters = parseFilterHash(window.location.hash);
      renderAll();
    });

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        clearPollTimer();
        refs.pollStatus.textContent = "Auto-refresh paused while this tab is hidden.";
      } else {
        var ageSinceFetch = Date.now() - state.lastFetchAttemptMs;
        var staleInfo = computeStale(state.generatedAt, Date.now());
        if (ageSinceFetch >= BASE_POLL_MS || staleInfo.stale || state.fallbackActive) {
          fetchSnapshot(false);
        } else {
          scheduleNextPoll(BASE_POLL_MS - ageSinceFetch);
        }
      }
    });
  }

  function init() {
    refs.themeBtns = document.querySelectorAll(".theme-btn[data-theme-choice]");
    refs.catBtns = document.querySelectorAll(".cat-btn[data-category]");
    refs.globalBanner = getEl("global-banner");
    refs.globalBannerGlyph = getEl("global-banner-glyph");
    refs.globalBannerTitle = getEl("global-banner-title");
    refs.globalBannerDetail = getEl("global-banner-detail");
    refs.staleBanner = getEl("stale-banner");
    refs.staleBannerText = getEl("stale-banner-text");
    refs.kpiOp = getEl("kpi-operational");
    refs.kpiImpacted = getEl("kpi-impacted");
    refs.kpiMaint = getEl("kpi-maintenance");
    refs.kpiLinkOnly = getEl("kpi-link-only");
    refs.kpiCaIncidents = getEl("kpi-ca-incidents");
    refs.statusSelect = getEl("status-filter");
    refs.caOnlyCheck = getEl("ca-only-filter");
    refs.searchInput = getEl("search-filter");
    refs.refreshBtn = getEl("refresh-btn");
    refs.clearFiltersBtn = getEl("clear-filters-btn");
    refs.resultsCount = getEl("results-count");
    refs.serviceGrid = getEl("service-grid");
    refs.incidentsList = getEl("incidents-list");
    refs.breachesList = getEl("breaches-list");
    refs.breachFilterBtns = document.querySelectorAll(".breach-filter-btn[data-breach-filter]");
    refs.lastUpdated = getEl("last-updated");
    refs.pollStatus = getEl("poll-status");
    refs.announcer = getEl("announcer");
    refs.openEmbedBtn = getEl("open-embed-btn");
    refs.incidentDialog = getEl("incident-dialog");
    refs.incidentDialogTitle = getEl("incident-dialog-title");
    refs.incidentDialogBody = getEl("incident-dialog-body");
    refs.embedDialog = getEl("embed-dialog");
    refs.badgeSelect = getEl("badge-service-select");
    refs.badgePreviewImg = getEl("badge-preview-img");
    refs.badgeMdCode = getEl("badge-markdown-code");
    refs.badgeHtmlCode = getEl("badge-html-code");
    refs.copyMdBtn = getEl("copy-md-btn");
    refs.copyHtmlBtn = getEl("copy-html-btn");

    applyTheme(readStoredTheme(), false);
    setupDialogs();
    bindEvents();
    syncFilterControls();
    renderBreaches();
    fetchSnapshot(false);
    fetchBreaches();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
