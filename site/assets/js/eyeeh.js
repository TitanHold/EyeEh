(function () {
  "use strict";

  var DATA_ORIGIN = "https://data.eyeeh.ca";
  var DEFAULT_DATA_URL = DATA_ORIGIN + "/v1/status.json";
  var HISTORY_90D_URL = DATA_ORIGIN + "/v1/history-90d.json";
  var INCIDENTS_ARCHIVE_URL = DATA_ORIGIN + "/v1/incidents.json";
  var NETWORK_CA_URL = DATA_ORIGIN + "/v1/network-ca.json";
  var FALLBACK_CATALOG_URL = "/assets/data/catalog-fallback.json";
  var PUBLIC_SITE_URL = "https://eyeeh.ca/";
  var STALE_THRESHOLD_MS = 15 * 60 * 1000;
  var BASE_POLL_MS = 120 * 1000;
  var POLL_JITTER_MS = 30 * 1000;
  var AGE_TICK_MS = 60 * 1000;
  var COPY_FEEDBACK_MS = 1800;
  var ERROR_BACKOFF_MS = [30000, 60000, 120000, 300000];
  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var PINS_STORAGE_KEY = "eyeeh-pins";

  var DEFAULT_TABLE_SLUGS = [
    "cloudflare",
    "microsoft-365",
    "google-workspace",
    "aws",
    "shopify",
    "square",
    "moneris",
    "interac",
    "rogers",
    "bell",
    "telus"
  ];

  var CATEGORY_ORDER = [
    "Productivity, Cloud & Identity",
    "Network, Storage & Physical Security",
    "Canadian POS, Payments & E-Commerce",
    "Canadian Accounting, Payroll & HR",
    "Canadian Telecom & ISP Backbones",
    "Canadian Shipping, Logistics & Gov Portals"
  ];

  var CATEGORY_FR = {
    "Productivity, Cloud & Identity": "Productivité, infonuagique et identité",
    "Network, Storage & Physical Security": "Réseau, stockage et sécurité physique",
    "Canadian POS, Payments & E-Commerce": "PDV, paiements et commerce électronique (Canada)",
    "Canadian Accounting, Payroll & HR": "Comptabilité, paie et RH (Canada)",
    "Canadian Telecom & ISP Backbones": "Télécoms et dorsales FAI (Canada)",
    "Canadian Shipping, Logistics & Gov Portals": "Expédition, logistique et portails gouv. (Canada)"
  };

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

  var STATUS_LABELS_FR = {
    operational: "Opérationnel",
    degraded: "Dégradé",
    partial_outage: "Panne partielle",
    major_outage: "Panne majeure",
    maintenance: "Maintenance",
    unknown: "Inconnu",
    link_only: "Voir fournisseur",
    no_data: "Aucune donnée"
  };

  var PROBE_SCOPE_NOTES = {
    interac: {
      card: true,
      en: "Checks Interac Hub OIDC discovery, not Interac e-Transfer/Debit clearing.",
      fr: "Vérifie la découverte OIDC Interac Hub, pas la compensation Virement/Débit."
    },
    github: {
      card: true,
      en: "Checks Actions OIDC discovery, not Git/web availability.",
      fr: "Vérifie la découverte OIDC Actions, pas la disponibilité Git/web."
    },
    "1password": {
      card: true,
      en: "Checks 1password.ca Canadian region gateway.",
      fr: "Vérifie la passerelle régionale canadienne 1password.ca."
    },
    rogers: {
      card: true,
      en: "Queries RIPE NCC RIPEstat BGP telemetry for AS812 (third-party telemetry).",
      fr: "Interroge la télémétrie BGP RIPEstat (RIPE NCC) pour AS812 (télémétrie tierce)."
    },
    cra: {
      card: true,
      en: "Checks CRA login portal gateway; GC response latency may vary.",
      fr: "Vérifie la passerelle de connexion ARC; la latence du GC peut varier."
    },
    "microsoft-365": {
      card: false,
      en: "Checks Entra ID OIDC discovery, not Exchange/Teams content planes.",
      fr: "Vérifie la découverte OIDC Entra ID, pas les plans de contenu Exchange/Teams."
    },
    "google-workspace": {
      card: false,
      en: "Checks Google OIDC discovery, not individual Gmail/Drive apps.",
      fr: "Vérifie la découverte OIDC Google, pas les applications Gmail/Drive."
    },
    aws: {
      card: false,
      en: "Checks DynamoDB ca-central-1 (Montreal) and ca-west-1 (Calgary) API endpoints.",
      fr: "Vérifie les points d'API DynamoDB ca-central-1 (Montréal) et ca-west-1 (Calgary)."
    },
    cloudflare: {
      card: false,
      en: "Checks Cloudflare API v4 IP list endpoint, not individual customer zones.",
      fr: "Vérifie l'API IPv4 Cloudflare, pas les zones clientes individuelles."
    },
    shopify: {
      card: false,
      en: "Checks Shopify Accounts OIDC discovery, not storefront checkout.",
      fr: "Vérifie la découverte OIDC Shopify Accounts, pas le paiement en boutique."
    },
    square: {
      card: false,
      en: "Checks Square Connect OIDC discovery, not in-person terminal clearing.",
      fr: "Vérifie la découverte OIDC Square Connect, pas le traitement des terminaux."
    },
    moneris: {
      card: false,
      en: "Checks Moneris gateway endpoint, not card-network authorization.",
      fr: "Vérifie la passerelle Moneris, pas l'autorisation des réseaux de cartes."
    },
    "intuit-quickbooks": {
      card: false,
      en: "Checks Intuit OIDC discovery, not QuickBooks Online ledger UI.",
      fr: "Vérifie la découverte OIDC Intuit, pas l'interface QuickBooks Online."
    },
    xero: {
      card: false,
      en: "Checks Xero Identity OIDC discovery, not accounting app UI.",
      fr: "Vérifie la découverte OIDC Xero Identity, pas l'interface comptable."
    },
    dayforce: {
      card: false,
      en: "Checks Dayforce Identity OIDC discovery, not payroll execution.",
      fr: "Vérifie la découverte OIDC Dayforce, pas l'exécution de la paie."
    },
    bell: {
      card: false,
      en: "Checks Bell OIDC discovery, not residential/business broadband routing.",
      fr: "Vérifie la découverte OIDC Bell, pas le routage large bande."
    },
    telus: {
      card: false,
      en: "Checks Telus OIDC discovery, not residential/business broadband routing.",
      fr: "Vérifie la découverte OIDC Telus, pas le routage large bande."
    },
    "canada-post": {
      card: false,
      en: "Checks Canada Post shipping API gateway, not parcel transit.",
      fr: "Vérifie la passerelle API Postes Canada, pas l'acheminement des colis."
    },
    purolator: {
      card: false,
      en: "Checks Purolator API gateway, not parcel transit.",
      fr: "Vérifie la passerelle API Purolator, pas l'acheminement des colis."
    },
    synology: {
      card: false,
      en: "Checks Synology QuickConnect global relay ping.",
      fr: "Vérifie la réponse du relais mondial Synology QuickConnect."
    },
    ring: {
      card: false,
      en: "Checks Ring OAuth token gateway, not camera video streams.",
      fr: "Vérifie la passerelle OAuth Ring, pas les flux vidéo."
    },
    ubiquiti: {
      card: false,
      en: "Checks UniFi Cloud API gateway, not local controller LAN access.",
      fr: "Vérifie la passerelle API UniFi Cloud, pas l'accès LAN local."
    },
    "cisco-meraki": {
      card: false,
      en: "Checks Meraki Canada API gateway (api.meraki.ca).",
      fr: "Vérifie la passerelle API Meraki Canada (api.meraki.ca)."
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

  function formatAgeLocalized(ms, lang) {
    if (lang !== "fr") {
      return formatAge(ms);
    }
    if (typeof ms !== "number" || !Number.isFinite(ms)) {
      return "inconnu";
    }
    var safeMs = ms < 0 ? 0 : ms;
    var totalMinutes = Math.floor(safeMs / 60000);
    if (totalMinutes < 1) {
      return "à l'instant";
    }
    if (totalMinutes < 60) {
      return "il y a " + totalMinutes + " min";
    }
    var hours = Math.floor(totalMinutes / 60);
    var remMinutes = totalMinutes % 60;
    if (hours < 24) {
      return remMinutes > 0 ? "il y a " + hours + " h " + remMinutes + " min" : "il y a " + hours + " h";
    }
    var days = Math.floor(hours / 24);
    return "il y a " + days + " j";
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

  function parsePinsHash(hash) {
    if (typeof hash !== "string" || !hash || hash === "#") {
      return [];
    }
    var raw = hash.charAt(0) === "#" ? hash.slice(1) : hash;
    var params;
    try {
      params = new URLSearchParams(raw);
    } catch (_err) {
      return [];
    }
    var val = params.get("pin");
    if (!val) {
      return [];
    }
    var parts = val.split(",");
    var out = [];
    var seen = {};
    for (var i = 0; i < parts.length; i += 1) {
      var slug = parts[i].trim().toLowerCase();
      if (slug && SLUG_RE.test(slug) && !seen[slug]) {
        seen[slug] = true;
        out.push(slug);
      }
      if (out.length >= 33) {
        break;
      }
    }
    return out;
  }

  function buildPinsHash(slugs) {
    if (!Array.isArray(slugs) || slugs.length === 0) {
      return "";
    }
    var valid = [];
    var seen = {};
    for (var i = 0; i < slugs.length; i += 1) {
      var s = typeof slugs[i] === "string" ? slugs[i].trim().toLowerCase() : "";
      if (s && SLUG_RE.test(s) && !seen[s]) {
        seen[s] = true;
        valid.push(s);
      }
    }
    return valid.length > 0 ? "#pin=" + valid.join(",") : "";
  }

  function parseServiceHash(hash) {
    if (typeof hash !== "string" || !hash || hash === "#") {
      return null;
    }
    var raw = hash.charAt(0) === "#" ? hash.slice(1) : hash;
    var params;
    try {
      params = new URLSearchParams(raw);
    } catch (_err) {
      return null;
    }
    var slug = params.get("service");
    if (slug && SLUG_RE.test(slug)) {
      return slug;
    }
    return null;
  }

  function classifyLatency(latencyMs) {
    if (typeof latencyMs !== "number" || !Number.isFinite(latencyMs) || latencyMs < 0) {
      return null;
    }
    if (latencyMs < 300) {
      return { key: "fast", labelEn: "Fast", labelFr: "Rapide", cls: "latency-chip--fast" };
    }
    if (latencyMs <= 800) {
      return { key: "elevated", labelEn: "Elevated", labelFr: "Élevée", cls: "latency-chip--elevated" };
    }
    return { key: "slow", labelEn: "Slow", labelFr: "Lente", cls: "latency-chip--slow" };
  }

  function splitBilingualText(text) {
    if (typeof text !== "string") {
      return { isBilingual: false, text: "" };
    }
    var idx = text.indexOf(" // ");
    if (idx === -1) {
      return { isBilingual: false, text: text };
    }
    var first = text.slice(0, idx).trim();
    var second = text.slice(idx + 4).trim();
    if (!first || !second) {
      return { isBilingual: false, text: text };
    }
    return { isBilingual: true, en: first, fr: second };
  }

  function escapeAttr(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/"/g, "&quot;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function sanitizeMdCell(text) {
    return String(text || "")
      .replace(/\\/g, "\\\\")
      .replace(/\|/g, "\\|")
      .replace(/\r?\n/g, " ")
      .trim();
  }

  function buildBadgeSnippets(slug, displayName) {
    var safeSlug = typeof slug === "string" && SLUG_RE.test(slug) ? slug : "cloudflare";
    var badgeUrl = DATA_ORIGIN + "/badges/" + safeSlug + ".svg";
    var label = typeof displayName === "string" && displayName.trim() ? displayName.trim() : safeSlug;
    var altText = label + " status";
    var mdAlt = altText.replace(/([\\\[\]])/g, "\\$1");
    return {
      slug: safeSlug,
      badgeUrl: badgeUrl,
      markdown: "[![" + mdAlt + "](" + badgeUrl + ")](" + PUBLIC_SITE_URL + ")",
      html: '<a href="' + PUBLIC_SITE_URL + '"><img src="' + badgeUrl + '" alt="' + escapeAttr(altText) + '"></a>'
    };
  }

  function buildTableSnippets(services, lang) {
    var list = Array.isArray(services) ? services : [];
    var svcHdr = lang === "fr" ? "Service" : "Service";
    var statusHdr = lang === "fr" ? "Statut" : "Status";
    var mdLines = [
      "| " + svcHdr + " | " + statusHdr + " |",
      "| --- | --- |"
    ];
    var htmlRows = [];
    for (var i = 0; i < list.length; i += 1) {
      var svc = list[i];
      var safeSlug = typeof svc.slug === "string" && SLUG_RE.test(svc.slug) ? svc.slug : "cloudflare";
      var badgeUrl = DATA_ORIGIN + "/badges/" + safeSlug + ".svg";
      var name = typeof svc.display_name === "string" && svc.display_name.trim() ? svc.display_name.trim() : safeSlug;
      var altText = name + (lang === "fr" ? " statut" : " status");
      mdLines.push(
        "| " + sanitizeMdCell(name) + " | [![" + sanitizeMdCell(altText) + "](" + badgeUrl + ")](" + PUBLIC_SITE_URL + "#service=" + safeSlug + ") |"
      );
      htmlRows.push(
        '    <tr><td>' + escapeAttr(name) + '</td><td><a href="' + PUBLIC_SITE_URL + '#service=' + safeSlug + '"><img src="' + badgeUrl + '" alt="' + escapeAttr(altText) + '"></a></td></tr>'
      );
    }
    var html = '<table>\n  <thead><tr><th>' + escapeAttr(svcHdr) + '</th><th>' + escapeAttr(statusHdr) + '</th></tr></thead>\n  <tbody>\n' + htmlRows.join("\n") + '\n  </tbody>\n</table>';
    return {
      markdown: mdLines.join("\n"),
      html: html
    };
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
    parsePinsHash: parsePinsHash,
    buildPinsHash: buildPinsHash,
    parseServiceHash: parseServiceHash,
    classifyLatency: classifyLatency,
    splitBilingualText: splitBilingualText,
    buildBadgeSnippets: buildBadgeSnippets,
    buildTableSnippets: buildTableSnippets,
    normalizeBarStatus: normalizeBarStatus,
    normalizeIncident: normalizeIncident,
    deriveCaIncidentCount: deriveCaIncidentCount
  };

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  /* ------------------------------------------------------------------------
   * Browser Dashboard Controller
   * ---------------------------------------------------------------------- */

  var state = {
    services: [],
    incidents: [],
    incidentsArchive: null,
    incidentsArchiveLoading: false,
    incidentsArchiveError: false,
    history90d: null,
    history90dLoading: false,
    history90dError: false,
    generatedAt: null,
    globalStatus: "unknown",
    caImpactedCount: 0,
    fallbackActive: false,
    dataUrl: resolveDataUrl(window.location.search, window.location.origin),
    filters: parseFilterHash(window.location.hash),
    statusGroup: null,
    advisoryOnly: false,
    pinned: [],
    viewMode: "cards",
    historyRange: "24h",
    incScope: "active",
    sortCol: "category",
    sortDir: "asc",
    lang: "en",
    theme: "system",
    pollTimer: null,
    ageTimer: null,
    consecutiveErrors: 0,
    lastFetchAttemptMs: 0,
    inFlight: false,
    lastBannerSignature: "",
    networkPulseData: null,
    selectedBadgeSlug: "cloudflare",
    openDetailSlug: null,
    pendingServiceSlug: parseServiceHash(window.location.hash)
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

  function isFr() {
    return state.lang === "fr";
  }

  function t(en, fr) {
    return state.lang === "fr" ? fr : en;
  }

  function statusLabel(key) {
    if (isFr() && Object.prototype.hasOwnProperty.call(STATUS_LABELS_FR, key)) {
      return STATUS_LABELS_FR[key];
    }
    if (key === "no_data") {
      return "No data";
    }
    return deriveStatusMeta(key).label;
  }

  function categoryLabel(cat) {
    if (isFr() && Object.prototype.hasOwnProperty.call(CATEGORY_FR, cat)) {
      return CATEGORY_FR[cat];
    }
    return cat;
  }

  function extHintNode() {
    return el("span", { class: "visually-hidden" }, t(" (opens in new tab)", " (s'ouvre dans un nouvel onglet)"));
  }

  function renderBilingualChildren(text) {
    var parsed = splitBilingualText(text);
    if (!parsed.isBilingual) {
      return text;
    }
    return [
      el("span", { lang: "en" }, parsed.en),
      " / ",
      el("span", { lang: "fr" }, parsed.fr)
    ];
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
      return new Intl.DateTimeFormat(isFr() ? "fr-CA" : "en-CA", {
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

  function formatUtcShort(isoOrDay, isDaily) {
    if (!isoOrDay) {
      return isDaily ? t("Day", "Jour") : t("Hour", "Heure");
    }
    if (isDaily) {
      return String(isoOrDay) + " UTC";
    }
    var ms = Date.parse(String(isoOrDay));
    if (!Number.isFinite(ms)) {
      return String(isoOrDay);
    }
    try {
      return new Intl.DateTimeFormat(isFr() ? "fr-CA" : "en-CA", {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
        timeZone: "UTC"
      }).format(new Date(ms)) + " UTC";
    } catch (_err) {
      return String(isoOrDay).slice(0, 16).replace("T", " ") + " UTC";
    }
  }

  function readStorage(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_err) {
      return null;
    }
  }

  function writeStorage(key, val) {
    try {
      if (val === null || val === undefined || val === "") {
        window.localStorage.removeItem(key);
      } else {
        window.localStorage.setItem(key, val);
      }
    } catch (_err) {
      /* Storage may be restricted in private mode */
    }
  }

  function readStoredTheme() {
    var val = readStorage(THEME_STORAGE_KEY);
    return val === "light" || val === "dark" ? val : "system";
  }

  function readStoredLang() {
    var val = readStorage(LANG_STORAGE_KEY);
    return val === "fr" ? "fr" : "en";
  }

  function readStoredPins() {
    var raw = readStorage(PINS_STORAGE_KEY);
    if (!raw) {
      return [];
    }
    try {
      var parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.filter(function (s) { return typeof s === "string" && SLUG_RE.test(s); });
      }
    } catch (_err) {
      /* Ignore corrupt value */
    }
    return [];
  }

  function saveStoredPins() {
    if (state.pinned.length === 0) {
      writeStorage(PINS_STORAGE_KEY, null);
    } else {
      writeStorage(PINS_STORAGE_KEY, JSON.stringify(state.pinned));
    }
  }

  function isPinned(slug) {
    return state.pinned.indexOf(slug) !== -1;
  }

  function togglePin(slug) {
    if (!slug || !SLUG_RE.test(slug)) {
      return;
    }
    var idx = state.pinned.indexOf(slug);
    var svc = state.services.find(function (s) { return s.slug === slug; });
    var name = svc ? svc.display_name : slug;
    if (idx === -1) {
      state.pinned.push(slug);
      announce(t("Pinned " + name + " to watchlist.", name + " épinglé à la liste de suivi."));
    } else {
      state.pinned.splice(idx, 1);
      announce(t("Removed " + name + " from watchlist.", name + " retiré de la liste de suivi."));
    }
    saveStoredPins();
    updateTableSnippets();
    renderPinnedSection();
    renderServiceGrid();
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
      announce(t("Color theme set to " + state.theme + ".", "Thème réglé sur " + state.theme + "."));
    }
  }

  function applyStaticTranslations() {
    document.documentElement.lang = isFr() ? "fr-CA" : "en";
    for (var i = 0; i < refs.langBtns.length; i += 1) {
      var btn = refs.langBtns[i];
      btn.setAttribute("aria-pressed", btn.getAttribute("data-lang-choice") === state.lang ? "true" : "false");
    }
    var setText = function (id, en, fr) {
      var node = getEl(id);
      if (node) {
        node.textContent = t(en, fr);
      }
    };
    setText("skip-link", "Skip to main content", "Aller au contenu principal");
    setText("site-tagline", "Canadian Business Service Status", "État des services aux entreprises canadiennes");
    setText("nav-status", "Service Status", "État des services");
    setText("nav-network", "Network Health", "Santé réseau");
    setText("nav-breaches", "Breaches & Advisories", "Fuites et avis");
    setText("network-pulse-title", "Canadian Network & BGP Pulse:", "Pouls réseau et BGP du Canada :");
    setText("network-pulse-link", "Explore Network Health \u2192", "Explorer la santé réseau \u2192");
    renderNetworkPulse();
    setText("open-embed-btn", "Feeds & Badges", "Flux et badges");
    setText("page-title", "Service Status", "État des services");
    setText("advisory-jump-link", "Jump to advisories", "Voir les avis");
    setText("kpi-heading", "Service Status Summary", "Résumé de l'état des services");
    setText("kpi-label-operational", "Operational", "Opérationnel");
    setText("kpi-label-impacted", "Degraded / Outage", "Dégradé / Panne");
    setText("kpi-label-maintenance", "Maintenance", "Maintenance");
    setText("kpi-label-advisories", "Vendor Advisories", "Avis fournisseurs");
    setText("kpi-label-ca-incidents", "Active CA Incidents", "Incidents CA actifs");
    setText("filter-heading", "Filter Services", "Filtrer les services");
    setText("status-filter-label", "Status", "Statut");
    setText("ca-only-label", "Canada-impacted only", "Impact Canada seulement");
    setText("search-label-text", "Search", "Recherche");
    setText("view-toggle-label", "View", "Affichage");
    setText("range-toggle-label", "History", "Historique");
    setText("refresh-btn", "Refresh", "Actualiser");
    setText("clear-filters-btn", "Reset filters", "Réinitialiser les filtres");
    setText("pinned-heading", "Pinned Watchlist", "Liste de suivi épinglée");
    setText("copy-pins-link-btn", "Copy watchlist link", "Copier le lien de suivi");
    setText("clear-pins-btn", "Clear pinned", "Tout détacher");
    setText("services-heading", "Monitored Services", "Services surveillés");
    setText(
      "services-note",
      "Direct platform/API/OIDC probes (never marketing homepages or externally hosted status pages) plus RIPEstat BGP route telemetry for Rogers AS812. Ticks run oldest to newest (UTC).",
      "Sondes directes plateforme/API/OIDC (jamais de pages d'accueil marketing ni de pages d'état tierces) et télémétrie BGP RIPEstat pour Rogers AS812. Barres de la plus ancienne à la plus récente (UTC)."
    );
    setText("legend-operational", "Operational", "Opérationnel");
    setText("legend-degraded", "Degraded", "Dégradé");
    setText("legend-partial", "Partial Outage", "Panne partielle");
    setText("legend-major", "Major Outage", "Panne majeure");
    setText("legend-maintenance", "Maintenance", "Maintenance");
    setText("legend-unknown", "Unknown", "Inconnu");
    setText("legend-no-data", "No data", "Aucune donnée");
    setText("incidents-heading", "Active & Recent Incidents & Advisories", "Incidents et avis actifs et récents");
    setText("inc-active-btn", "Active only", "Actifs seulement");
    setText("inc-all-btn", "All recent (90d)", "Récents (90 j)");
    setText("incidents-breaches-link", "Canadian Breaches & Cyber Advisories \u2192", "Fuites et cyberavis canadiens \u2192");
    setText("incident-dialog-close", "Close", "Fermer");
    setText("embed-dialog-title", "Feeds, JSON Endpoints & Badges", "Flux, points JSON et badges");
    setText("embed-dialog-close", "Close", "Fermer");
    setText("feeds-subheading", "RSS 2.0, Atom & Public JSON Endpoints", "Flux RSS 2.0, Atom et points JSON publics");
    setText("badges-subheading", "SVG Status Badge Snippet", "Extrait de badge SVG");
    setText("badge-service-label", "Service", "Service");
    setText("copy-md-btn", "Copy Markdown", "Copier Markdown");
    setText("copy-html-btn", "Copy HTML", "Copier HTML");
    setText("table-snippet-subheading", "Multi-Service Status Table Snippet", "Tableau multi-services intégré");
    setText(
      "table-snippet-note",
      "Embeds your pinned watchlist services (or key Canadian business services when none are pinned).",
      "Intègre vos services épinglés (ou les principaux services canadiens si aucun n'est épinglé)."
    );
    setText("copy-table-md-btn", "Copy Markdown", "Copier Markdown");
    setText("copy-table-html-btn", "Copy HTML", "Copier HTML");
    setText("last-updated-label", "Last updated:", "Dernière mise à jour :");
    setText("footer-network-link", "Network Health", "Santé réseau");
    setText("footer-breaches-link", "Breaches & Advisories", "Fuites et avis");

    if (refs.searchInput) {
      refs.searchInput.setAttribute(
        "placeholder",
        t("Filter by service, region, ASN (e.g. AS812), or host", "Filtrer par service, région, ASN (ex. AS812) ou hôte")
      );
    }

    var themeLabels = {
      system: ["System", "Système"],
      light: ["Light", "Clair"],
      dark: ["Dark", "Sombre"]
    };
    for (var tb = 0; tb < refs.themeBtns.length; tb += 1) {
      var tk = refs.themeBtns[tb].getAttribute("data-theme-choice");
      if (themeLabels[tk]) {
        refs.themeBtns[tb].textContent = t(themeLabels[tk][0], themeLabels[tk][1]);
      }
    }
    var viewLabels = {
      cards: ["Cards", "Cartes"],
      table: ["Table", "Tableau"]
    };
    for (var vb = 0; vb < refs.viewBtns.length; vb += 1) {
      var vk = refs.viewBtns[vb].getAttribute("data-view-choice");
      if (viewLabels[vk]) {
        refs.viewBtns[vb].textContent = t(viewLabels[vk][0], viewLabels[vk][1]);
      }
    }
    var rangeLabels = {
      "24h": ["24h", "24 h"],
      "90d": ["90d", "90 j"]
    };
    for (var rb = 0; rb < refs.rangeBtns.length; rb += 1) {
      var rk = refs.rangeBtns[rb].getAttribute("data-range-choice");
      if (rangeLabels[rk]) {
        refs.rangeBtns[rb].textContent = t(rangeLabels[rk][0], rangeLabels[rk][1]);
      }
    }

    for (var cb = 0; cb < refs.catBtns.length; cb += 1) {
      var catKey = refs.catBtns[cb].getAttribute("data-category");
      if (catKey === "all") {
        refs.catBtns[cb].textContent = state.services.length > 0
          ? t("All (", "Tous (") + state.services.length + ")"
          : t("All", "Tous");
      } else {
        refs.catBtns[cb].textContent = categoryLabel(catKey);
      }
    }

    if (refs.statusSelect) {
      var opts = refs.statusSelect.options;
      for (var o = 0; o < opts.length; o += 1) {
        var ov = opts[o].value;
        opts[o].textContent = ov === "all" ? t("All statuses", "Tous les statuts") : statusLabel(ov);
      }
    }

    var footerNonAff = getEl("footer-non-affiliation");
    if (footerNonAff) {
      clearNode(footerNonAff);
      footerNonAff.appendChild(el("strong", null, t("Non-affiliation:", "Non-affiliation :")));
      footerNonAff.appendChild(document.createTextNode(t(
        " EyeEh is an independent status aggregator operated by TitanHold and is not affiliated with, endorsed by, or sponsored by any monitored vendor. Trademarks belong to their respective owners. EyeEh actively monitors 33 Canadian business services: 32 direct platform/API/OIDC probes (never externally hosted status pages or marketing homepages) plus 1 RIPE NCC RIPEstat BGP route-telemetry monitor for Rogers AS812 (AS6327 and AS3602 tracked in network metadata). Official vendor status links are provided on every card.",
        " EyeEh est un agrégateur d'état indépendant exploité par TitanHold et n'est affilié à aucun fournisseur surveillé. Les marques appartiennent à leurs propriétaires respectifs. EyeEh surveille activement 33 services canadiens : 32 sondes directes plateforme/API/OIDC (jamais de pages d'état tierces ni de sites marketing) et 1 moniteur BGP RIPEstat (RIPE NCC) pour Rogers AS812 (AS6327 et AS3602 suivis dans les métadonnées réseau). Les liens officiels figurent sur chaque carte."
      )));
    }
    var footerPrivacy = getEl("footer-privacy");
    if (footerPrivacy) {
      clearNode(footerPrivacy);
      footerPrivacy.appendChild(el("strong", null, t("Privacy:", "Confidentialité :")));
      footerPrivacy.appendChild(document.createTextNode(t(
        " This dashboard uses cookieless Cloudflare Web Analytics. No tracking cookies or personal data are collected.",
        " Ce tableau de bord utilise Cloudflare Web Analytics sans témoins. Aucun témoin de suivi ni donnée personnelle n'est recueilli."
      )));
    }

    updateTableSnippets();
    if (refs.copyBtns) {
      for (var cpy = 0; cpy < refs.copyBtns.length; cpy += 1) {
        if (!refs.copyBtns[cpy].classList.contains("is-copied")) {
          refs.copyBtns[cpy].textContent = t("Copy URL", "Copier l'URL");
        }
      }
    }
  }

  function applyLang(lang, announceChange) {
    state.lang = lang === "fr" ? "fr" : "en";
    writeStorage(LANG_STORAGE_KEY, state.lang === "en" ? null : state.lang);
    state.lastBannerSignature = "";
    applyStaticTranslations();
    renderAll();
    if (announceChange) {
      announce(isFr() ? "Langue réglée sur français." : "Language set to English.");
    }
  }

  function setupDialogs() {
    var dialogs = document.querySelectorAll("dialog");
    for (var i = 0; i < dialogs.length; i += 1) {
      (function (dialog) {
        dialog.addEventListener("close", function () {
          dialog.returnValue = "";
          if (dialog === refs.incidentDialog) {
            state.openDetailSlug = null;
            if (window.location.hash.indexOf("#service=") === 0) {
              try {
                window.history.replaceState(null, "", window.location.pathname + window.location.search);
              } catch (_err) { /* ignore */ }
            }
          }
          if (dialog === refs.embedDialog && window.location.hash === "#feeds") {
            try {
              window.history.replaceState(null, "", window.location.pathname + window.location.search);
            } catch (_err) { /* ignore */ }
          }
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
    auth_portal: "Auth Portal",
    bgp_as_overview: "BGP Route Telemetry"
  };

  var PROBE_TYPE_SHORT_LABELS = {
    oidc_discovery: "OIDC",
    api_health: "API Health",
    api_auth_gateway: "API Gateway",
    service_ping: "Service Ping",
    auth_portal: "Auth Portal",
    bgp_as_overview: "BGP Route"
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

  function normalizeBarEntry(entry, adapter) {
    var fallbackStatus = adapter === "official_link_only" ? "link_only" : "no_data";
    if (!entry) {
      return { status: fallbackStatus, label: null, checks: null, uptimePct: null };
    }
    if (typeof entry === "string") {
      return { status: normalizeBarStatus(entry), label: null, checks: null, uptimePct: null };
    }
    if (typeof entry === "object") {
      var checks = null;
      if (typeof entry.checks_total === "number" && entry.checks_total > 0) {
        checks = {
          total: entry.checks_total,
          operational: Number(entry.checks_operational) || 0,
          degraded: Number(entry.checks_degraded) || 0,
          outage: Number(entry.checks_outage) || 0,
          maintenance: Number(entry.checks_maintenance) || 0,
          unknown: Number(entry.checks_unknown) || 0
        };
      }
      var timeLabel = typeof entry.hour === "string" ? entry.hour : (typeof entry.utc_day === "string" ? entry.utc_day : null);
      return {
        status: normalizeBarStatus(entry),
        label: timeLabel,
        isDaily: typeof entry.utc_day === "string",
        checks: checks,
        uptimePct: typeof entry.uptime_pct === "number" && Number.isFinite(entry.uptime_pct) ? entry.uptime_pct : null
      };
    }
    return { status: fallbackStatus, label: null, checks: null, uptimePct: null };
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
    var barMeta = [];
    for (var i = 0; i < 24; i += 1) {
      if (i < rawBars.length) {
        bars.push(normalizeBarStatus(rawBars[i]));
        barMeta.push(normalizeBarEntry(rawBars[i], adapter));
      } else {
        var emptyKey = adapter === "official_link_only" ? "link_only" : "no_data";
        bars.push(emptyKey);
        barMeta.push({ status: emptyKey, label: null, isDaily: false, checks: null, uptimePct: null });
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
      has_vendor_advisory_feed: raw.has_vendor_advisory_feed === true,
      latency_ms: latencyMs,
      http_status: httpStatus,
      network: normalizeNetwork(raw.network),
      region_filters: sanitizeStringArray(raw.region_filters),
      region_summary: raw.region_summary && typeof raw.region_summary === "object" ? raw.region_summary : {},
      status: statusMeta.key,
      status_detail: typeof raw.status_detail === "string" ? raw.status_detail : "",
      last_checked_at: raw.last_checked_at || null,
      last_changed_at: raw.last_changed_at || null,
      uptime_24h_pct: typeof raw.uptime_24h_pct === "number" && Number.isFinite(raw.uptime_24h_pct)
        ? raw.uptime_24h_pct
        : null,
      bars_24h: bars,
      bars_24h_meta: barMeta,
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

    incidents.sort(sortIncidentsFn);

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

    // Dynamically update "All (N)" button label
    for (var cb = 0; cb < refs.catBtns.length; cb += 1) {
      if (refs.catBtns[cb].getAttribute("data-category") === "all") {
        refs.catBtns[cb].textContent = t("All (", "Tous (") + services.length + ")";
      }
    }

    populateBadgeSelector();
    updateTableSnippets();
    renderAll();

    if (state.pendingServiceSlug) {
      var targetSlug = state.pendingServiceSlug;
      state.pendingServiceSlug = null;
      if (bySlug[targetSlug]) {
        openServiceDetails(targetSlug);
      }
    }
  }

  function sortIncidentsFn(a, b) {
    var aRes = a.resolvedAt ? 1 : 0;
    var bRes = b.resolvedAt ? 1 : 0;
    if (aRes !== bRes) {
      return aRes - bRes;
    }
    var rankDiff = deriveStatusMeta(b.impact).rank - deriveStatusMeta(a.impact).rank;
    if (rankDiff !== 0) {
      return rankDiff;
    }
    var ta = Date.parse(String(a.updatedAt || "")) || (typeof a.updatedAt === "number" ? a.updatedAt : 0);
    var tb = Date.parse(String(b.updatedAt || "")) || (typeof b.updatedAt === "number" ? b.updatedAt : 0);
    return tb - ta;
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
      refs.badgePreviewImg.setAttribute("alt", (svc ? svc.display_name : slug) + t(" status badge", " badge d'état"));
    }
    if (refs.badgeMdCode) {
      refs.badgeMdCode.textContent = snippets.markdown;
    }
    if (refs.badgeHtmlCode) {
      refs.badgeHtmlCode.textContent = snippets.html;
    }
  }

  function getTableSnippetServices() {
    var bySlug = {};
    for (var i = 0; i < state.services.length; i += 1) {
      bySlug[state.services[i].slug] = state.services[i];
    }
    var targetSlugs = state.pinned.length > 0 ? state.pinned : DEFAULT_TABLE_SLUGS;
    var out = [];
    for (var j = 0; j < targetSlugs.length; j += 1) {
      if (bySlug[targetSlugs[j]]) {
        out.push(bySlug[targetSlugs[j]]);
      }
    }
    return out;
  }

  function updateTableSnippets() {
    if (!refs.tableMdCode || !refs.tableHtmlCode) {
      return;
    }
    var list = getTableSnippetServices();
    var snippets = buildTableSnippets(list, state.lang);
    refs.tableMdCode.textContent = snippets.markdown;
    refs.tableHtmlCode.textContent = snippets.html;
  }

  function getActiveVendorAdvisories() {
    var out = [];
    for (var i = 0; i < state.incidents.length; i += 1) {
      var inc = state.incidents[i];
      if (inc.source === "vendor_advisory" && !inc.resolvedAt) {
        out.push(inc);
      }
    }
    return out;
  }

  function getServiceAdvisoryCount(svc) {
    var count = 0;
    for (var i = 0; i < svc.active_incidents.length; i += 1) {
      if (svc.active_incidents[i].source === "vendor_advisory" && !svc.active_incidents[i].resolvedAt) {
        count += 1;
      }
    }
    return count;
  }

  function renderBannerAndKpis() {
    var opCount = 0;
    var impactedCount = 0;
    var maintCount = 0;
    var linkOnlyCount = 0;
    var bgpCount = 0;
    for (var i = 0; i < state.services.length; i += 1) {
      var svc = state.services[i];
      var st = svc.status;
      if (svc.probe_type === "bgp_as_overview") {
        bgpCount += 1;
      }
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

    var activeAdvisories = getActiveVendorAdvisories();
    var advisoryCount = activeAdvisories.length;

    refs.kpiOp.textContent = String(opCount);
    refs.kpiImpacted.textContent = String(impactedCount);
    refs.kpiMaint.textContent = String(maintCount);
    if (refs.kpiAdvisories) {
      refs.kpiAdvisories.textContent = String(advisoryCount);
    }
    refs.kpiCaIncidents.textContent = String(state.caImpactedCount);

    // Sync KPI button aria-pressed states
    if (refs.kpiBtns) {
      for (var kb = 0; kb < refs.kpiBtns.length; kb += 1) {
        var btn = refs.kpiBtns[kb];
        var filterKey = btn.getAttribute("data-kpi-filter");
        var active = false;
        if (filterKey === "operational") {
          active = state.filters.status === "operational" && !state.statusGroup;
        } else if (filterKey === "impacted") {
          active = state.statusGroup === "impacted";
        } else if (filterKey === "maintenance") {
          active = state.filters.status === "maintenance" && !state.statusGroup;
        } else if (filterKey === "advisories") {
          active = state.advisoryOnly;
        } else if (filterKey === "caOnly") {
          active = state.filters.caOnly;
        }
        btn.setAttribute("aria-pressed", active ? "true" : "false");
      }
    }

    var bannerTitle;
    var bannerDetail;
    var tone = state.globalStatus;
    var glyph = deriveStatusMeta(tone).glyph;
    var probeCount = Math.max(0, state.services.length - linkOnlyCount - bgpCount);

    if (state.fallbackActive) {
      tone = "unknown";
      glyph = deriveStatusMeta("unknown").glyph;
      bannerTitle = t("Official Vendor Links Ready (Fallback Mode)", "Liens officiels prêts (mode secours)");
      bannerDetail = t(
        "Live status snapshot is not yet reachable. Use each card's official vendor link to check current status.",
        "L'instantané en direct n'est pas accessible. Utilisez le lien officiel sur chaque carte."
      );
    } else if (tone === "operational") {
      if (advisoryCount > 0) {
        bannerTitle = t(
          "All " + opCount + " Direct Probes Operational",
          "Les " + opCount + " sondes directes sont opérationnelles"
        );
        bannerDetail = t(
          probeCount + " platform/API/OIDC probes + " + bgpCount + " BGP monitor green. Note: " + advisoryCount + " active vendor advisory notice(s) reported below.",
          probeCount + " sondes plateforme/API/OIDC + " + bgpCount + " moniteur BGP au vert. Note : " + advisoryCount + " avis fournisseur(s) actif(s) signalé(s) ci-dessous."
        );
      } else {
        bannerTitle = t(
          "All " + opCount + " Direct Probes Operational",
          "Les " + opCount + " sondes directes sont opérationnelles"
        );
        bannerDetail = t(
          probeCount + " direct platform/API/OIDC probes and " + bgpCount + " RIPEstat BGP route monitor reporting operational.",
          probeCount + " sondes directes plateforme/API/OIDC et " + bgpCount + " moniteur BGP RIPEstat opérationnels."
        );
      }
    } else if (tone === "degraded") {
      bannerTitle = t("Minor Service Degradation Detected", "Dégradation mineure détectée");
      bannerDetail = t(
        impactedCount + " service(s) experiencing degraded performance. Review affected cards below.",
        impactedCount + " service(s) présentant une dégradation. Consultez les cartes concernées ci-dessous."
      );
    } else if (tone === "partial_outage") {
      bannerTitle = t("Partial Service Outage Detected", "Panne partielle détectée");
      bannerDetail = t(
        impactedCount + " service(s) reporting degraded or partial outage conditions.",
        impactedCount + " service(s) signalant une dégradation ou panne partielle."
      );
    } else if (tone === "major_outage") {
      bannerTitle = t("Major Service Outage Detected", "Panne majeure détectée");
      bannerDetail = t(
        impactedCount + " service(s) reporting significant disruption. Verify vendor updates below.",
        impactedCount + " service(s) signalant une interruption importante. Vérifiez les avis fournisseurs ci-dessous."
      );
    } else if (tone === "maintenance") {
      bannerTitle = t("Scheduled Maintenance Underway", "Maintenance planifiée en cours");
      bannerDetail = t(
        maintCount + " service(s) currently in maintenance window.",
        maintCount + " service(s) actuellement en fenêtre de maintenance."
      );
    } else {
      bannerTitle = t("Status Feed Initializing", "Initialisation du flux d'état");
      bannerDetail = t(
        "Monitoring " + state.services.length + " services from official endpoints and vendor feeds.",
        "Surveillance de " + state.services.length + " services depuis les points officiels et flux fournisseurs."
      );
    }

    var sig = state.lang + "|" + tone + "|" + bannerTitle + "|" + bannerDetail;
    if (sig !== state.lastBannerSignature) {
      state.lastBannerSignature = sig;
      refs.globalBanner.setAttribute("data-tone", tone);
      refs.globalBannerGlyph.textContent = glyph;
      refs.globalBannerTitle.textContent = bannerTitle;
      refs.globalBannerDetail.textContent = bannerDetail;
    }

    // Dual-signal advisory banner
    if (refs.advisoryBanner) {
      if (!state.fallbackActive && advisoryCount > 0) {
        var nameSet = {};
        var names = [];
        var caAdvCount = 0;
        for (var a = 0; a < activeAdvisories.length; a += 1) {
          var adv = activeAdvisories[a];
          if (adv.caImpacted) {
            caAdvCount += 1;
          }
          var advName = adv.serviceName || adv.serviceSlug;
          if (advName && !nameSet[advName]) {
            nameSet[advName] = true;
            names.push(advName);
          }
        }
        refs.advisoryBanner.hidden = false;
        refs.advisoryBannerTitle.textContent = caAdvCount > 0
          ? t(
              advisoryCount + " Active Vendor Advisor" + (advisoryCount === 1 ? "y" : "ies") + " (" + caAdvCount + " Canada-impacted)",
              advisoryCount + " avis fournisseur" + (advisoryCount === 1 ? "" : "s") + " actif" + (advisoryCount === 1 ? "" : "s") + " (" + caAdvCount + " impact Canada)"
            )
          : t(
              advisoryCount + " Active Vendor Advisor" + (advisoryCount === 1 ? "y" : "ies"),
              advisoryCount + " avis fournisseur" + (advisoryCount === 1 ? "" : "s") + " actif" + (advisoryCount === 1 ? "" : "s")
            );
        refs.advisoryBannerDetail.textContent = t(
          "Reported by: " + names.join(", ") + ". Direct probes may remain green during regional or product-specific vendor incidents.",
          "Signalé par : " + names.join(", ") + ". Les sondes directes peuvent rester vertes durant un incident régional ou ciblé."
        );
      } else {
        refs.advisoryBanner.hidden = true;
      }
    }

    updateRelativeAges();
  }

  function updateRelativeAges() {
    if (state.fallbackActive) {
      refs.staleBanner.hidden = false;
      refs.staleBannerText.textContent = t(
        "Live status snapshot not yet reachable — showing official vendor links.",
        "L'instantané en direct n'est pas accessible — affichage des liens officiels."
      );
      refs.lastUpdated.textContent = t("Unavailable (fallback catalog active)", "Indisponible (catalogue de secours actif)");
      refs.lastUpdated.removeAttribute("datetime");
      return;
    }

    var nowMs = Date.now();
    var staleInfo = computeStale(state.generatedAt, nowMs);
    var localAge = staleInfo.ageMs !== null ? formatAgeLocalized(staleInfo.ageMs, state.lang) : t("unknown", "inconnu");
    if (staleInfo.stale) {
      refs.staleBanner.hidden = false;
      refs.staleBannerText.textContent = t(
        "Status snapshot may be stale (generated " + localAge + "). Confirm critical services on official vendor portals.",
        "L'instantané d'état peut être obsolète (généré " + localAge + "). Confirmez les services critiques sur les portails officiels."
      );
    } else {
      refs.staleBanner.hidden = true;
    }
    var formatted = formatTimestamp(state.generatedAt);
    if (formatted && state.generatedAt) {
      refs.lastUpdated.textContent = formatted + " (" + localAge + ")";
      refs.lastUpdated.setAttribute("datetime", state.generatedAt);
    } else {
      refs.lastUpdated.textContent = "\u2014";
      refs.lastUpdated.removeAttribute("datetime");
    }

    // Update live checked ages in place without re-rendering full DOM
    var ageNodes = document.querySelectorAll("[data-checked-iso]");
    for (var i = 0; i < ageNodes.length; i += 1) {
      var iso = ageNodes[i].getAttribute("data-checked-iso");
      var parsed = iso ? Date.parse(iso) : NaN;
      if (Number.isFinite(parsed)) {
        var prefix = ageNodes[i].getAttribute("data-checked-prefix") || "";
        ageNodes[i].textContent = prefix + formatAgeLocalized(nowMs - parsed, state.lang);
      }
    }
  }

  function serviceMatchesFilters(svc) {
    var f = state.filters;
    if (f.category !== "all" && svc.category !== f.category) {
      return false;
    }
    if (state.statusGroup === "impacted") {
      if (svc.status !== "degraded" && svc.status !== "partial_outage" && svc.status !== "major_outage") {
        return false;
      }
    } else if (f.status !== "all" && svc.status !== f.status) {
      return false;
    }
    if (state.advisoryOnly && getServiceAdvisoryCount(svc) === 0) {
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
        categoryLabel(svc.category),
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
    for (var v = 0; v < refs.viewBtns.length; v += 1) {
      refs.viewBtns[v].setAttribute("aria-pressed", refs.viewBtns[v].getAttribute("data-view-choice") === state.viewMode ? "true" : "false");
    }
    for (var r = 0; r < refs.rangeBtns.length; r += 1) {
      refs.rangeBtns[r].setAttribute("aria-pressed", refs.rangeBtns[r].getAttribute("data-range-choice") === state.historyRange ? "true" : "false");
    }
    if (refs.incActiveBtn && refs.incAllBtn) {
      refs.incActiveBtn.setAttribute("aria-pressed", state.incScope === "active" ? "true" : "false");
      refs.incAllBtn.setAttribute("aria-pressed", state.incScope === "all" ? "true" : "false");
    }
    var hasActive =
      state.filters.category !== "all" ||
      state.filters.status !== "all" ||
      state.statusGroup !== null ||
      state.advisoryOnly ||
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

  function buildBarAriaAndReadout(svcName, meta, idx, total, isDaily) {
    var statusText = statusLabel(meta.status);
    var timeText = meta.label
      ? formatUtcShort(meta.label, isDaily)
      : (isDaily
          ? t("Day " + (idx + 1) + " of " + total, "Jour " + (idx + 1) + " sur " + total)
          : t("Hour -" + (total - 1 - idx) + "h UTC", "Heure -" + (total - 1 - idx) + " h UTC"));
    var parts = [timeText, statusText];
    if (meta.checks) {
      parts.push(
        meta.checks.operational + "/" + meta.checks.total + t(" ok", " ok") +
        (meta.checks.degraded > 0 ? ", " + meta.checks.degraded + t(" degraded", " dégradé") : "") +
        (meta.checks.outage > 0 ? ", " + meta.checks.outage + t(" outage", " panne") : "")
      );
    }
    if (meta.uptimePct !== null) {
      parts.push(meta.uptimePct.toFixed(1) + "%");
    }
    var readoutText = parts.join(" \u00B7 ");
    return {
      readout: readoutText,
      aria: svcName + ": " + readoutText
    };
  }

  function getServiceHistoryData(svc) {
    if (state.historyRange === "90d" && state.history90d && state.history90d.services && state.history90d.services[svc.slug]) {
      var h = state.history90d.services[svc.slug];
      var days = Array.isArray(h.days) ? h.days : [];
      var barEntries = [];
      // Show up to 90 days padded on left if fewer recorded days exist
      var startPad = Math.max(0, 90 - days.length);
      for (var p = 0; p < startPad; p += 1) {
        barEntries.push({ status: "no_data", label: null, isDaily: true, checks: null, uptimePct: null });
      }
      var slice = days.length > 90 ? days.slice(days.length - 90) : days;
      for (var d = 0; d < slice.length; d += 1) {
        barEntries.push(normalizeBarEntry(slice[d], svc.adapter));
      }
      return {
        isDaily: true,
        entries: barEntries,
        uptimePct: typeof h.uptime_90d_pct === "number" && Number.isFinite(h.uptime_90d_pct) ? h.uptime_90d_pct : null
      };
    }
    return {
      isDaily: false,
      entries: svc.bars_24h_meta,
      uptimePct: svc.uptime_24h_pct
    };
  }

  function buildSparkline(svc) {
    var history = getServiceHistoryData(svc);
    var entries = history.entries;
    var isDaily = history.isDaily;
    var total = entries.length;
    var barNodes = [];
    var defaultReadout = isDaily
      ? (state.history90dLoading ? t("Loading 90d history\u2026", "Chargement de l'historique 90 j\u2026") : t("Select or hover a bar for daily UTC stats", "Survolez ou cliquez une barre pour le détail UTC"))
      : t("Select or hover a bar for hourly UTC stats", "Survolez ou cliquez une barre pour le détail horaire UTC");
    var readoutNode = el("p", { class: "spark-readout" }, defaultReadout);

    for (var i = 0; i < total; i += 1) {
      (function (entry, idx) {
        var barClass = entry.status === "no_data" ? "spark-bar--no_data" : deriveStatusMeta(entry.status).barClass;
        var textInfo = buildBarAriaAndReadout(svc.display_name, entry, idx, total, isDaily);
        var btn = el("button", {
          type: "button",
          class: "spark-bar spark-bar-btn " + barClass,
          "aria-label": textInfo.aria,
          title: textInfo.readout
        });
        var update = function () {
          readoutNode.textContent = textInfo.readout;
        };
        btn.addEventListener("mouseenter", update);
        btn.addEventListener("focus", update);
        btn.addEventListener("click", update);
        barNodes.push(btn);
      })(entries[i], i);
    }

    var uptimeText = svc.adapter === "official_link_only"
      ? t("Link-only", "Lien seul")
      : (history.uptimePct !== null ? history.uptimePct.toFixed(1) + "%" : "\u2014");

    var axisLeft = isDaily ? t("90d window", "Fenêtre 90 j") : t("-24h UTC", "-24 h UTC");
    var axisRight = isDaily ? t("Today", "Aujourd'hui") : t("Now", "Maintenant");

    return el("div", { class: "spark-wrapper" }, [
      el("div", { class: "spark-row" }, [
        el("div", {
          class: isDaily ? "sparkline sparkline--90d" : "sparkline",
          role: "group",
          "aria-label": svc.display_name + (isDaily ? t(" 90-day history", " historique 90 jours") : t(" 24-hour history", " historique 24 heures"))
        }, barNodes),
        el("span", { class: "uptime-pct" }, uptimeText)
      ]),
      el("div", { class: "spark-axis", "aria-hidden": "true" }, [
        el("span", null, axisLeft),
        el("span", null, axisRight)
      ]),
      readoutNode
    ]);
  }

  function renderPinnedSection() {
    if (!refs.pinnedSection || !refs.pinnedList) {
      return;
    }
    clearNode(refs.pinnedList);
    if (state.pinned.length === 0) {
      refs.pinnedSection.hidden = true;
      return;
    }
    var bySlug = {};
    for (var i = 0; i < state.services.length; i += 1) {
      bySlug[state.services[i].slug] = state.services[i];
    }
    var rendered = 0;
    for (var j = 0; j < state.pinned.length; j += 1) {
      var svc = bySlug[state.pinned[j]];
      if (!svc) {
        continue;
      }
      var meta = deriveStatusMeta(svc.status);
      var advCount = getServiceAdvisoryCount(svc);
      refs.pinnedList.appendChild(
        el("li", { class: "pinned-chip" }, [
          el("button", {
            type: "button",
            class: "btn-link",
            "data-details-slug": svc.slug,
            "aria-label": svc.display_name + ": " + statusLabel(meta.key) + (advCount > 0 ? ", " + advCount + t(" advisory", " avis") : "")
          }, [
            el("span", { class: "status-pill " + meta.pillClass }, [
              el("span", { class: "status-dot", "aria-hidden": "true" }),
              svc.display_name
            ])
          ]),
          advCount > 0 ? el("span", { class: "badge-advisory" }, String(advCount)) : null,
          el("button", {
            type: "button",
            class: "pin-btn",
            "data-pin-slug": svc.slug,
            "aria-pressed": "true",
            "aria-label": t("Unpin " + svc.display_name, "Détacher " + svc.display_name),
            title: t("Unpin", "Détacher")
          }, "\u00D7")
        ])
      );
      rendered += 1;
    }
    refs.pinnedSection.hidden = rendered === 0;
  }

  function buildLatencyChip(latencyMs) {
    var info = classifyLatency(latencyMs);
    if (!info) {
      return null;
    }
    return el(
      "span",
      { class: "net-chip " + info.cls },
      latencyMs + "ms \u00B7 " + (isFr() ? info.labelFr : info.labelEn)
    );
  }

  function buildServiceCard(svc) {
    var meta = deriveStatusMeta(svc.status);
    var activeCount = svc.active_incidents.length;
    var hasCaAlert = svc.active_incidents.some(function (inc) { return inc.caImpacted && !inc.resolvedAt; });
    var hasVendorAdvisory = getServiceAdvisoryCount(svc) > 0;
    var pinned = isPinned(svc.slug);

    var cardClasses = ["service-card"];
    if (hasVendorAdvisory) cardClasses.push("service-card--has-advisory");
    if (hasCaAlert) cardClasses.push("service-card--ca-impacted");
    if (pinned) cardClasses.push("service-card--pinned");

    var metaChildren = [];
    if (svc.adapter === "official_link_only") {
      metaChildren.push(t("Link-only (BGP/network metadata tracked) — never probed.", "Lien seul (métadonnées BGP/réseau suivies) — non sondé."));
    } else if (svc.last_checked_at) {
      var parts = [];
      if (svc.probe_type && PROBE_TYPE_SHORT_LABELS[svc.probe_type]) {
        parts.push(PROBE_TYPE_SHORT_LABELS[svc.probe_type]);
      }
      var probeHost = safeHostname(svc.probe_endpoint);
      if (probeHost) {
        parts.push(probeHost);
      }
      if (svc.http_status !== null) {
        parts.push("HTTP " + svc.http_status);
      }
      metaChildren.push(parts.join(" \u00B7 "));
      if (svc.latency_ms !== null) {
        metaChildren.push(" ");
        metaChildren.push(buildLatencyChip(svc.latency_ms));
      }
      metaChildren.push(" \u00B7 ");
      var checkedPrefix = t("Checked ", "Vérifié ");
      metaChildren.push(
        el("span", {
          "data-checked-iso": svc.last_checked_at,
          "data-checked-prefix": checkedPrefix
        }, checkedPrefix + formatAgeLocalized(Date.now() - (Date.parse(svc.last_checked_at) || 0), state.lang))
      );
    } else {
      metaChildren.push(svc.status_detail || t("Awaiting next scheduled shard check.", "En attente de la prochaine sonde."));
    }

    var netChips = [];
    for (var n = 0; n < svc.network.asns.length; n += 1) {
      var asnObj = svc.network.asns[n];
      netChips.push(el("span", { class: "net-chip" }, "AS" + asnObj.asn));
    }
    if (svc.network.bgp_monitor_ready) {
      netChips.push(el("span", { class: "net-chip net-chip--bgp" }, t("BGP-ready", "Prêt BGP")));
    }
    if (svc.region_filters.length > 0) {
      netChips.push(
        el("span", { class: "net-chip", title: t("Monitored Canadian regions / PoPs", "Régions / PoP canadiens surveillés") }, svc.region_filters.join(", "))
      );
    }

    var badges = [];
    if (hasVendorAdvisory) {
      badges.push(el("span", { class: "badge-advisory" }, t("Vendor advisory", "Avis fournisseur")));
    }
    if (hasCaAlert) {
      badges.push(el("span", { class: "badge-flag" }, t("Canada-impacted incident", "Incident impact Canada")));
    }

    var scopeInfo = PROBE_SCOPE_NOTES[svc.slug];
    var actions = [
      el("button", {
        type: "button",
        class: "btn btn-small btn-secondary",
        "data-details-slug": svc.slug,
        "aria-label": (activeCount > 0 ? t("Details (" + activeCount + ")", "Détails (" + activeCount + ")") : t("Details", "Détails")) + t(" for ", " pour ") + svc.display_name
      }, activeCount > 0 ? t("Details (" + activeCount + ")", "Détails (" + activeCount + ")") : t("Details", "Détails")),
      el("a", {
        class: "btn btn-small btn-secondary ext-link",
        href: svc.official_status_url,
        target: "_blank",
        rel: "noopener noreferrer"
      }, [
        t("Official status", "État officiel"),
        el("span", { class: "visually-hidden" }, t(" for ", " pour ") + svc.display_name),
        extHintNode()
      ]),
      el("button", {
        type: "button",
        class: "btn btn-small btn-secondary",
        "data-badge-slug": svc.slug,
        "aria-label": t("Badge snippet for ", "Extrait de badge pour ") + svc.display_name
      }, "Badge")
    ];

    return el("li", { class: cardClasses.join(" "), "data-slug": svc.slug }, [
      el("div", { class: "service-card-head" }, [
        el("h4", { class: "service-name" }, svc.display_name),
        el("div", { class: "service-card-badges" }, [
          el("span", { class: "status-pill " + meta.pillClass }, [
            el("span", { class: "status-dot", "aria-hidden": "true" }),
            statusLabel(meta.key)
          ]),
          el("button", {
            type: "button",
            class: "pin-btn",
            "data-pin-slug": svc.slug,
            "aria-pressed": pinned ? "true" : "false",
            "aria-label": pinned ? t("Unpin " + svc.display_name, "Détacher " + svc.display_name) : t("Pin " + svc.display_name + " to watchlist", "Épingler " + svc.display_name),
            title: pinned ? t("Unpin", "Détacher") : t("Pin to watchlist", "Épingler")
          }, pinned ? "\u2605" : "\u2606")
        ])
      ]),
      el("p", { class: "service-focus" }, svc.canadian_focus),
      scopeInfo && scopeInfo.card ? el("p", { class: "scope-note" }, t(scopeInfo.en, scopeInfo.fr)) : null,
      netChips.length > 0 ? el("div", { class: "card-network-row" }, netChips) : null,
      badges.length > 0 ? el("div", { class: "service-card-badges" }, badges) : null,
      buildSparkline(svc),
      el("p", { class: "service-meta-line" }, metaChildren),
      el("div", { class: "service-card-actions" }, actions)
    ]);
  }

  function sortServicesForTable(list) {
    var col = state.sortCol;
    var dir = state.sortDir === "desc" ? -1 : 1;
    return list.slice().sort(function (a, b) {
      var av;
      var bv;
      if (col === "name") {
        av = a.display_name.toLowerCase();
        bv = b.display_name.toLowerCase();
        return av.localeCompare(bv) * dir;
      }
      if (col === "category") {
        var ac = CATEGORY_ORDER.indexOf(a.category);
        var bc = CATEGORY_ORDER.indexOf(b.category);
        if (ac !== bc) return (ac - bc) * dir;
        return a.display_name.localeCompare(b.display_name);
      }
      if (col === "status") {
        av = deriveStatusMeta(a.status).rank;
        bv = deriveStatusMeta(b.status).rank;
        if (av !== bv) return (av - bv) * dir;
        return a.display_name.localeCompare(b.display_name);
      }
      if (col === "advisories") {
        av = getServiceAdvisoryCount(a);
        bv = getServiceAdvisoryCount(b);
        if (av !== bv) return (av - bv) * dir;
        return a.display_name.localeCompare(b.display_name);
      }
      if (col === "uptime") {
        av = getServiceHistoryData(a).uptimePct;
        bv = getServiceHistoryData(b).uptimePct;
        if (av === null && bv === null) return 0;
        if (av === null) return 1;
        if (bv === null) return -1;
        return (av - bv) * dir;
      }
      if (col === "latency") {
        av = a.latency_ms;
        bv = b.latency_ms;
        if (av === null && bv === null) return 0;
        if (av === null) return 1;
        if (bv === null) return -1;
        return (av - bv) * dir;
      }
      if (col === "checked") {
        av = a.last_checked_at ? (Date.parse(a.last_checked_at) || 0) : 0;
        bv = b.last_checked_at ? (Date.parse(b.last_checked_at) || 0) : 0;
        return (av - bv) * dir;
      }
      return 0;
    });
  }

  function renderServiceTable(filtered) {
    var cols = [
      { key: "name", label: t("Service", "Service") },
      { key: "category", label: t("Category", "Catégorie") },
      { key: "status", label: t("Status", "Statut") },
      { key: "advisories", label: t("Advisories", "Avis") },
      { key: "uptime", label: state.historyRange === "90d" ? t("90d Uptime", "Dispo. 90 j") : t("24h Uptime", "Dispo. 24 h") },
      { key: "latency", label: t("Latency", "Latence") },
      { key: "checked", label: t("Checked", "Vérifié") }
    ];

    var headerCells = cols.map(function (c) {
      var isActive = state.sortCol === c.key;
      return el("th", {
        scope: "col",
        "aria-sort": isActive ? (state.sortDir === "asc" ? "ascending" : "descending") : "none"
      }, [
        el("button", {
          type: "button",
          class: "sort-btn",
          "data-sort-col": c.key
        }, c.label)
      ]);
    });
    headerCells.push(el("th", { scope: "col" }, t("Actions", "Actions")));

    var sorted = sortServicesForTable(filtered);
    var rows = sorted.map(function (svc) {
      var meta = deriveStatusMeta(svc.status);
      var advCount = getServiceAdvisoryCount(svc);
      var pinned = isPinned(svc.slug);
      var hist = getServiceHistoryData(svc);
      var uptimeStr = svc.adapter === "official_link_only"
        ? t("Link-only", "Lien seul")
        : (hist.uptimePct !== null ? hist.uptimePct.toFixed(1) + "%" : "\u2014");
      var checkedNode = svc.last_checked_at
        ? el("span", {
            "data-checked-iso": svc.last_checked_at,
            "data-checked-prefix": ""
          }, formatAgeLocalized(Date.now() - (Date.parse(svc.last_checked_at) || 0), state.lang))
        : "\u2014";

      return el("tr", null, [
        el("th", { scope: "row" }, svc.display_name),
        el("td", null, categoryLabel(svc.category)),
        el("td", null, el("span", { class: "status-pill " + meta.pillClass }, [
          el("span", { class: "status-dot", "aria-hidden": "true" }),
          statusLabel(meta.key)
        ])),
        el("td", null, advCount > 0 ? el("span", { class: "badge-advisory" }, String(advCount)) : "0"),
        el("td", null, uptimeStr),
        el("td", null, svc.latency_ms !== null ? buildLatencyChip(svc.latency_ms) : "\u2014"),
        el("td", null, checkedNode),
        el("td", null, el("div", { class: "service-card-actions" }, [
          el("button", {
            type: "button",
            class: "pin-btn",
            "data-pin-slug": svc.slug,
            "aria-pressed": pinned ? "true" : "false",
            "aria-label": pinned ? t("Unpin " + svc.display_name, "Détacher " + svc.display_name) : t("Pin " + svc.display_name, "Épingler " + svc.display_name)
          }, pinned ? "\u2605" : "\u2606"),
          el("button", {
            type: "button",
            class: "btn btn-small btn-secondary",
            "data-details-slug": svc.slug
          }, t("Details", "Détails")),
          el("a", {
            class: "btn btn-small btn-secondary ext-link",
            href: svc.official_status_url,
            target: "_blank",
            rel: "noopener noreferrer"
          }, [t("Official", "Officiel"), extHintNode()])
        ]))
      ]);
    });

    refs.serviceGrid.appendChild(
      el("div", { class: "table-wrap" }, [
        el("table", { class: "service-table" }, [
          el("thead", null, el("tr", null, headerCells)),
          el("tbody", null, rows)
        ])
      ])
    );
  }

  function renderServiceGrid() {
    clearNode(refs.serviceGrid);
    var filtered = state.services.filter(serviceMatchesFilters);
    refs.resultsCount.textContent = t(
      "Showing " + filtered.length + " of " + state.services.length + " services",
      "Affichage de " + filtered.length + " sur " + state.services.length + " services"
    );

    if (filtered.length === 0) {
      refs.serviceGrid.appendChild(
        el(
          "p",
          { class: "empty-state" },
          t(
            "No services match the current filters. Reset filters to view all " + state.services.length + " monitored services.",
            "Aucun service ne correspond aux filtres. Réinitialisez les filtres pour afficher les " + state.services.length + " services."
          )
        )
      );
      return;
    }

    if (state.viewMode === "table") {
      renderServiceTable(filtered);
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
            el("span", null, categoryLabel(category)),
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
        el("span", null, t("AI Outage Analysis", "Analyse IA de la panne")),
        el("span", { class: "net-chip" }, t("Layer: ", "Couche : ") + ai.likelyLayer)
      ]),
      el("p", { class: "ai-analysis-text" }, ai.summary)
    ];
    if (ai.canadianSmbImpact) {
      children.push(el("p", { class: "ai-analysis-text" }, t("Canadian SMB impact: ", "Impact PME canadiennes : ") + ai.canadianSmbImpact));
    }
    if (ai.mitigations.length > 0) {
      children.push(
        el("ul", { class: "ai-analysis-list" }, ai.mitigations.map(function (m) {
          return el("li", null, m);
        }))
      );
    }
    children.push(el("p", { class: "ai-analysis-foot" }, t("AI-assisted analysis (Cloudflare Workers AI \u00B7 ", "Analyse assistée par IA (Cloudflare Workers AI \u00B7 ") + ai.model + ")"));
    return el("div", { class: "ai-analysis-card" }, children);
  }

  function buildSourcePill(source) {
    var isAdv = source === "vendor_advisory";
    return el(
      "span",
      { class: "source-pill " + (isAdv ? "source-pill--vendor_advisory" : "source-pill--platform_probe") },
      isAdv ? t("Vendor Advisory", "Avis fournisseur") : t("Direct Probe", "Sonde directe")
    );
  }

  function getAllKnownIncidents() {
    var seen = {};
    var merged = [];
    for (var i = 0; i < state.incidents.length; i += 1) {
      var a = state.incidents[i];
      if (!seen[a.id]) {
        seen[a.id] = true;
        merged.push(a);
      }
    }
    if (Array.isArray(state.incidentsArchive)) {
      for (var j = 0; j < state.incidentsArchive.length; j += 1) {
        var b = state.incidentsArchive[j];
        if (!seen[b.id]) {
          seen[b.id] = true;
          merged.push(b);
        }
      }
    }
    merged.sort(sortIncidentsFn);
    return merged;
  }

  function renderIncidents() {
    clearNode(refs.incidentsList);

    var pool = state.incScope === "all" ? getAllKnownIncidents() : state.incidents.filter(function (inc) { return !inc.resolvedAt; });

    if (state.incScope === "all" && state.incidentsArchiveLoading && pool.length === 0) {
      refs.incidentsList.appendChild(el("p", { class: "empty-state" }, t("Loading 90-day incident archive\u2026", "Chargement de l'archive d'incidents (90 j)\u2026")));
      if (refs.incidentsCount) {
        refs.incidentsCount.textContent = t("Loading\u2026", "Chargement\u2026");
      }
      return;
    }

    if (pool.length === 0) {
      var msg = state.fallbackActive
        ? t("Live incident feed is not yet reachable. Check individual official vendor portals above.", "Le flux d'incidents en direct n'est pas accessible. Consultez les portails officiels ci-dessus.")
        : (state.incScope === "all"
            ? t("No incidents or vendor advisories recorded in the 90-day archive.", "Aucun incident ni avis fournisseur dans l'archive de 90 jours.")
            : t("No active incidents or vendor advisories reported.", "Aucun incident actif ni avis fournisseur signalé."));
      refs.incidentsList.appendChild(el("p", { class: "empty-state" }, msg));
      if (refs.incidentsCount) {
        refs.incidentsCount.textContent = t("0 incidents", "0 incident");
      }
      return;
    }

    var svcMap = {};
    for (var s = 0; s < state.services.length; s += 1) {
      svcMap[state.services[s].slug] = state.services[s];
    }

    var visible = pool.filter(function (inc) {
      var svc = svcMap[inc.serviceSlug];
      if (state.filters.caOnly && !inc.caImpacted) {
        return false;
      }
      if (state.advisoryOnly && inc.source !== "vendor_advisory") {
        return false;
      }
      if (state.filters.category !== "all" && svc && svc.category !== state.filters.category) {
        return false;
      }
      if (state.statusGroup === "impacted") {
        var impactMatch = inc.impact === "degraded" || inc.impact === "partial_outage" || inc.impact === "major_outage";
        var svcMatch = svc && (svc.status === "degraded" || svc.status === "partial_outage" || svc.status === "major_outage");
        if (!impactMatch && !svcMatch) {
          return false;
        }
      } else if (state.filters.status !== "all") {
        if (state.filters.status === "operational" || state.incScope === "all") {
          if (inc.impact !== state.filters.status) {
            return false;
          }
        } else if (inc.impact !== state.filters.status && (!svc || svc.status !== state.filters.status)) {
          return false;
        }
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

    if (refs.incidentsCount) {
      refs.incidentsCount.textContent = visible.length + (visible.length === 1 ? t(" incident", " incident") : t(" incidents", " incidents"));
    }

    if (state.incScope === "all" && state.incidentsArchiveError) {
      refs.incidentsList.appendChild(
        el("p", { class: "dialog-note" }, t("Archive endpoint unreachable — showing active incidents only.", "Archive inaccessible — affichage des incidents actifs uniquement."))
      );
    }

    if (visible.length === 0) {
      refs.incidentsList.appendChild(el("p", { class: "empty-state" }, t("No incidents match the active filters.", "Aucun incident ne correspond aux filtres actifs.")));
      return;
    }

    for (var i = 0; i < visible.length; i += 1) {
      var inc = visible[i];
      var meta = deriveStatusMeta(inc.impact);
      var updatedLabel = formatTimestamp(inc.updatedAt) || t("Recent", "Récent");
      var metaParts = [inc.serviceName || inc.serviceSlug, inc.resolvedAt ? t("resolved", "résolu") : inc.status, t("Updated ", "Mis à jour ") + updatedLabel];
      if (inc.caImpacted) {
        metaParts.push(t("Canada-impacted", "Impact Canada"));
      }
      if (inc.regions.length > 0) {
        metaParts.push(inc.regions.slice(0, 4).join(", "));
      }
      refs.incidentsList.appendChild(
        el("article", { class: "incident-item incident-item--" + meta.key }, [
          el("div", { class: "incident-head" }, [
            el("h3", { class: "incident-title" }, renderBilingualChildren(inc.title)),
            el("div", { class: "card-network-row" }, [
              buildSourcePill(inc.source),
              el("span", { class: "status-pill " + meta.pillClass }, [
                el("span", { class: "status-dot", "aria-hidden": "true" }),
                statusLabel(meta.key)
              ])
            ])
          ]),
          el("p", { class: "incident-meta" }, metaParts.join(" \u00B7 ")),
          inc.summary ? el("p", { class: "incident-summary" }, renderBilingualChildren(inc.summary)) : null,
          buildAiAnalysisCard(inc.aiAnalysis),
          inc.vendorUrl
            ? el("p", { class: "incident-meta" }, [
              el("a", {
                href: inc.vendorUrl,
                target: "_blank",
                rel: "noopener noreferrer",
                class: "ext-link"
              }, [
                t("View official vendor notice", "Voir l'avis officiel du fournisseur"),
                el("span", { class: "visually-hidden" }, t(" for ", " pour ") + inc.title),
                extHintNode()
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
    renderPinnedSection();
    renderServiceGrid();
    renderIncidents();
  }

  function buildInlineCopyBtn(value, label) {
    var btn = el("button", {
      type: "button",
      class: "btn btn-small btn-secondary",
      "aria-label": t("Copy ", "Copier ") + label
    }, t("Copy", "Copier"));
    btn.addEventListener("click", function () {
      copyText(value, label, btn);
    });
    return btn;
  }

  function renderModalResolvedSection(container, slug) {
    clearNode(container);
    container.appendChild(el("h3", null, t("Recent Resolved Incidents (90d)", "Incidents résolus récents (90 j)")));
    if (state.incidentsArchiveLoading && !state.incidentsArchive) {
      container.appendChild(el("p", { class: "dialog-note" }, t("Loading resolved incident history\u2026", "Chargement de l'historique résolu\u2026")));
      return;
    }
    if (state.incidentsArchiveError && !state.incidentsArchive) {
      container.appendChild(el("p", { class: "dialog-note" }, t("Resolved incident archive is currently unavailable.", "L'archive d'incidents résolus est indisponible.")));
      return;
    }
    var resolved = (state.incidentsArchive || []).filter(function (inc) {
      return inc.serviceSlug === slug && Boolean(inc.resolvedAt);
    }).slice(0, 10);
    if (resolved.length === 0) {
      container.appendChild(el("p", { class: "dialog-note" }, t("No resolved incidents recorded for this service in the last 90 days.", "Aucun incident résolu pour ce service au cours des 90 derniers jours.")));
      return;
    }
    for (var i = 0; i < resolved.length; i += 1) {
      var inc = resolved[i];
      var meta = deriveStatusMeta(inc.impact);
      container.appendChild(
        el("article", { class: "incident-item incident-item--" + meta.key }, [
          el("div", { class: "incident-head" }, [
            el("h4", { class: "incident-title" }, renderBilingualChildren(inc.title)),
            buildSourcePill(inc.source)
          ]),
          el("p", { class: "incident-meta" }, statusLabel(meta.key) + " \u00B7 " + t("Resolved ", "Résolu ") + (formatTimestamp(inc.resolvedAt) || "")),
          inc.summary ? el("p", { class: "incident-summary" }, renderBilingualChildren(inc.summary)) : null
        ])
      );
    }
  }

  function openServiceDetails(slug) {
    var svc = state.services.find(function (s) { return s.slug === slug; });
    if (!svc || !refs.incidentDialog) {
      return;
    }
    state.openDetailSlug = slug;
    var meta = deriveStatusMeta(svc.status);
    refs.incidentDialogTitle.textContent = svc.display_name + t(" — Status Details", " — Détails de l'état");
    clearNode(refs.incidentDialogBody);

    var shareUrl = PUBLIC_SITE_URL + "#service=" + svc.slug;
    refs.incidentDialogBody.appendChild(
      el("div", { class: "inline-copy-wrap" }, [
        el("span", { class: "dialog-note" }, t("Direct link: ", "Lien direct : ")),
        el("code", { class: "net-chip net-mono" }, "#service=" + svc.slug),
        buildInlineCopyBtn(shareUrl, t("service link", "lien du service"))
      ])
    );

    var probeTypeLabel = svc.probe_type
      ? (PROBE_TYPE_LABELS[svc.probe_type] || svc.probe_type)
      : t("None (official link only)", "Aucune (lien officiel seulement)");
    var lastRespParts = [];
    if (svc.http_status !== null) {
      lastRespParts.push("HTTP " + svc.http_status);
    }

    var scopeInfo = PROBE_SCOPE_NOTES[svc.slug];
    var detailsRows = [
      el("dt", null, t("Current status", "Statut actuel")),
      el("dd", null, [
        el("span", { class: "status-pill " + meta.pillClass }, [
          el("span", { class: "status-dot", "aria-hidden": "true" }),
          statusLabel(meta.key)
        ])
      ]),
      el("dt", null, t("Category", "Catégorie")),
      el("dd", null, categoryLabel(svc.category)),
      el("dt", null, t("Canadian focus", "Pertinence Canada")),
      el("dd", null, svc.canadian_focus),
      el("dt", null, t("Probe type", "Type de sonde")),
      el("dd", null, probeTypeLabel)
    ];

    if (scopeInfo) {
      detailsRows.push(el("dt", null, t("Probe scope", "Portée de la sonde")));
      detailsRows.push(el("dd", { class: "scope-note" }, t(scopeInfo.en, scopeInfo.fr)));
    }

    detailsRows.push(el("dt", null, t("Probed endpoint", "Point sondé")));
    detailsRows.push(el("dd", null, svc.probe_endpoint
      ? el("div", { class: "inline-copy-wrap" }, [
          el("a", {
            href: svc.probe_endpoint,
            target: "_blank",
            rel: "noopener noreferrer",
            class: "net-mono ext-link"
          }, [svc.probe_endpoint, extHintNode()]),
          buildInlineCopyBtn(svc.probe_endpoint, t("probe endpoint URL", "URL du point sondé")),
          svc.probe_docs_url
            ? el("span", null, [
                " (",
                el("a", {
                  href: svc.probe_docs_url,
                  target: "_blank",
                  rel: "noopener noreferrer",
                  class: "ext-link"
                }, [t("docs", "doc"), extHintNode()]),
                ")"
              ])
            : null
        ])
      : t("Not probed (official link only)", "Non sondé (lien officiel seulement)")));

    detailsRows.push(el("dt", null, t("Last response", "Dernière réponse")));
    detailsRows.push(el("dd", null, el("div", { class: "inline-copy-wrap" }, [
      lastRespParts.length > 0 ? el("span", null, lastRespParts.join(" \u00B7 ")) : (svc.latency_ms === null ? "\u2014" : null),
      svc.latency_ms !== null ? buildLatencyChip(svc.latency_ms) : null
    ])));

    detailsRows.push(el("dt", null, t("Region filters", "Filtres régionaux")));
    detailsRows.push(el("dd", null, svc.region_filters.length > 0 ? svc.region_filters.join(", ") : t("Global / All regions", "Mondial / Toutes régions")));

    detailsRows.push(el("dt", null, t("Last checked", "Dernière vérification")));
    detailsRows.push(el("dd", null, svc.adapter === "official_link_only" ? t("Never probed (official link only)", "Jamais sondé") : (formatTimestamp(svc.last_checked_at) || "\u2014")));

    detailsRows.push(el("dt", null, t("Last changed", "Dernier changement")));
    detailsRows.push(el("dd", null, formatTimestamp(svc.last_changed_at) || "\u2014"));

    detailsRows.push(el("dt", null, t("Official status page", "Page d'état officielle")));
    detailsRows.push(el("dd", null, el("a", {
      href: svc.official_status_url,
      target: "_blank",
      rel: "noopener noreferrer",
      class: "ext-link"
    }, [svc.official_status_url, extHintNode()])));

    refs.incidentDialogBody.appendChild(el("dl", { class: "detail-meta-list" }, detailsRows));

    if (svc.status_detail) {
      refs.incidentDialogBody.appendChild(
        el("section", { class: "dialog-section" }, [
          el("h3", null, t("Status Note", "Note d'état")),
          el("p", null, svc.status_detail)
        ])
      );
    }

    var net = svc.network;
    var netRows = [];
    if (net.asns.length > 0) {
      var asnTextList = net.asns.map(function (a) { return "AS" + a.asn; }).join(", ");
      netRows.push(el("dt", null, t("ASNs & roles", "ASN et rôles")));
      netRows.push(
        el("dd", null, [
          el("div", { class: "inline-copy-wrap" }, [
            buildInlineCopyBtn(asnTextList, "ASNs")
          ]),
          el("ul", { class: "net-list", role: "list" }, net.asns.map(function (a) {
            var peeringUrl = "https://www.peeringdb.com/asn/" + a.asn;
            var ripeUrl = "https://stat.ripe.net/app/launchpad/AS" + a.asn;
            var heUrl = "https://bgp.he.net/AS" + a.asn;
            var radarUrl = "https://radar.cloudflare.com/as" + a.asn;
            var toolsUrl = "https://bgp.tools/as/" + a.asn;
            return el("li", null, [
              el("a", {
                href: peeringUrl,
                target: "_blank",
                rel: "noopener noreferrer",
                class: "net-chip asn-link ext-link"
              }, ["AS" + a.asn, extHintNode()]),
              " " + (a.holder || t("Unknown holder", "Titulaire inconnu")) + " (" + a.role + ") \u00B7 ",
              el("a", {
                href: heUrl,
                target: "_blank",
                rel: "noopener noreferrer",
                class: "ext-link"
              }, ["bgp.he.net", extHintNode()]),
              " \u00B7 ",
              el("a", {
                href: radarUrl,
                target: "_blank",
                rel: "noopener noreferrer",
                class: "ext-link"
              }, ["Radar", extHintNode()]),
              " \u00B7 ",
              el("a", {
                href: toolsUrl,
                target: "_blank",
                rel: "noopener noreferrer",
                class: "ext-link"
              }, ["bgp.tools", extHintNode()]),
              net.bgp_monitor_ready
                ? el("span", null, [
                    " \u00B7 ",
                    el("a", {
                      href: ripeUrl,
                      target: "_blank",
                      rel: "noopener noreferrer",
                      class: "ext-link"
                    }, ["RIPEstat", extHintNode()])
                  ])
                : null
            ]);
          }))
        ])
      );
    }
    netRows.push(el("dt", null, t("BGP monitor ready", "Prêt pour suivi BGP")));
    netRows.push(el("dd", null, net.bgp_monitor_ready ? t("Yes (own ASN or official IP ranges)", "Oui (ASN propre ou plages IP officielles)") : t("Shared cloud edge only", "Edge infonuagique partagé")));
    if (net.observed_prefixes.length > 0) {
      netRows.push(el("dt", null, t("Observed prefixes", "Préfixes observés")));
      netRows.push(
        el("dd", null, el("div", { class: "inline-copy-wrap" }, [
          el("div", { class: "card-network-row" }, net.observed_prefixes.map(function (p) {
            return el("code", { class: "net-chip net-mono" }, p);
          })),
          buildInlineCopyBtn(net.observed_prefixes.join("\n"), t("observed prefixes", "préfixes observés"))
        ]))
      );
    }
    if (net.ip_ranges_url || net.ip_ranges_docs_url) {
      var ipLinks = [];
      if (net.ip_ranges_url) {
        ipLinks.push(el("a", { href: net.ip_ranges_url, target: "_blank", rel: "noopener noreferrer", class: "ext-link" }, [t("Official IP ranges feed", "Flux officiel de plages IP"), extHintNode()]));
      }
      if (net.ip_ranges_docs_url) {
        if (ipLinks.length > 0) {
          ipLinks.push(" \u00B7 ");
        }
        ipLinks.push(el("a", { href: net.ip_ranges_docs_url, target: "_blank", rel: "noopener noreferrer", class: "ext-link" }, [t("Network documentation", "Documentation réseau"), extHintNode()]));
      }
      netRows.push(el("dt", null, t("Published IP ranges", "Plages IP publiées")));
      netRows.push(el("dd", null, ipLinks));
    }
    if (net.authoritative_ns.length > 0) {
      netRows.push(el("dt", null, t("Authoritative NS", "Serveurs DNS faisant autorité")));
      netRows.push(
        el("dd", null, el("div", { class: "card-network-row" }, net.authoritative_ns.map(function (ns) {
          return el("code", { class: "net-chip net-mono" }, ns);
        })))
      );
    }
    if (net.dns_cert_targets.length > 0) {
      netRows.push(el("dt", null, t("DNS / TLS targets", "Cibles DNS / TLS")));
      netRows.push(
        el("dd", null, el("div", { class: "card-network-row" }, net.dns_cert_targets.map(function (host) {
          return el("code", { class: "net-chip net-mono" }, host);
        })))
      );
    }
    refs.incidentDialogBody.appendChild(
      el("section", { class: "dialog-section" }, [
        el("h3", null, t("Network, BGP & DNS Metadata", "Métadonnées réseau, BGP et DNS")),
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
          el("h3", null, t("Regional Summary", "Résumé régional")),
          el("dl", { class: "detail-meta-list" }, regionRows)
        ])
      );
    }

    var incSection = el("section", { class: "dialog-section" }, [
      el("h3", null, t("Active Incidents", "Incidents actifs"))
    ]);
    if (svc.active_incidents.length === 0) {
      incSection.appendChild(el("p", { class: "dialog-note" }, t("No active incidents currently reported for this service.", "Aucun incident actif signalé pour ce service.")));
    } else {
      for (var i = 0; i < svc.active_incidents.length; i += 1) {
        var inc = svc.active_incidents[i];
        var incMeta = deriveStatusMeta(inc.impact);
        incSection.appendChild(
          el("article", { class: "incident-item incident-item--" + incMeta.key }, [
            el("div", { class: "incident-head" }, [
              el("h4", { class: "incident-title" }, renderBilingualChildren(inc.title)),
              buildSourcePill(inc.source)
            ]),
            el("p", { class: "incident-meta" }, statusLabel(incMeta.key) + " \u00B7 " + inc.status + (inc.caImpacted ? t(" \u00B7 Canada-impacted", " \u00B7 Impact Canada") : "")),
            inc.summary ? el("p", { class: "incident-summary" }, renderBilingualChildren(inc.summary)) : null,
            buildAiAnalysisCard(inc.aiAnalysis),
            inc.vendorUrl
              ? el("p", { class: "incident-meta" }, el("a", {
                href: inc.vendorUrl,
                target: "_blank",
                rel: "noopener noreferrer",
                class: "ext-link"
              }, [t("Official vendor incident notice", "Avis d'incident officiel du fournisseur"), extHintNode()]))
              : null
          ])
        );
      }
    }
    refs.incidentDialogBody.appendChild(incSection);

    var resolvedSection = el("section", { class: "dialog-section", id: "modal-resolved-section" });
    refs.incidentDialogBody.appendChild(resolvedSection);
    renderModalResolvedSection(resolvedSection, slug);
    ensureIncidentsArchiveLoaded();

    if (!refs.incidentDialog.open) {
      refs.incidentDialog.showModal();
    }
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
    updateTableSnippets();
    if (!refs.embedDialog.open) {
      refs.embedDialog.showModal();
    }
  }

  function applyCopyFeedback(btn) {
    if (!btn) {
      return;
    }
    if (!btn.hasAttribute("data-orig-label")) {
      btn.setAttribute("data-orig-label", btn.textContent || "");
    }
    btn.classList.add("is-copied");
    btn.textContent = t("Copied!", "Copié !");
    window.setTimeout(function () {
      btn.classList.remove("is-copied");
      var orig = btn.getAttribute("data-orig-label");
      if (orig !== null) {
        btn.textContent = orig;
      }
    }, COPY_FEEDBACK_MS);
  }

  function copyText(text, label, btn) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      announce(t("Clipboard unavailable. Select and copy the " + label + " manually.", "Presse-papiers indisponible. Copiez manuellement."));
      return;
    }
    navigator.clipboard.writeText(text).then(function () {
      applyCopyFeedback(btn);
      announce(t("Copied " + label + " to clipboard.", label + " copié dans le presse-papiers."));
    }).catch(function () {
      announce(t("Could not copy " + label + ". Select and copy manually.", "Impossible de copier. Copiez manuellement."));
    });
  }

  function ensureHistory90dLoaded() {
    if (state.history90d || state.history90dLoading) {
      return;
    }
    state.history90dLoading = true;
    state.history90dError = false;
    window.fetch(HISTORY_90D_URL, { method: "GET" })
      .then(function (res) {
        if (!res.ok) {
          throw new Error("HTTP " + res.status);
        }
        return res.json();
      })
      .then(function (data) {
        if (data && typeof data === "object" && data.services) {
          state.history90d = data;
        } else {
          state.history90dError = true;
        }
      })
      .catch(function () {
        state.history90dError = true;
      })
      .finally(function () {
        state.history90dLoading = false;
        renderServiceGrid();
      });
  }

  function ensureIncidentsArchiveLoaded() {
    if (state.incidentsArchive || state.incidentsArchiveLoading) {
      return;
    }
    state.incidentsArchiveLoading = true;
    state.incidentsArchiveError = false;
    window.fetch(INCIDENTS_ARCHIVE_URL, { method: "GET" })
      .then(function (res) {
        if (!res.ok) {
          throw new Error("HTTP " + res.status);
        }
        return res.json();
      })
      .then(function (data) {
        if (data && typeof data === "object" && Array.isArray(data.incidents)) {
          var bySlug = {};
          for (var i = 0; i < state.services.length; i += 1) {
            bySlug[state.services[i].slug] = state.services[i];
          }
          var out = [];
          for (var j = 0; j < data.incidents.length; j += 1) {
            var raw = data.incidents[j];
            var slug = raw && (typeof raw.slug === "string" && raw.slug ? raw.slug : raw.service_slug);
            var norm = normalizeIncident(raw, slug ? bySlug[slug] : null);
            if (norm) {
              out.push(norm);
            }
          }
          state.incidentsArchive = out;
        } else {
          state.incidentsArchiveError = true;
        }
      })
      .catch(function () {
        state.incidentsArchiveError = true;
      })
      .finally(function () {
        state.incidentsArchiveLoading = false;
        renderIncidents();
        if (state.openDetailSlug) {
          var resolvedEl = getEl("modal-resolved-section");
          if (resolvedEl) {
            renderModalResolvedSection(resolvedEl, state.openDetailSlug);
          }
        }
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
      refs.pollStatus.textContent = t("Auto-refresh paused while this tab is hidden.", "Actualisation auto en pause lorsque l'onglet est masqué.");
      return;
    }
    var wait = typeof delayMs === "number"
      ? delayMs
      : BASE_POLL_MS + Math.floor(Math.random() * (POLL_JITTER_MS + 1));
    refs.pollStatus.textContent = t(
      "Auto-refreshing every ~" + Math.round(wait / 1000) + "s (pauses when tab is hidden).",
      "Actualisation auto toutes les ~" + Math.round(wait / 1000) + " s (pause si l'onglet est masqué)."
    );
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
      refs.refreshBtn.textContent = t("Refreshing\u2026", "Actualisation\u2026");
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
          announce(t("Status snapshot refreshed.", "Instantané d'état actualisé."));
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
            refs.staleBannerText.textContent = t(
              "Unable to refresh live snapshot — displaying previously loaded data.",
              "Impossible d'actualiser l'instantané — affichage des données précédentes."
            );
          }
          if (manual) {
            announce(t("Live status endpoint unreachable. Showing available official vendor links.", "Point d'état inaccessible. Affichage des liens officiels."));
          }
        }).catch(function () {
          refs.staleBanner.hidden = false;
          refs.staleBannerText.textContent = t(
            "Live status snapshot and fallback catalog are currently unreachable.",
            "L'instantané et le catalogue de secours sont actuellement inaccessibles."
          );
        }).finally(function () {
          scheduleNextPoll(backoff);
        });
      })
      .finally(function () {
        state.inFlight = false;
        if (manual) {
          refs.refreshBtn.disabled = false;
          refs.refreshBtn.textContent = t("Refresh", "Actualiser");
        }
      });
  }

  function handleKpiClick(filterKey) {
    if (filterKey === "operational") {
      state.statusGroup = null;
      state.advisoryOnly = false;
      state.filters.caOnly = false;
      state.filters.status = state.filters.status === "operational" ? "all" : "operational";
    } else if (filterKey === "impacted") {
      state.filters.status = "all";
      state.advisoryOnly = false;
      state.filters.caOnly = false;
      state.statusGroup = state.statusGroup === "impacted" ? null : "impacted";
    } else if (filterKey === "maintenance") {
      state.statusGroup = null;
      state.advisoryOnly = false;
      state.filters.caOnly = false;
      state.filters.status = state.filters.status === "maintenance" ? "all" : "maintenance";
    } else if (filterKey === "advisories") {
      state.statusGroup = null;
      state.filters.status = "all";
      state.advisoryOnly = !state.advisoryOnly;
    } else if (filterKey === "caOnly") {
      state.statusGroup = null;
      state.filters.caOnly = !state.filters.caOnly;
    }
    updateHashFromFilters();
    renderAll();
  }

  function isTypingTarget(target) {
    if (!(target instanceof Element)) {
      return false;
    }
    var tag = target.tagName.toLowerCase();
    return tag === "input" || tag === "textarea" || tag === "select" || target.getAttribute("contenteditable") === "true";
  }

  function anyDialogOpen() {
    return (refs.incidentDialog && refs.incidentDialog.open) || (refs.embedDialog && refs.embedDialog.open);
  }

  function bindEvents() {
    for (var l = 0; l < refs.langBtns.length; l += 1) {
      refs.langBtns[l].addEventListener("click", function (event) {
        applyLang(event.currentTarget.getAttribute("data-lang-choice"), true);
      });
    }

    for (var th = 0; th < refs.themeBtns.length; th += 1) {
      refs.themeBtns[th].addEventListener("click", function (event) {
        var choice = event.currentTarget.getAttribute("data-theme-choice");
        writeStorage(THEME_STORAGE_KEY, choice === "system" ? null : choice);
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

    for (var kb = 0; kb < refs.kpiBtns.length; kb += 1) {
      refs.kpiBtns[kb].addEventListener("click", function (event) {
        handleKpiClick(event.currentTarget.getAttribute("data-kpi-filter"));
      });
    }

    for (var c = 0; c < refs.catBtns.length; c += 1) {
      refs.catBtns[c].addEventListener("click", function (event) {
        state.filters.category = event.currentTarget.getAttribute("data-category") || "all";
        updateHashFromFilters();
        renderAll();
      });
    }

    refs.statusSelect.addEventListener("change", function () {
      state.statusGroup = null;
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

    for (var vb = 0; vb < refs.viewBtns.length; vb += 1) {
      refs.viewBtns[vb].addEventListener("click", function (event) {
        var next = event.currentTarget.getAttribute("data-view-choice");
        if (next === "cards" || next === "table") {
          state.viewMode = next;
          syncFilterControls();
          renderServiceGrid();
        }
      });
    }

    for (var rb = 0; rb < refs.rangeBtns.length; rb += 1) {
      refs.rangeBtns[rb].addEventListener("click", function (event) {
        var next = event.currentTarget.getAttribute("data-range-choice");
        if (next === "24h" || next === "90d") {
          state.historyRange = next;
          syncFilterControls();
          if (next === "90d") {
            ensureHistory90dLoaded();
          }
          renderServiceGrid();
        }
      });
    }

    if (refs.incActiveBtn) {
      refs.incActiveBtn.addEventListener("click", function () {
        state.incScope = "active";
        syncFilterControls();
        renderIncidents();
      });
    }

    if (refs.incAllBtn) {
      refs.incAllBtn.addEventListener("click", function () {
        state.incScope = "all";
        syncFilterControls();
        ensureIncidentsArchiveLoaded();
        renderIncidents();
      });
    }

    refs.clearFiltersBtn.addEventListener("click", function () {
      state.filters = { category: "all", status: "all", caOnly: false, query: "" };
      state.statusGroup = null;
      state.advisoryOnly = false;
      updateHashFromFilters();
      renderAll();
      announce(t("Filters reset. Showing all " + state.services.length + " services.", "Filtres réinitialisés. Affichage de tous les services."));
    });

    if (refs.copyPinsLinkBtn) {
      refs.copyPinsLinkBtn.addEventListener("click", function (event) {
        var url = window.location.origin + window.location.pathname + buildPinsHash(state.pinned);
        copyText(url, t("watchlist link", "lien de la liste de suivi"), event.currentTarget);
      });
    }

    if (refs.clearPinsBtn) {
      refs.clearPinsBtn.addEventListener("click", function () {
        state.pinned = [];
        saveStoredPins();
        updateTableSnippets();
        renderPinnedSection();
        renderServiceGrid();
        announce(t("Cleared pinned watchlist.", "Liste de suivi vidée."));
      });
    }

    refs.refreshBtn.addEventListener("click", function () {
      fetchSnapshot(true);
    });

    refs.openEmbedBtn.addEventListener("click", function () {
      openEmbedDialog(state.selectedBadgeSlug);
    });

    if (refs.pinnedList) {
      refs.pinnedList.addEventListener("click", function (event) {
        var target = event.target;
        if (!(target instanceof Element)) {
          return;
        }
        var pinBtn = target.closest("[data-pin-slug]");
        if (pinBtn) {
          togglePin(pinBtn.getAttribute("data-pin-slug"));
          return;
        }
        var detailsBtn = target.closest("[data-details-slug]");
        if (detailsBtn) {
          openServiceDetails(detailsBtn.getAttribute("data-details-slug"));
        }
      });
    }

    refs.serviceGrid.addEventListener("click", function (event) {
      var target = event.target;
      if (!(target instanceof Element)) {
        return;
      }
      var sortBtn = target.closest("[data-sort-col]");
      if (sortBtn) {
        var col = sortBtn.getAttribute("data-sort-col");
        if (state.sortCol === col) {
          state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        } else {
          state.sortCol = col;
          state.sortDir = col === "uptime" ? "desc" : "asc";
        }
        renderServiceGrid();
        return;
      }
      var pinBtn = target.closest("[data-pin-slug]");
      if (pinBtn) {
        togglePin(pinBtn.getAttribute("data-pin-slug"));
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

    refs.copyMdBtn.addEventListener("click", function (event) {
      copyText(refs.badgeMdCode.textContent || "", t("Markdown badge snippet", "extrait Markdown du badge"), event.currentTarget);
    });

    refs.copyHtmlBtn.addEventListener("click", function (event) {
      copyText(refs.badgeHtmlCode.textContent || "", t("HTML badge snippet", "extrait HTML du badge"), event.currentTarget);
    });

    if (refs.copyTableMdBtn) {
      refs.copyTableMdBtn.addEventListener("click", function (event) {
        copyText(refs.tableMdCode.textContent || "", t("Markdown table snippet", "tableau Markdown"), event.currentTarget);
      });
    }

    if (refs.copyTableHtmlBtn) {
      refs.copyTableHtmlBtn.addEventListener("click", function (event) {
        copyText(refs.tableHtmlCode.textContent || "", t("HTML table snippet", "tableau HTML"), event.currentTarget);
      });
    }

    for (var i = 0; i < refs.copyBtns.length; i += 1) {
      refs.copyBtns[i].addEventListener("click", function (event) {
        var btn = event.currentTarget;
        copyText(
          btn.getAttribute("data-copy-value") || "",
          btn.getAttribute("data-copy-label") || "endpoint URL",
          btn
        );
      });
    }

    document.addEventListener("keydown", function (event) {
      if (anyDialogOpen()) {
        return;
      }
      if (event.key === "Escape" && document.activeElement === refs.searchInput && refs.searchInput.value) {
        refs.searchInput.value = "";
        state.filters.query = "";
        updateHashFromFilters();
        renderAll();
        return;
      }
      if (event.ctrlKey || event.metaKey || event.altKey || isTypingTarget(event.target)) {
        return;
      }
      if (event.key === "/") {
        event.preventDefault();
        refs.searchInput.focus();
      } else if (event.key === "r" || event.key === "R") {
        event.preventDefault();
        fetchSnapshot(true);
      }
    });

    window.addEventListener("hashchange", function () {
      if (window.location.hash === "#feeds") {
        openEmbedDialog(state.selectedBadgeSlug);
        return;
      }
      var svcSlug = parseServiceHash(window.location.hash);
      if (svcSlug && state.services.length > 0) {
        openServiceDetails(svcSlug);
        return;
      }
      state.filters = parseFilterHash(window.location.hash);
      var hashPins = parsePinsHash(window.location.hash);
      if (hashPins.length > 0) {
        var seen = {};
        var merged = [];
        for (var p = 0; p < state.pinned.length; p += 1) {
          seen[state.pinned[p]] = true;
          merged.push(state.pinned[p]);
        }
        for (var q = 0; q < hashPins.length; q += 1) {
          if (!seen[hashPins[q]]) {
            seen[hashPins[q]] = true;
            merged.push(hashPins[q]);
          }
        }
        state.pinned = merged;
        saveStoredPins();
      }
      renderAll();
    });

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        clearPollTimer();
        refs.pollStatus.textContent = t("Auto-refresh paused while this tab is hidden.", "Actualisation auto en pause lorsque l'onglet est masqué.");
      } else {
        updateRelativeAges();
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

  function renderNetworkPulse() {
    var summaryEl = getEl("network-pulse-summary");
    if (!summaryEl) {
      return;
    }
    var data = state.networkPulseData;
    if (!data || typeof data !== "object" || !data.summary) {
      summaryEl.textContent = t(
        "26 Canadian ISP & backbone ASNs \u00B7 .ca DNS/DNSSEC \u00B7 RIPE Atlas \u00B7 IODA \u00B7 Cloudflare Radar",
        "26 ASN FAI et dorsales canadiens \u00B7 DNS/DNSSEC .ca \u00B7 RIPE Atlas \u00B7 IODA \u00B7 Cloudflare Radar"
      );
      return;
    }
    var s = data.summary;
    var parts = [
      (s.networks_operational || 0) + "/" + (s.networks_total || 0) + t(" CA ASNs nominal", " ASN CA nominaux"),
      (s.dns_healthy || 0) + "/" + (s.dns_total || 0) + t(" .ca DNS/DNSSEC OK", " DNS/DNSSEC .ca OK")
    ];
    if (data.atlas_summary && typeof data.atlas_summary.connected_total === "number") {
      parts.push(data.atlas_summary.connected_total + t(" RIPE Atlas probes online", " sondes RIPE Atlas actives"));
    }
    if (typeof s.active_events === "number" && s.active_events > 0) {
      parts.push(s.active_events + t(" active anomaly(ies)", " anomalie(s) active(s)"));
    }
    summaryEl.textContent = parts.join(" \u00B7 ");
  }

  function loadNetworkPulse() {
    if (!getEl("network-pulse-summary") || typeof window.fetch !== "function") {
      return;
    }
    window.fetch(NETWORK_CA_URL, { method: "GET" })
      .then(function (res) {
        if (!res.ok) {
          return null;
        }
        return res.json();
      })
      .then(function (data) {
        if (data && typeof data === "object" && data.summary) {
          state.networkPulseData = data;
          renderNetworkPulse();
        }
      })
      .catch(function () {
        /* Keep static fallback copy if /v1/network-ca.json is not yet deployed. */
      });
  }

  function init() {
    refs.langBtns = document.querySelectorAll(".lang-btn[data-lang-choice]");
    refs.themeBtns = document.querySelectorAll(".theme-btn[data-theme-choice]");
    refs.kpiBtns = document.querySelectorAll(".kpi-btn[data-kpi-filter]");
    refs.catBtns = document.querySelectorAll(".cat-btn[data-category]");
    refs.viewBtns = document.querySelectorAll(".view-btn[data-view-choice]");
    refs.rangeBtns = document.querySelectorAll(".range-btn[data-range-choice]");
    refs.copyBtns = document.querySelectorAll(".copy-btn[data-copy-value]");
    refs.globalBanner = getEl("global-banner");
    refs.globalBannerGlyph = getEl("global-banner-glyph");
    refs.globalBannerTitle = getEl("global-banner-title");
    refs.globalBannerDetail = getEl("global-banner-detail");
    refs.advisoryBanner = getEl("advisory-banner");
    refs.advisoryBannerTitle = getEl("advisory-banner-title");
    refs.advisoryBannerDetail = getEl("advisory-banner-detail");
    refs.staleBanner = getEl("stale-banner");
    refs.staleBannerText = getEl("stale-banner-text");
    refs.kpiOp = getEl("kpi-operational");
    refs.kpiImpacted = getEl("kpi-impacted");
    refs.kpiMaint = getEl("kpi-maintenance");
    refs.kpiAdvisories = getEl("kpi-advisories");
    refs.kpiCaIncidents = getEl("kpi-ca-incidents");
    refs.statusSelect = getEl("status-filter");
    refs.caOnlyCheck = getEl("ca-only-filter");
    refs.searchInput = getEl("search-filter");
    refs.refreshBtn = getEl("refresh-btn");
    refs.clearFiltersBtn = getEl("clear-filters-btn");
    refs.resultsCount = getEl("results-count");
    refs.pinnedSection = getEl("pinned-section");
    refs.pinnedList = getEl("pinned-list");
    refs.copyPinsLinkBtn = getEl("copy-pins-link-btn");
    refs.clearPinsBtn = getEl("clear-pins-btn");
    refs.serviceGrid = getEl("service-grid");
    refs.incidentsList = getEl("incidents-list");
    refs.incidentsCount = getEl("incidents-count");
    refs.incActiveBtn = getEl("inc-active-btn");
    refs.incAllBtn = getEl("inc-all-btn");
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
    refs.tableMdCode = getEl("table-markdown-code");
    refs.tableHtmlCode = getEl("table-html-code");
    refs.copyTableMdBtn = getEl("copy-table-md-btn");
    refs.copyTableHtmlBtn = getEl("copy-table-html-btn");

    // Load stored preferences + merge shareable #pin= hash
    state.lang = readStoredLang();
    var storedPins = readStoredPins();
    var hashPins = parsePinsHash(window.location.hash);
    if (hashPins.length > 0) {
      var seen = {};
      var merged = [];
      for (var i = 0; i < storedPins.length; i += 1) {
        seen[storedPins[i]] = true;
        merged.push(storedPins[i]);
      }
      for (var j = 0; j < hashPins.length; j += 1) {
        if (!seen[hashPins[j]]) {
          seen[hashPins[j]] = true;
          merged.push(hashPins[j]);
        }
      }
      state.pinned = merged;
      saveStoredPins();
    } else {
      state.pinned = storedPins;
    }

    applyTheme(readStoredTheme(), false);
    applyStaticTranslations();
    setupDialogs();
    bindEvents();
    syncFilterControls();
    fetchSnapshot(false);
    loadNetworkPulse();
    if (window.location.hash === "#feeds") {
      openEmbedDialog(state.selectedBadgeSlug);
    }

    // Tick visible relative ages every 60s without re-fetching
    state.ageTimer = window.setInterval(function () {
      if (!document.hidden && state.services.length > 0) {
        updateRelativeAges();
      }
    }, AGE_TICK_MS);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
