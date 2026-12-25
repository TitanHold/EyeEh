(function () {
  "use strict";

  var NETWORK_DATA_URL = "https://data.eyeeh.ca/v1/network-ca.json";
  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var BASE_POLL_MS = 300 * 1000;
  var POLL_JITTER_MS = 30 * 1000;
  var STALE_THRESHOLD_MS = 2 * 60 * 60 * 1000;

  var CONTROL_OR_SLASH_RE = /[\u0000-\u001f\u007f\\]/;
  var SAFE_FRAGMENT_RE = /^#[A-Za-z0-9][A-Za-z0-9_-]*$/;
  var TAG_NAME_RE = /^[a-z][a-z0-9-]*$/i;
  var IPV4_LABEL_RE = /^(?:\d+|0x[0-9a-f]+)$/i;
  var CSV_FORMULA_RE = /^[=+\-@\t\r]/;

  var FORBIDDEN_TAGS = { script: true, style: true, iframe: true, object: true, embed: true };
  var FORBIDDEN_ATTRS = { style: true, srcdoc: true, formaction: true, "xlink:href": true };
  var HREF_LIKE_ATTRS = { href: true, action: true, cite: true };
  var SRC_ONLY_ATTRS = { src: true, poster: true, data: true };
  var ALLOWED_SEVERITIES = { critical: true, high: true, medium: true, low: true };

  var TIER_LABELS = {
    national: { en: "National Backbone", fr: "Dorsale nationale" },
    regional: { en: "Regional Carrier", fr: "Opérateur régional" },
    independent: { en: "Independent ISP", fr: "FAI indépendant" },
    satellite_infra: { en: "Satellite & CA Infra", fr: "Satellite et infra CA" }
  };

  var SEVERITY_LABELS = {
    critical: { en: "CRITICAL", fr: "CRITIQUE" },
    high: { en: "HIGH", fr: "ÉLEVÉE" },
    medium: { en: "MEDIUM", fr: "MOYENNE" },
    low: { en: "LOW", fr: "FAIBLE" }
  };

  var STATUS_META = {
    operational: { key: "operational", en: "Operational", fr: "Opérationnel", cls: "status-pill--operational", glyph: "\u25CF" },
    degraded: { key: "degraded", en: "Degraded", fr: "Dégradé", cls: "status-pill--degraded", glyph: "\u25C6" },
    partial_outage: { key: "partial_outage", en: "Partial Outage", fr: "Panne partielle", cls: "status-pill--partial_outage", glyph: "\u25B2" },
    major_outage: { key: "major_outage", en: "Major Outage", fr: "Panne majeure", cls: "status-pill--major_outage", glyph: "\u25A0" },
    unknown: { key: "unknown", en: "Pending", fr: "En attente", cls: "status-pill--unknown", glyph: "?" }
  };

  function isFiniteNum(val) {
    return typeof val === "number" && Number.isFinite(val);
  }

  function isIpOrLocalHost(hostname) {
    var lower = String(hostname || "").toLowerCase();
    if (!lower || lower.charAt(lower.length - 1) === ".") return true;
    if (lower.indexOf("[") !== -1 || lower.indexOf("]") !== -1 || lower.indexOf(":") !== -1) return true;
    if (lower === "localhost" || lower.endsWith(".localhost") || lower.endsWith(".local")) return true;
    var labels = lower.split(".");
    for (var i = 0; i < labels.length; i += 1) {
      if (!IPV4_LABEL_RE.test(labels[i])) return false;
    }
    return true;
  }

  function safeHttpsUrl(raw) {
    if (typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed || trimmed.length > 2048 || CONTROL_OR_SLASH_RE.test(trimmed)) return null;
    var parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_err) {
      return null;
    }
    if (parsed.protocol !== "https:") return null;
    if (parsed.username !== "" || parsed.password !== "") return null;
    if (parsed.port !== "" && parsed.port !== "443") return null;
    if (isIpOrLocalHost(parsed.hostname)) return null;
    return parsed.href;
  }

  function csvCell(raw) {
    var text = String(raw === null || raw === undefined ? "" : raw);
    if (CSV_FORMULA_RE.test(text)) {
      text = "'" + text;
    }
    return '"' + text.replace(/"/g, '""') + '"';
  }

  function formatNumber(val, lang) {
    if (!isFiniteNum(val)) return "\u2014";
    try {
      return val.toLocaleString(lang === "fr" ? "fr-CA" : "en-CA");
    } catch (_err) {
      return String(Math.round(val));
    }
  }

  function safeSeverity(raw) {
    var lower = String(raw || "").toLowerCase();
    return Object.prototype.hasOwnProperty.call(ALLOWED_SEVERITIES, lower) ? lower : "medium";
  }

  function appendChildren(doc, node, children) {
    for (var i = 0; i < children.length; i += 1) {
      var child = children[i];
      if (child === null || child === undefined || child === false) continue;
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
    var doc = globalThis.document;
    var node = doc.createElement(lowerTag);
    if (attrs && typeof attrs === "object") {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i += 1) {
        var key = keys[i];
        var lowerKey = key.toLowerCase();
        var value = attrs[key];
        if (lowerKey.indexOf("on") === 0) throw new Error("Disallowed event handler: " + key);
        if (Object.prototype.hasOwnProperty.call(FORBIDDEN_ATTRS, lowerKey)) throw new Error("Disallowed attr: " + key);
        if (value === null || value === undefined || value === false) continue;
        if (Object.prototype.hasOwnProperty.call(HREF_LIKE_ATTRS, lowerKey)) {
          var s = String(value);
          var ok = SAFE_FRAGMENT_RE.test(s) ? s : safeHttpsUrl(s);
          if (!ok) throw new Error("Unsafe URL for " + key);
          node.setAttribute(key, ok);
        } else if (Object.prototype.hasOwnProperty.call(SRC_ONLY_ATTRS, lowerKey)) {
          var okSrc = safeHttpsUrl(String(value));
          if (!okSrc) throw new Error("Unsafe URL for " + key);
          node.setAttribute(key, okSrc);
        } else if (value === true) {
          node.setAttribute(key, "");
        } else {
          node.setAttribute(key, String(value));
        }
      }
    }
    if (children !== null && children !== undefined) {
      appendChildren(doc, node, Array.isArray(children) ? children : [children]);
    }
    return node;
  }

  function buildNetworksCsv(networks) {
    var headers = [
      "asn",
      "name",
      "tier",
      "region",
      "status",
      "announced",
      "ioda_bgp_latest",
      "ioda_bgp_delta_pct",
      "ioda_ping_latest",
      "v4_prefixes_ris",
      "v6_prefixes_ris",
      "atlas_probes_connected",
      "atlas_probes_disconnected",
      "bgp_he_url",
      "radar_url"
    ];
    var lines = [headers.map(csvCell).join(",")];
    for (var i = 0; i < networks.length; i += 1) {
      var n = networks[i];
      var links = n.links || {};
      lines.push([
        "AS" + n.asn,
        n.name,
        n.tier,
        n.region,
        n.status,
        n.announced,
        n.ioda_bgp_latest,
        n.ioda_bgp_delta_pct,
        n.ioda_ping_latest,
        n.v4_prefixes_ris,
        n.v6_prefixes_ris,
        n.atlas_probes_connected,
        n.atlas_probes_disconnected,
        links.bgp_he || "",
        links.radar || ""
      ].map(csvCell).join(","));
    }
    return lines.join("\n") + "\n";
  }

  function summarizeVendorDns(entries) {
    var list = Array.isArray(entries) ? entries : [];
    var operational = 0;
    var dnssec = 0;
    for (var i = 0; i < list.length; i += 1) {
      if (list[i] && list[i].status === "operational") operational += 1;
      if (list[i] && list[i].dnssec_ad === true) dnssec += 1;
    }
    return { total: list.length, operational: operational, dnssec: dnssec };
  }

  globalThis.__EYEEH_NET_PURE__ = {
    NETWORK_DATA_URL: NETWORK_DATA_URL,
    safeHttpsUrl: safeHttpsUrl,
    csvCell: csvCell,
    buildNetworksCsv: buildNetworksCsv,
    summarizeVendorDns: summarizeVendorDns,
    el: el
  };

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  var state = {
    payload: null,
    loadError: false,
    tier: "all",
    query: "",
    sortCol: "tier",
    sortDir: "asc",
    mobileDrawerOpen: false,
    lang: "en",
    theme: "system",
    pollTimer: null,
    inFlight: false,
    lastFetchAttemptMs: 0
  };

  var refs = {};

  function getEl(id) { return document.getElementById(id); }
  function clearNode(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function isFr() { return state.lang === "fr"; }
  function t(en, fr) { return state.lang === "fr" ? fr : en; }
  function statusMeta(key) {
    return Object.prototype.hasOwnProperty.call(STATUS_META, key) ? STATUS_META[key] : STATUS_META.unknown;
  }
  function tierLabel(key) {
    var entry = TIER_LABELS[key];
    return entry ? t(entry.en, entry.fr) : String(key || "");
  }
  function extHintNode() {
    return el("span", { class: "visually-hidden" }, t(" (opens in new tab)", " (s'ouvre dans un nouvel onglet)"));
  }
  function announce(msg) {
    if (!refs.announcer || !msg) return;
    refs.announcer.textContent = "";
    window.setTimeout(function () {
      refs.announcer.textContent = msg;
    }, 30);
  }

  function readStorage(key) {
    try { return window.localStorage.getItem(key); } catch (_err) { return null; }
  }
  function writeStorage(key, val) {
    try {
      if (!val) window.localStorage.removeItem(key);
      else window.localStorage.setItem(key, val);
    } catch (_err) { /* ignore */ }
  }

  function formatTimestamp(iso) {
    if (!iso) return "\u2014";
    var ms = Date.parse(String(iso));
    if (!Number.isFinite(ms)) return "\u2014";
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

  function isTypingTarget(target) {
    if (!(target instanceof Element)) return false;
    var tag = target.tagName.toLowerCase();
    return tag === "input" || tag === "textarea" || tag === "select" || target.getAttribute("contenteditable") === "true";
  }

  function applyTheme(choice, announceChange) {
    state.theme = choice === "light" || choice === "dark" ? choice : "system";
    if (state.theme === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", state.theme);
    for (var i = 0; i < refs.themeBtns.length; i += 1) {
      refs.themeBtns[i].setAttribute(
        "aria-pressed",
        refs.themeBtns[i].getAttribute("data-theme-choice") === state.theme ? "true" : "false"
      );
    }
    if (announceChange) {
      announce(t("Color theme set to " + state.theme + ".", "Thème réglé sur " + state.theme + "."));
    }
  }

  var I18N = {
    skip_to_main: ["Skip to main content", "Aller au contenu principal"],
    tagline: ["Canadian Network & BGP Health", "Santé réseau et BGP du Canada"],
    nav_primary: ["Primary", "Navigation principale"],
    nav_menu: ["Menu", "Menu"],
    nav_status: ["Status", "État"],
    nav_sectors: ["Sectors", "Secteurs"],
    nav_network: ["Network (CA)", "Réseau (CA)"],
    nav_breaches: ["Breaches", "Fuites"],
    nav_knowledge: ["Knowledge", "Guides"],
    nav_intelligence: ["Intelligence", "Renseignements"],
    nav_builder: ["Custom Builder", "Concepteur"],
    nav_feeds: ["Feeds & Badges", "Flux et badges"],
    lang_group: ["Language", "Langue"],
    theme_group: ["Color theme", "Thème de couleur"],
    tier_group: ["Filter by network tier", "Filtrer par catégorie de réseau"],
    theme_system: ["System", "Système"],
    theme_light: ["Light", "Clair"],
    theme_dark: ["Dark", "Sombre"],
    page_heading: ["Canadian Network & BGP Health", "Santé réseau et BGP du Canada"],
    banner_loading: ["Loading Canadian ISP BGP, DNS/DNSSEC & probe telemetry", "Chargement de la télémétrie BGP, DNS/DNSSEC et des sondes"],
    banner_detail: ["Open telemetry aggregated from RIPEstat, RIPE Atlas, Georgia Tech IODA, PeeringDB Canadian IXPs, and DoH DNSSEC probes (1.1.1.1, 8.8.8.8, CIRA Canadian Shield). Hurricane Electric (bgp.he.net) and Cloudflare Radar portals are linked directly.", "Télémétrie ouverte agrégée depuis RIPEstat, RIPE Atlas, IODA (Georgia Tech), PeeringDB et sondes DoH DNSSEC (1.1.1.1, 8.8.8.8, Bouclier canadien CIRA). Liens directs vers bgp.he.net et Cloudflare Radar."],
    stale_default: ["Canadian network snapshot is unavailable or older than 2 hours.", "L'instantané réseau canadien est indisponible ou date de plus de 2 heures."],
    kpi_heading: ["Canadian Network Summary", "Résumé réseau canadien"],
    kpi_asns: ["CA Announced ASNs", "ASN canadiens annoncés"],
    kpi_prefixes: ["CA Prefixes (v4 / v6)", "Préfixes CA (v4 / v6)"],
    kpi_atlas: ["RIPE Atlas CA Probes", "Sondes RIPE Atlas CA"],
    kpi_dns: [".ca DNS / DNSSEC", "DNS / DNSSEC .ca"],
    kpi_events: ["7d Anomalies (IODA/Radar)", "Anomalies 7 j (IODA/Radar)"],
    portals_heading: ["Open Network Intelligence Portals", "Portails ouverts d'intelligence réseau"],
    portals_note: ["Direct country-level views (bgp.he.net is link-only and never scraped).", "Vues nationales directes (bgp.he.net en lien direct uniquement, jamais moissonné)."],
    portal_radar_desc: ["Traffic, DNS, RPKI, BGP leaks & outages", "Trafic, DNS, RPKI, fuites BGP et pannes"],
    portal_he_desc: ["Hurricane Electric BGP Toolkit (link-only)", "Boîte à outils BGP Hurricane Electric (lien direct)"],
    portal_ioda_desc: ["Georgia Tech macroscopic outage signals", "Signaux de pannes macroscopiques (Georgia Tech)"],
    portal_atlas_desc: ["Live probes & anchors across Canadian ISPs", "Sondes et ancres actives chez les FAI canadiens"],
    portal_tools_desc: ["Global routing table & ASN directory", "Table de routage mondiale et répertoire ASN"],
    dns_heading: [".ca DNS & DNSSEC Resolver Health", "Santé des résolveurs DNS et DNSSEC .ca"],
    dns_note: ["Checked every 15 minutes via unauthenticated DoH (JSON + CIRA RFC 8484 wireformat).", "Vérifié toutes les 15 min via DoH sans authentification (JSON + format binaire RFC 8484 CIRA)."],
    vendor_dns_heading: ["Monitored Service Host DNS & DNSSEC", "DNS et DNSSEC des hôtes de services surveillés"],
    vendor_dns_note: ["Staggered DoH A/DNSSEC verification across monitored vendor hostnames (1.1.1.1 & 8.8.8.8).", "Vérification DoH A/DNSSEC décalée des noms d'hôte des fournisseurs surveillés (1.1.1.1 et 8.8.8.8)."],
    radar_heading: ["Cloudflare Radar Canada Overview", "Aperçu Canada Cloudflare Radar"],
    radar_loading: ["Loading Radar integration status\u2026", "Chargement de l'état Cloudflare Radar\u2026"],
    isp_heading: ["Canadian ISP & Backbone BGP Directory", "Répertoire BGP des FAI et dorsales du Canada"],
    direct_feed_label: ["Feeds:", "Flux :"],
    tier_all: ["All", "Tous"],
    tier_national: ["National Backbones", "Dorsales nationales"],
    tier_regional: ["Regional Carriers", "Opérateurs régionaux"],
    tier_independent: ["Independent ISPs", "FAI indépendants"],
    tier_satellite_infra: ["Satellite & CA Infra", "Satellite et infra CA"],
    label_search: ["Search", "Recherche"],
    search_placeholder: ["ISP, ASN (AS5769), region, or holder", "FAI, ASN (AS5769), région ou titulaire"],
    btn_filters: ["Filters", "Filtres"],
    btn_refresh: ["Refresh", "Actualiser"],
    loading_short: ["Loading networks\u2026", "Chargement des réseaux\u2026"],
    btn_export_csv: ["Export CSV", "Exporter CSV"],
    btn_export_json: ["Export JSON", "Exporter JSON"],
    events_heading: ["Recent Canadian Network & BGP Anomalies", "Anomalies réseau et BGP récentes (Canada)"],
    ixp_heading: ["Canadian Internet Exchange Points (PeeringDB)", "Points d'échange Internet canadiens (PeeringDB)"],
    ixp_note: ["Refreshed daily from PeeringDB public API.", "Actualisé quotidiennement depuis l'API publique PeeringDB."],
    collectors_heading: ["Collector Health & Cadence", "État et cadence des collecteurs"],
    footer_last_update: ["Last network snapshot:", "Dernier instantané réseau :"],
    footer_attribution: ["Attribution & Open Data:", "Attribution et données ouvertes :"],
    footer_privacy_label: ["Privacy:", "Confidentialité :"],
    footer_privacy_body: ["This dashboard uses cookieless Cloudflare Web Analytics. No tracking cookies or personal data are collected.", "Ce tableau de bord utilise Cloudflare Web Analytics sans témoins. Aucun témoin de suivi ni donnée personnelle n'est recueilli."]
  };

  function applyTranslations() {
    document.documentElement.lang = isFr() ? "fr-CA" : "en";
    document.title = t("EyeEh — Canadian Network & BGP Health", "EyeEh — Santé réseau et BGP du Canada");
    for (var i = 0; i < refs.langBtns.length; i += 1) {
      refs.langBtns[i].setAttribute(
        "aria-pressed",
        refs.langBtns[i].getAttribute("data-lang-choice") === state.lang ? "true" : "false"
      );
    }
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var j = 0; j < nodes.length; j += 1) {
      var key = nodes[j].getAttribute("data-i18n");
      if (key && I18N[key]) nodes[j].textContent = t(I18N[key][0], I18N[key][1]);
    }
    var ariaNodes = document.querySelectorAll("[data-i18n-aria]");
    for (var a = 0; a < ariaNodes.length; a += 1) {
      var aKey = ariaNodes[a].getAttribute("data-i18n-aria");
      if (aKey && I18N[aKey]) ariaNodes[a].setAttribute("aria-label", t(I18N[aKey][0], I18N[aKey][1]));
    }
    var phNodes = document.querySelectorAll("[data-i18n-placeholder]");
    for (var p = 0; p < phNodes.length; p += 1) {
      var pKey = phNodes[p].getAttribute("data-i18n-placeholder");
      if (pKey && I18N[pKey]) phNodes[p].setAttribute("placeholder", t(I18N[pKey][0], I18N[pKey][1]));
    }
    if (refs.searchInput) {
      refs.searchInput.setAttribute(
        "placeholder",
        t("ISP, ASN (AS5769), region, or holder", "FAI, ASN (AS5769), région ou titulaire")
      );
    }
    if (state.payload) {
      renderAll();
    } else if (state.loadError) {
      renderInitializingState();
    }
    if (refs.pollStatus && !document.hidden) {
      refs.pollStatus.textContent = t(
        "Auto-refreshing every ~5m (pauses when tab is hidden).",
        "Actualisation auto toutes les ~5 min (pause si l'onglet est masqué)."
      );
    } else if (refs.pollStatus) {
      refs.pollStatus.textContent = t(
        "Auto-refresh paused while tab is hidden.",
        "Actualisation auto en pause lorsque l'onglet est masqué."
      );
    }
  }

  function renderInitializingState() {
    refs.banner.setAttribute("data-tone", "unknown");
    refs.bannerTitle.textContent = t(
      "Canadian Network Snapshot Initializing",
      "Instantané réseau canadien en cours d'initialisation"
    );
    refs.bannerDetail.textContent = t(
      "data.eyeeh.ca/v1/network-ca.json is not yet published. Direct portal links to Cloudflare Radar, bgp.he.net, IODA, RIPE Atlas, and bgp.tools remain active below.",
      "data.eyeeh.ca/v1/network-ca.json n'est pas encore publié. Les liens directs vers Radar, bgp.he.net, IODA, RIPE Atlas et bgp.tools restent actifs."
    );
    refs.staleBanner.hidden = false;
    renderRadarPanel({ status: "token_required" });
  }

  function renderSummaryAndBanner(data) {
    var s = data.summary || {};
    var cs = data.country_stats || null;
    var atlas = data.atlas_summary || null;

    refs.kpiAsns.textContent = cs && isFiniteNum(cs.asns_ris) ? formatNumber(cs.asns_ris, state.lang) : "\u2014";
    refs.kpiPrefixes.textContent = cs && isFiniteNum(cs.v4_prefixes_ris)
      ? formatNumber(cs.v4_prefixes_ris, state.lang) + " / " + formatNumber(cs.v6_prefixes_ris, state.lang)
      : "\u2014";
    if (atlas && isFiniteNum(atlas.connected_total)) {
      var discTotal = isFiniteNum(atlas.disconnected_total) ? atlas.disconnected_total : 0;
      refs.kpiAtlas.textContent =
        formatNumber(atlas.connected_total, state.lang) + " / " + formatNumber(atlas.connected_total + discTotal, state.lang);
    } else {
      refs.kpiAtlas.textContent = "\u2014";
    }
    refs.kpiDns.textContent = (isFiniteNum(s.dns_healthy) && isFiniteNum(s.dns_total))
      ? s.dns_healthy + "/" + s.dns_total
      : "\u2014";
    refs.kpiEvents.textContent = isFiniteNum(s.recent_events) ? String(s.recent_events) : "0";

    var tone = "operational";
    var title = t("Canadian Network Telemetry Nominal", "Télémétrie réseau canadienne nominale");
    var detail = t(
      (s.networks_operational || 0) + " of " + (s.networks_total || 0) + " tracked Canadian ASNs reporting normal BGP visibility and " + (s.dns_healthy || 0) + "/" + (s.dns_total || 0) + " .ca DNS resolvers healthy.",
      (s.networks_operational || 0) + " sur " + (s.networks_total || 0) + " ASN canadiens suivis affichent une visibilité BGP normale et " + (s.dns_healthy || 0) + "/" + (s.dns_total || 0) + " résolveurs DNS .ca sains."
    );
    if ((s.networks_impacted || 0) > 0) {
      tone = "degraded";
      title = t("Canadian Network Anomaly Detected", "Anomalie réseau canadienne détectée");
      detail = t(
        s.networks_impacted + " tracked Canadian ASN(s) showing degraded BGP visibility vs 6h baseline. Verify via Radar, RIPEstat, or bgp.he.net below.",
        s.networks_impacted + " ASN canadien(s) suivi(s) présentent une visibilité BGP dégradée par rapport à la référence 6 h."
      );
    } else if ((s.networks_operational || 0) === 0) {
      tone = "unknown";
      title = t("Canadian Network Telemetry Initializing", "Initialisation de la télémétrie réseau canadienne");
      detail = t(
        "Open BGP, DNSSEC, IODA, and RIPE Atlas collectors populate on staggered cycles to preserve free-tier bounds.",
        "Les collecteurs ouverts BGP, DNSSEC, IODA et RIPE Atlas s'exécutent en cycles décalés."
      );
    }
    refs.banner.setAttribute("data-tone", tone);
    refs.bannerGlyph.textContent = statusMeta(tone).glyph;
    refs.bannerTitle.textContent = title;
    refs.bannerDetail.textContent = detail;

    var genMs = Date.parse(String(data.generated_at || ""));
    var stale = !Number.isFinite(genMs) || (Date.now() - genMs) > STALE_THRESHOLD_MS;
    refs.staleBanner.hidden = !stale;
    if (stale && refs.staleBannerText) {
      if (Number.isFinite(genMs)) {
        var ageMins = Math.max(0, Math.floor((Date.now() - genMs) / 60000));
        var ageLabel = ageMins < 60
          ? (isFr() ? "il y a " + ageMins + " min" : ageMins + "m ago")
          : (isFr() ? "il y a " + Math.floor(ageMins / 60) + " h" : Math.floor(ageMins / 60) + "h ago");
        refs.staleBannerText.textContent = t(
          "Canadian network snapshot may be stale (generated " + ageLabel + ").",
          "L'instantané réseau canadien peut être obsolète (généré " + ageLabel + ")."
        );
      } else {
        refs.staleBannerText.textContent = t(I18N.stale_default[0], I18N.stale_default[1]);
      }
    }
    if (Number.isFinite(genMs)) {
      refs.lastUpdated.textContent = formatTimestamp(data.generated_at);
      refs.lastUpdated.setAttribute("datetime", String(data.generated_at));
    } else {
      refs.lastUpdated.textContent = "\u2014";
      refs.lastUpdated.removeAttribute("datetime");
    }
  }

  function renderDnsGrid(resolvers) {
    clearNode(refs.dnsGrid);
    if (!Array.isArray(resolvers) || resolvers.length === 0) {
      refs.dnsGrid.appendChild(el("p", { class: "empty-state" }, t("No DNS probe data yet.", "Aucune donnée DNS pour l'instant.")));
      return;
    }
    for (var i = 0; i < resolvers.length; i += 1) {
      var r = resolvers[i];
      var meta = statusMeta(r.status);
      var badges = [
        el("span", { class: "net-chip" }, r.protocol === "doh_wire" ? "RFC 8484 DoH" : "DoH JSON"),
        el("span", { class: "net-chip" }, "." + r.target_qname + " " + r.target_qtype)
      ];
      if (r.dnssec_ad === true) {
        badges.push(el("span", { class: "net-chip latency-chip--fast" }, "DNSSEC AD"));
      }
      if (isFiniteNum(r.latency_ms)) {
        badges.push(el("span", { class: "net-chip " + (r.latency_ms < 300 ? "latency-chip--fast" : r.latency_ms <= 800 ? "latency-chip--elevated" : "latency-chip--slow") }, r.latency_ms + "ms"));
      }
      refs.dnsGrid.appendChild(
        el("article", { class: "card dns-card" }, [
          el("div", { class: "service-card-head" }, [
            el("h3", { class: "service-name" }, String(r.label || "")),
            el("span", { class: "status-pill " + meta.cls }, [
              el("span", { class: "status-dot", "aria-hidden": "true" }),
              t(meta.en, meta.fr)
            ])
          ]),
          el("div", { class: "card-network-row" }, badges),
          el("p", { class: "service-meta-line" }, r.status_detail || "\u2014"),
          el("p", { class: "service-meta-line" }, r.checked_at ? t("Checked: ", "Vérifié : ") + formatTimestamp(r.checked_at) : t("Awaiting first check", "En attente du premier contrôle"))
        ])
      );
    }
  }

  function buildRadarLinksRow() {
    return el("div", { class: "service-card-actions" }, [
      el("a", { class: "btn btn-small btn-secondary ext-link", href: "https://radar.cloudflare.com/ca", target: "_blank", rel: "noopener noreferrer" }, [t("Open Radar Canada", "Ouvrir Radar Canada"), extHintNode()]),
      el("a", { class: "btn btn-small btn-secondary ext-link", href: "https://radar.cloudflare.com/routing/bgp", target: "_blank", rel: "noopener noreferrer" }, [t("Radar BGP Dashboard", "Tableau BGP Radar"), extHintNode()]),
      el("a", { class: "btn btn-small btn-secondary ext-link", href: "https://radar.cloudflare.com/dns", target: "_blank", rel: "noopener noreferrer" }, [t("Radar DNS Insights", "Aperçus DNS Radar"), extHintNode()])
    ]);
  }

  function renderRadarPanel(radar) {
    clearNode(refs.radarPanel);
    if (!radar || radar.status === "token_required") {
      refs.radarPill.textContent = t("Link-only", "Lien direct");
      refs.radarPanel.appendChild(
        el("p", { class: "incident-summary" }, t(
          "Live Cloudflare Radar API ingestion is optional and not yet enabled. In the meantime, EyeEh publishes live keyless Canadian BGP, outage, probe, IXP, and DNSSEC telemetry from RIPEstat, IODA, RIPE Atlas, PeeringDB, and DoH.",
          "L'ingestion directe de l'API Cloudflare Radar est facultative et pas encore activée. En attendant, EyeEh publie les données en direct depuis RIPEstat, IODA, RIPE Atlas, PeeringDB et DoH."
        ))
      );
      refs.radarPanel.appendChild(buildRadarLinksRow());
      return;
    }
    if (radar.status === "error") {
      refs.radarPill.textContent = t("Error", "Erreur");
      refs.radarPanel.appendChild(el("p", { class: "empty-state" }, String(radar.note || t("Radar API unavailable.", "API Radar indisponible."))));
      refs.radarPanel.appendChild(buildRadarLinksRow());
      return;
    }
    refs.radarPill.textContent = t("Live \u00B7 CC BY-NC 4.0", "En direct \u00B7 CC BY-NC 4.0");
    refs.radarPanel.appendChild(
      el("div", { class: "kpi-strip" }, [
        el("div", { class: "kpi-card" }, [
          el("span", { class: "kpi-label" }, t("DNSSEC Share", "Part DNSSEC")),
          el("span", { class: "kpi-value" }, isFiniteNum(radar.dnssec_pct) ? radar.dnssec_pct + "%" : "\u2014")
        ]),
        el("div", { class: "kpi-card" }, [
          el("span", { class: "kpi-label" }, t("DNS NOERROR", "DNS NOERROR")),
          el("span", { class: "kpi-value" }, isFiniteNum(radar.dns_noerror_pct) ? radar.dns_noerror_pct + "%" : "\u2014")
        ]),
        el("div", { class: "kpi-card" }, [
          el("span", { class: "kpi-label" }, t("Outages (7d)", "Pannes (7 j)")),
          el("span", { class: "kpi-value" }, isFiniteNum(radar.outage_count_7d) ? String(radar.outage_count_7d) : "\u2014")
        ]),
        el("div", { class: "kpi-card" }, [
          el("span", { class: "kpi-label" }, t("BGP Hijacks (7d)", "Détournements BGP (7 j)")),
          el("span", { class: "kpi-value" }, isFiniteNum(radar.hijack_events_7d) ? String(radar.hijack_events_7d) : "\u2014")
        ])
      ])
    );
  }

  function filteredNetworks() {
    var list = (state.payload && Array.isArray(state.payload.networks)) ? state.payload.networks : [];
    var q = state.query.trim().toLowerCase();
    var tierOrder = { national: 0, regional: 1, independent: 2, satellite_infra: 3 };
    return list.filter(function (n) {
      if (state.tier !== "all" && n.tier !== state.tier) return false;
      if (q) {
        var hay = ["AS" + n.asn, String(n.asn), n.name || "", n.holder || "", n.region || "", n.tier || ""].join(" ").toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    }).sort(function (a, b) {
      var dir = state.sortDir === "desc" ? -1 : 1;
      if (state.sortCol === "asn") return ((a.asn || 0) - (b.asn || 0)) * dir;
      if (state.sortCol === "name") return String(a.name || "").localeCompare(String(b.name || "")) * dir;
      if (state.sortCol === "atlas") {
        var aa = isFiniteNum(a.atlas_probes_connected) ? a.atlas_probes_connected : null;
        var ab = isFiniteNum(b.atlas_probes_connected) ? b.atlas_probes_connected : null;
        if (aa === null && ab === null) return 0;
        if (aa === null) return 1;
        if (ab === null) return -1;
        return (aa - ab) * dir;
      }
      if (state.sortCol === "ioda") {
        var ia = isFiniteNum(a.ioda_bgp_latest) ? a.ioda_bgp_latest : null;
        var ib = isFiniteNum(b.ioda_bgp_latest) ? b.ioda_bgp_latest : null;
        if (ia === null && ib === null) return 0;
        if (ia === null) return 1;
        if (ib === null) return -1;
        return (ia - ib) * dir;
      }
      var ta = Object.prototype.hasOwnProperty.call(tierOrder, a.tier) ? tierOrder[a.tier] : 9;
      var tb = Object.prototype.hasOwnProperty.call(tierOrder, b.tier) ? tierOrder[b.tier] : 9;
      var diff = ta - tb;
      return diff !== 0 ? diff * dir : (a.asn || 0) - (b.asn || 0);
    });
  }

  function renderIspTable() {
    clearNode(refs.ispTableWrap);
    var rowsData = filteredNetworks();
    var total = (state.payload && Array.isArray(state.payload.networks)) ? state.payload.networks.length : 0;
    refs.ispCount.textContent = t(
      "Showing " + rowsData.length + " of " + total + " Canadian ASNs",
      "Affichage de " + rowsData.length + " sur " + total + " ASN canadiens"
    );
    refs.exportCsvBtn.disabled = rowsData.length === 0;
    refs.exportJsonBtn.disabled = rowsData.length === 0;

    if (rowsData.length === 0) {
      refs.ispTableWrap.appendChild(el("p", { class: "empty-state" }, t("No Canadian networks match the current filter.", "Aucun réseau canadien ne correspond au filtre.")));
      return;
    }

    var cols = [
      ["name", t("Network / ASN", "Réseau / ASN")],
      ["tier", t("Tier / Region", "Catégorie / Région")],
      ["status", t("BGP Health", "Santé BGP")],
      ["ioda", t("IODA /24s (BGP / Ping)", "/24 IODA (BGP / Ping)")],
      ["prefixes", t("RIPEstat Prefixes & RIS", "Préfixes RIPEstat et RIS")],
      ["atlas", t("RIPE Atlas CA", "RIPE Atlas CA")],
      ["links", t("External Tools", "Outils externes")]
    ];

    var headCells = cols.map(function (c) {
      var sortable = c[0] === "name" || c[0] === "tier" || c[0] === "ioda" || c[0] === "atlas";
      if (!sortable) return el("th", { scope: "col" }, c[1]);
      var active = state.sortCol === c[0];
      return el("th", {
        scope: "col",
        "aria-sort": active ? (state.sortDir === "asc" ? "ascending" : "descending") : "none"
      }, el("button", { type: "button", class: "sort-btn", "data-sort-col": c[0] }, c[1]));
    });

    var bodyRows = rowsData.map(function (n) {
      var meta = statusMeta(n.status);
      var iodaBgp = isFiniteNum(n.ioda_bgp_latest) ? formatNumber(Math.round(n.ioda_bgp_latest), state.lang) : "\u2014";
      var iodaPing = isFiniteNum(n.ioda_ping_latest) ? formatNumber(Math.round(n.ioda_ping_latest), state.lang) : "\u2014";
      var deltaStr = isFiniteNum(n.ioda_bgp_delta_pct)
        ? " (" + (n.ioda_bgp_delta_pct > 0 ? "+" : "") + n.ioda_bgp_delta_pct + "%)"
        : "";
      var prefixStr = (isFiniteNum(n.v4_prefixes_ris) || isFiniteNum(n.v6_prefixes_ris))
        ? (formatNumber(n.v4_prefixes_ris, state.lang) + " v4 / " + formatNumber(n.v6_prefixes_ris, state.lang) + " v6")
        : (n.announced === true ? t("Announced", "Annoncé") : n.announced === false ? t("Not announced", "Non annoncé") : "\u2014");
      var risStr = (isFiniteNum(n.ris_peers_v4_seeing) && isFiniteNum(n.ris_peers_v4_total))
        ? " \u00B7 " + n.ris_peers_v4_seeing + "/" + n.ris_peers_v4_total + t(" peers", " pairs")
        : "";
      var atlasStr = isFiniteNum(n.atlas_probes_connected)
        ? n.atlas_probes_connected + t(" up", " actives") + (isFiniteNum(n.atlas_probes_disconnected) && n.atlas_probes_disconnected > 0 ? " / " + n.atlas_probes_disconnected + t(" down", " hors ligne") : "") + (isFiniteNum(n.atlas_anchors) && n.atlas_anchors > 0 ? " \u00B7 " + n.atlas_anchors + (n.atlas_anchors === 1 ? t(" anchor", " ancre") : t(" anchors", " ancres")) : "")
        : "\u2014";
      var links = n.links || {};
      var toolLinks = [];
      var moreLinks = [];
      var linkDefs = [
        ["radar", "Radar"],
        ["bgp_he", "bgp.he.net"],
        ["ripestat", "RIPEstat"],
        ["ioda", "IODA"],
        ["peeringdb", "PeeringDB"],
        ["bgp_tools", "bgp.tools"]
      ];
      for (var k = 0; k < linkDefs.length; k += 1) {
        var safeUrl = safeHttpsUrl(links[linkDefs[k][0]]);
        if (safeUrl) {
          var aNode = el("a", {
            href: safeUrl,
            target: "_blank",
            rel: "noopener noreferrer",
            class: "net-chip asn-link"
          }, [
            linkDefs[k][1],
            el("span", { class: "visually-hidden" }, " AS" + n.asn),
            extHintNode()
          ]);
          if (k < 2) {
            toolLinks.push(aNode);
          } else {
            moreLinks.push(aNode);
          }
        }
      }
      if (moreLinks.length > 0) {
        toolLinks.push(
          el("details", { class: "net-more-details" }, [
            el("summary", { class: "net-chip asn-link" }, t("More \u25BE", "Plus \u25BE")),
            el("div", { class: "net-more-menu" }, moreLinks)
          ])
        );
      }

      var thAttrs = { scope: "row" };
      var mobileLabels = {
        tier: t("Tier / Region", "Catégorie / Région"),
        status: t("BGP Health", "Santé BGP"),
        ioda: t("IODA /24s (BGP / Ping)", "/24 IODA (BGP / Ping)"),
        prefixes: t("RIPEstat Prefixes & RIS", "Préfixes RIPEstat et RIS"),
        atlas: t("RIPE Atlas CA", "RIPE Atlas CA"),
        links: t("External Tools", "Outils externes")
      };

      return el("tr", null, [
        el("th", thAttrs, [
          el("div", null, String(n.name || ("AS" + n.asn))),
          el("div", { class: "service-meta-line net-mono" }, "AS" + n.asn + (n.holder ? " \u00B7 " + n.holder : ""))
        ]),
        el("td", { "data-label": mobileLabels.tier }, [
          el("div", null, tierLabel(n.tier)),
          el("div", { class: "service-meta-line" }, String(n.region || ""))
        ]),
        el("td", { "data-label": mobileLabels.status }, el("span", { class: "status-pill " + meta.cls, title: n.status_detail || "" }, [
          el("span", { class: "status-dot", "aria-hidden": "true" }),
          t(meta.en, meta.fr)
        ])),
        el("td", { "data-label": mobileLabels.ioda, class: "net-mono" }, iodaBgp + " / " + iodaPing + deltaStr),
        el("td", { "data-label": mobileLabels.prefixes, class: "net-mono" }, prefixStr + risStr),
        el("td", { "data-label": mobileLabels.atlas, class: "net-mono" }, atlasStr),
        el("td", { "data-label": mobileLabels.links }, el("div", { class: "card-network-row" }, toolLinks))
      ]);
    });

    refs.ispTableWrap.appendChild(
      el("table", { class: "service-table service-table--compact service-table--responsive" }, [
        el("thead", null, el("tr", null, headCells)),
        el("tbody", null, bodyRows)
      ])
    );
  }

  function renderVendorDns(entries) {
    if (!refs.vendorDnsWrap) return;
    clearNode(refs.vendorDnsWrap);
    var list = Array.isArray(entries) ? entries : [];
    var stats = summarizeVendorDns(list);
    if (refs.vendorDnsSummary) {
      if (stats.total > 0) {
        refs.vendorDnsSummary.textContent = t(
          stats.operational + "/" + stats.total + " hostnames NOERROR · " + stats.dnssec + " DNSSEC AD validated (staggered 1.1.1.1 / 8.8.8.8 DoH)",
          stats.operational + "/" + stats.total + " hôtes NOERROR · " + stats.dnssec + " validés DNSSEC AD (DoH décalé 1.1.1.1 / 8.8.8.8)"
        );
      } else {
        refs.vendorDnsSummary.textContent = t(I18N.vendor_dns_note[0], I18N.vendor_dns_note[1]);
      }
    }
    if (list.length === 0) {
      refs.vendorDnsWrap.appendChild(
        el("p", { class: "empty-state" }, t("Staggered vendor DoH hostname checks populate on idle cycles.", "Les vérifications DoH décalées des hôtes fournisseurs se remplissent lors des cycles inactifs."))
      );
      return;
    }
    var cols = [
      t("Service", "Service"),
      t("Target Host", "Hôte cible"),
      t("Resolver", "Résolveur"),
      t("DNS Status", "État DNS"),
      t("DNSSEC AD", "DNSSEC AD"),
      t("Latency", "Latence"),
      t("Checked", "Vérifié")
    ];
    var rows = list.map(function (v) {
      var meta = statusMeta(v.status);
      var rcodeLabel = v.dns_status === 0 ? "NOERROR" : (isFiniteNum(v.dns_status) ? "RCODE " + v.dns_status : "\u2014");
      var ansStr = isFiniteNum(v.answer_count) ? v.answer_count + " A" : "\u2014";
      var ttlStr = isFiniteNum(v.ttl_min) ? "TTL " + v.ttl_min + "s" : "";
      return el("tr", null, [
        el("th", { scope: "row", class: "net-mono" }, String(v.slug || "")),
        el("td", { "data-label": cols[1], class: "net-mono" }, String(v.host || "")),
        el("td", { "data-label": cols[2] }, v.resolver === "google_8888" ? "Google 8.8.8.8" : "Cloudflare 1.1.1.1"),
        el("td", { "data-label": cols[3] }, el("span", { class: "status-pill " + meta.cls }, [
          el("span", { class: "status-dot", "aria-hidden": "true" }),
          rcodeLabel + " (" + ansStr + ")"
        ])),
        el("td", { "data-label": cols[4] }, v.dnssec_ad === true
          ? el("span", { class: "net-chip latency-chip--fast" }, "AD = 1" + (ttlStr ? " · " + ttlStr : ""))
          : (v.dnssec_ad === false ? el("span", { class: "net-chip" }, "AD = 0" + (ttlStr ? " · " + ttlStr : "")) : "\u2014")),
        el("td", { "data-label": cols[5], class: "net-mono" }, isFiniteNum(v.latency_ms) ? v.latency_ms + "ms" : "\u2014"),
        el("td", { "data-label": cols[6] }, v.checked_at ? formatTimestamp(v.checked_at) : "\u2014")
      ]);
    });
    refs.vendorDnsWrap.appendChild(
      el("table", { class: "service-table service-table--compact service-table--responsive" }, [
        el("thead", null, el("tr", null, cols.map(function (c) { return el("th", { scope: "col" }, c); }))),
        el("tbody", null, rows)
      ])
    );
  }

  function renderEvents(events) {
    clearNode(refs.eventsList);
    var list = Array.isArray(events) ? events : [];
    refs.eventsCount.textContent = list.length + (list.length === 1 ? t(" event", " événement") : t(" events", " événements"));
    if (list.length === 0) {
      refs.eventsList.appendChild(el("p", { class: "empty-state" }, t("No Canadian BGP or outage anomalies recorded in the last 7 days.", "Aucune anomalie BGP ou panne canadienne enregistrée au cours des 7 derniers jours.")));
      return;
    }
    for (var i = 0; i < list.length; i += 1) {
      var e = list[i];
      var sev = safeSeverity(e.severity);
      var sevLabel = SEVERITY_LABELS[sev];
      var safeRef = safeHttpsUrl(e.reference_url);
      refs.eventsList.appendChild(
        el("article", { class: "breach-card breach-card--" + sev }, [
          el("div", { class: "incident-head" }, [
            el("h3", { class: "incident-title" }, String(e.title || "")),
            el("div", { class: "card-network-row" }, [
              el("span", { class: "source-pill" }, String(e.source || "").toUpperCase()),
              el("span", { class: "sev-pill sev-pill--" + sev }, t(sevLabel.en, sevLabel.fr))
            ])
          ]),
          el("p", { class: "incident-meta" }, [
            String(e.entity_name || ""),
            " \u00B7 ",
            formatTimestamp(e.started_at),
            e.ended_at ? " \u2192 " + formatTimestamp(e.ended_at) : t(" \u00B7 ongoing", " \u00B7 en cours")
          ]),
          el("p", { class: "incident-summary" }, String(e.summary || "")),
          safeRef ? el("p", { class: "incident-meta" }, el("a", { href: safeRef, target: "_blank", rel: "noopener noreferrer", class: "ext-link" }, [
            t("Inspect telemetry source", "Consulter la source"),
            el("span", { class: "visually-hidden" }, " (" + String(e.entity_name || "") + ")"),
            extHintNode()
          ])) : null
        ])
      );
    }
  }

  function renderIxps(ixps) {
    clearNode(refs.ixpWrap);
    var list = Array.isArray(ixps) ? ixps : [];
    if (list.length === 0) {
      refs.ixpWrap.appendChild(el("p", { class: "empty-state" }, t("PeeringDB Canadian IXP table is awaiting daily sync.", "Le tableau des IXP canadiens (PeeringDB) attend la synchronisation quotidienne.")));
      return;
    }
    var colCity = t("City", "Ville");
    var colNets = t("Networks", "Réseaux");
    var rows = list.map(function (ix) {
      var safeSite = safeHttpsUrl(ix.website);
      return el("tr", null, [
        el("th", { scope: "row" }, safeSite ? el("a", { href: safeSite, target: "_blank", rel: "noopener noreferrer", class: "ext-link" }, [String(ix.name || ""), extHintNode()]) : String(ix.name || "")),
        el("td", { "data-label": colCity }, String(ix.city || "\u2014")),
        el("td", { "data-label": colNets, class: "net-mono" }, formatNumber(ix.net_count, state.lang))
      ]);
    });
    refs.ixpWrap.appendChild(
      el("table", { class: "service-table service-table--compact service-table--responsive" }, [
        el("thead", null, el("tr", null, [
          el("th", { scope: "col" }, t("Exchange Point", "Point d'échange")),
          el("th", { scope: "col" }, colCity),
          el("th", { scope: "col" }, colNets)
        ])),
        el("tbody", null, rows)
      ])
    );
  }

  function renderCollectors(collectors) {
    clearNode(refs.collectorsGrid);
    var list = Array.isArray(collectors) ? collectors : [];
    for (var i = 0; i < list.length; i += 1) {
      var c = list[i];
      var hasStatus = isFiniteNum(c.last_status);
      var ok = hasStatus && c.last_status >= 200 && c.last_status < 300 && c.last_status !== 207;
      var partial = hasStatus && c.last_status === 207;
      var dotCls = !hasStatus
        ? "health-dot"
        : (ok ? "health-dot health-dot--ok" : (partial ? "health-dot health-dot--warn" : "health-dot health-dot--err"));
      var statusLabelText = !hasStatus
        ? t("Pending", "En attente")
        : (partial ? t("Partial failure (HTTP 207)", "Échec partiel (HTTP 207)") : "HTTP " + c.last_status);
      refs.collectorsGrid.appendChild(
        el("div", { class: "health-item", role: "listitem" }, [
          el("div", null, [
            el("div", null, String(c.name || "")),
            el("div", { class: "service-meta-line" }, c.last_synced_at ? formatTimestamp(c.last_synced_at) : t("Pending", "En attente"))
          ]),
          el("span", { class: dotCls, title: statusLabelText, "aria-label": statusLabelText, role: "img" })
        ])
      );
    }
  }

  function renderAll() {
    if (!state.payload) return;
    renderSummaryAndBanner(state.payload);
    renderDnsGrid(state.payload.dns_resolvers);
    renderVendorDns(state.payload.vendor_dns);
    renderRadarPanel(state.payload.radar);
    renderIspTable();
    renderEvents(state.payload.events);
    renderIxps(state.payload.ixps);
    renderCollectors(state.payload.collectors);
  }

  function triggerDownload(content, filename, mime) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.setAttribute("href", url);
    a.setAttribute("download", filename);
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function scheduleNextPoll(overrideMs) {
    if (state.pollTimer !== null) window.clearTimeout(state.pollTimer);
    if (document.hidden) {
      refs.pollStatus.textContent = t(
        "Auto-refresh paused while tab is hidden.",
        "Actualisation auto en pause lorsque l'onglet est masqué."
      );
      return;
    }
    var wait = typeof overrideMs === "number" && overrideMs >= 0
      ? Math.round(overrideMs)
      : BASE_POLL_MS + Math.floor(Math.random() * POLL_JITTER_MS);
    var mins = Math.max(1, Math.round(wait / 60000));
    refs.pollStatus.textContent = t(
      "Auto-refreshing every ~" + mins + "m (pauses when tab is hidden).",
      "Actualisation auto toutes les ~" + mins + " min (pause si l'onglet est masqué)."
    );
    state.pollTimer = window.setTimeout(function () { fetchData(false); }, wait);
  }

  function fetchData(manual) {
    if (state.inFlight) return;
    state.inFlight = true;
    state.lastFetchAttemptMs = Date.now();
    if (manual) refs.refreshBtn.disabled = true;
    window.fetch(NETWORK_DATA_URL, { method: "GET" })
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        state.loadError = false;
        state.payload = data;
        renderAll();
        if (manual) {
          announce(t("Canadian network snapshot refreshed.", "Instantané réseau canadien actualisé."));
        }
      })
      .catch(function () {
        if (state.payload) {
          refs.staleBanner.hidden = false;
          if (refs.staleBannerText) {
            refs.staleBannerText.textContent = t(
              "Unable to refresh network snapshot — displaying previously loaded data.",
              "Impossible d'actualiser l'instantané réseau — affichage des données précédentes."
            );
          }
          if (manual) {
            announce(t("Unable to refresh network snapshot; keeping previous data.", "Impossible d'actualiser l'instantané; conservation des données précédentes."));
          }
        } else {
          state.loadError = true;
          renderInitializingState();
        }
      })
      .finally(function () {
        state.inFlight = false;
        if (manual) refs.refreshBtn.disabled = false;
        scheduleNextPoll();
      });
  }

  function init() {
    refs.langBtns = document.querySelectorAll(".lang-btn[data-lang-choice]");
    refs.themeBtns = document.querySelectorAll(".theme-btn[data-theme-choice]");
    refs.tierBtns = document.querySelectorAll(".cat-btn[data-tier]");
    refs.searchInput = getEl("isp-search");
    refs.refreshBtn = getEl("net-refresh-btn");
    refs.exportCsvBtn = getEl("net-export-csv-btn");
    refs.exportJsonBtn = getEl("net-export-json-btn");
    refs.banner = getEl("net-global-banner");
    refs.bannerGlyph = getEl("net-banner-glyph");
    refs.bannerTitle = getEl("net-banner-title");
    refs.bannerDetail = getEl("net-banner-detail");
    refs.staleBanner = getEl("net-stale-banner");
    refs.staleBannerText = getEl("net-stale-banner-text");
    refs.announcer = getEl("announcer");
    refs.kpiAsns = getEl("kpi-ca-asns");
    refs.kpiPrefixes = getEl("kpi-ca-prefixes");
    refs.kpiAtlas = getEl("kpi-atlas-probes");
    refs.kpiDns = getEl("kpi-dns-health");
    refs.kpiEvents = getEl("kpi-net-events");
    refs.dnsGrid = getEl("dns-grid");
    refs.vendorDnsSummary = getEl("vendor-dns-summary");
    refs.vendorDnsWrap = getEl("vendor-dns-wrap");
    refs.filtersToggle = getEl("net-filters-toggle");
    refs.filterDrawer = getEl("net-filter-drawer");
    refs.radarPanel = getEl("radar-panel");
    refs.radarPill = getEl("radar-status-pill");
    refs.ispCount = getEl("isp-results-count");
    refs.ispTableWrap = getEl("isp-table-wrap");
    refs.eventsList = getEl("network-events-list");
    refs.eventsCount = getEl("events-count");
    refs.ixpWrap = getEl("ixp-table-wrap");
    refs.collectorsGrid = getEl("net-collectors-grid");
    refs.lastUpdated = getEl("net-last-updated");
    refs.pollStatus = getEl("net-poll-status");

    state.lang = readStorage(LANG_STORAGE_KEY) === "fr" ? "fr" : "en";
    applyTheme(readStorage(THEME_STORAGE_KEY) || "system", false);
    applyTranslations();

    if (refs.filtersToggle && refs.filterDrawer) {
      refs.filtersToggle.addEventListener("click", function () {
        state.mobileDrawerOpen = !state.mobileDrawerOpen;
        var next = state.mobileDrawerOpen ? "true" : "false";
        refs.filtersToggle.setAttribute("aria-expanded", next);
        refs.filterDrawer.setAttribute("data-mobile-open", next);
      });
    }

    for (var l = 0; l < refs.langBtns.length; l += 1) {
      refs.langBtns[l].addEventListener("click", function (ev) {
        state.lang = ev.currentTarget.getAttribute("data-lang-choice") === "fr" ? "fr" : "en";
        writeStorage(LANG_STORAGE_KEY, state.lang === "en" ? null : state.lang);
        applyTranslations();
        announce(isFr() ? "Langue réglée sur français." : "Language set to English.");
      });
    }
    for (var th = 0; th < refs.themeBtns.length; th += 1) {
      refs.themeBtns[th].addEventListener("click", function (ev) {
        var c = ev.currentTarget.getAttribute("data-theme-choice");
        writeStorage(THEME_STORAGE_KEY, c === "system" ? null : c);
        applyTheme(c, true);
      });
    }
    for (var tb = 0; tb < refs.tierBtns.length; tb += 1) {
      refs.tierBtns[tb].addEventListener("click", function (ev) {
        state.tier = ev.currentTarget.getAttribute("data-tier") || "all";
        for (var k = 0; k < refs.tierBtns.length; k += 1) {
          refs.tierBtns[k].setAttribute("aria-pressed", refs.tierBtns[k].getAttribute("data-tier") === state.tier ? "true" : "false");
        }
        renderIspTable();
      });
    }
    refs.searchInput.addEventListener("input", function () {
      state.query = refs.searchInput.value;
      renderIspTable();
    });
    refs.ispTableWrap.addEventListener("click", function (ev) {
      var btn = ev.target instanceof Element ? ev.target.closest("[data-sort-col]") : null;
      if (!btn) return;
      var col = btn.getAttribute("data-sort-col");
      if (state.sortCol === col) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      else {
        state.sortCol = col;
        state.sortDir = col === "ioda" || col === "atlas" ? "desc" : "asc";
      }
      renderIspTable();
      announce(t("Sorted Canadian networks by " + col + " (" + state.sortDir + ").", "Réseaux triés par " + col + "."));
    });
    refs.refreshBtn.addEventListener("click", function () { fetchData(true); });
    refs.exportCsvBtn.addEventListener("click", function () {
      triggerDownload(buildNetworksCsv(filteredNetworks()), "eyeeh-canadian-networks.csv", "text/csv;charset=utf-8");
      announce(t("Exported Canadian networks CSV.", "CSV des réseaux canadiens exporté."));
    });
    refs.exportJsonBtn.addEventListener("click", function () {
      triggerDownload(JSON.stringify(filteredNetworks(), null, 2) + "\n", "eyeeh-canadian-networks.json", "application/json;charset=utf-8");
      announce(t("Exported Canadian networks JSON.", "JSON des réseaux canadiens exporté."));
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && document.activeElement === refs.searchInput && refs.searchInput.value) {
        refs.searchInput.value = "";
        state.query = "";
        renderIspTable();
        return;
      }
      if (ev.ctrlKey || ev.metaKey || ev.altKey || isTypingTarget(ev.target)) return;
      if (ev.key === "/") {
        ev.preventDefault();
        refs.searchInput.focus();
      } else if (ev.key === "r" || ev.key === "R") {
        ev.preventDefault();
        fetchData(true);
      }
    });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden && state.pollTimer !== null) {
        window.clearTimeout(state.pollTimer);
        state.pollTimer = null;
        refs.pollStatus.textContent = t(
          "Auto-refresh paused while tab is hidden.",
          "Actualisation auto en pause lorsque l'onglet est masqué."
        );
      } else if (!document.hidden) {
        var ageSinceFetch = state.lastFetchAttemptMs > 0
          ? Date.now() - state.lastFetchAttemptMs
          : BASE_POLL_MS;
        if (state.loadError || ageSinceFetch >= BASE_POLL_MS) {
          fetchData(false);
        } else {
          scheduleNextPoll(BASE_POLL_MS - ageSinceFetch);
        }
      }
    });

    fetchData(false);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
