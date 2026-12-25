(function () {
  "use strict";

  var BREACHES_URL = "https://data.eyeeh.ca/v1/breaches.json";
  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var STALE_THRESHOLD_MS = 6 * 60 * 60 * 1000;
  var PAGE_SIZE = 24;

  var CONTROL_OR_SLASH_RE = /[\u0000-\u001f\u007f\\]/;
  var SAFE_FRAGMENT_RE = /^#[A-Za-z0-9][A-Za-z0-9_-]*$/;
  var TAG_NAME_RE = /^[a-z][a-z0-9-]*$/i;
  var IPV4_LABEL_RE = /^(?:\d+|0x[0-9a-f]+)$/i;
  var CSV_FORMULA_RE = /^[=+\-@\t\r]/;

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

  var ALLOWED_CATS = {
    all: true,
    canadian: true,
    confirmed_breach: true,
    ransomware_claim: true,
    advisories_kev: true,
    news_report: true
  };

  var ALLOWED_SEVS = {
    all: true,
    critical: true,
    high: true,
    medium: true,
    low: true
  };

  var ALLOWED_SORTS = {
    reported: true,
    severity: true,
    pwn_count: true,
    breach_date: true
  };

  var SEVERITY_RANK = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1
  };

  var SOURCE_ORDER = [
    "ransomfeed",
    "ransomware_live",
    "hibp",
    "xposedornot",
    "ransomlook_leaks",
    "databreaches",
    "therecord",
    "cccs",
    "oipc_ab",
    "cisa_kev"
  ];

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

  var SOURCE_LABELS_FR = {
    hibp: "HIBP (CC BY 4.0)",
    xposedornot: "XposedOrNot",
    ransomfeed: "Ransomfeed",
    ransomware_live: "Ransomware.live",
    ransomlook_leaks: "RansomLook (CIRCL)",
    databreaches: "DataBreaches.net",
    therecord: "The Record",
    cccs: "Alerte CCC",
    oipc_ab: "OIPC Alberta",
    cisa_kev: "CISA KEV"
  };

  var VERIFICATION_META = {
    confirmed_breach: { label: "Confirmed Breach", labelFr: "Fuite confirmée", cls: "verif-pill--breach" },
    data_leak: { label: "Indexed Data Leak", labelFr: "Fuite indexée", cls: "verif-pill--leak" },
    ransomware_claim: { label: "Ransomware Claim (Unverified)", labelFr: "Allégation de rançongiciel (non vérifiée)", cls: "verif-pill--claim" },
    regulator_notice: { label: "Regulator Notice", labelFr: "Avis de régulateur", cls: "verif-pill--regulator" },
    cyber_advisory: { label: "Federal Advisory", labelFr: "Avis fédéral", cls: "verif-pill--advisory" },
    exploited_cve: { label: "Actively Exploited CVE", labelFr: "CVE activement exploitée", cls: "verif-pill--cve" },
    news_report: { label: "News Report", labelFr: "Article de presse", cls: "verif-pill--news" }
  };

  var I18N = {
    en: {
      doc_title: "EyeEh — Canadian Entity Breaches & Cyber Advisories",
      skip_to_main: "Skip to main content",
      tagline: "Canadian Breaches & Advisories",
      nav_primary: "Primary",
      nav_menu: "Menu",
      nav_status: "Status",
      nav_sectors: "Sectors",
      nav_network: "Network (CA)",
      nav_breaches: "Breaches",
      nav_knowledge: "Knowledge",
      nav_intelligence: "Intelligence",
      nav_builder: "Custom Builder",
      nav_feeds: "Feeds & Badges",
      lang_group: "Language",
      theme_group: "Color theme",
      theme_system: "System",
      theme_light: "Light",
      theme_dark: "Dark",
      page_heading: "Canadian Entity Breaches & Cyber Advisories",
      banner_title: "Canadian & Global Breach, Leak Claim & Cyber Advisory Feed",
      banner_detail: "Aggregated from 10 structured leak, ransomware, breach & cyber advisory feeds with cross-source deduplication and explicit verification labels. Threat-actor ransomware claims are unverified until confirmed by the victim or regulator.",
      stale_default: "Breach & advisory snapshot is unavailable or older than 6 hours.",
      stale_unreachable: "Unable to reach /v1/breaches.json right now. Verify incidents directly via the official source links below.",
      stale_age: "Breach & advisory snapshot may be stale (generated {age}). Verify critical notices directly with the source.",
      kpi_heading: "Breach & Advisory Summary",
      kpi_group: "Filter summary counts",
      kpi_canadian: "Canadian Entities",
      kpi_confirmed: "Breaches & Leaks",
      kpi_claims: "Ransomware Claims",
      kpi_advisories: "Advisories & KEVs",
      kpi_news: "News Reports",
      filter_heading: "Filter Breaches and Advisories",
      cat_group: "Filter by category",
      cat_all: "All",
      cat_canadian: "Canadian Entities",
      cat_confirmed: "Breaches & Leaks",
      cat_claims: "Ransomware Claims",
      cat_advisories: "Advisories & KEVs",
      cat_news: "News Reports",
      label_source: "Source",
      opt_src_all: "All 10 sources",
      opt_src_ransomfeed: "Ransomfeed (CA claims)",
      opt_src_ransomware_live: "Ransomware.live (CA claims)",
      opt_src_hibp: "Have I Been Pwned (CA)",
      opt_src_xposedornot: "XposedOrNot (CA)",
      opt_src_ransomlook_leaks: "CIRCL RansomLook (CA leaks)",
      opt_src_databreaches: "DataBreaches.net",
      opt_src_therecord: "The Record",
      opt_src_cccs: "CCCS Alerts (cyber.gc.ca)",
      opt_src_oipc_ab: "OIPC Alberta",
      opt_src_cisa_kev: "CISA KEV (Exploited CVEs)",
      label_severity: "Severity",
      opt_sev_all: "All severities",
      opt_sev_critical: "Critical",
      opt_sev_high: "High",
      opt_sev_medium: "Medium",
      opt_sev_low: "Low",
      label_sort: "Sort",
      opt_sort_reported: "Newest reported",
      opt_sort_severity: "Highest severity",
      opt_sort_pwn_count: "Most affected accounts",
      opt_sort_breach_date: "Breach date (newest)",
      label_corroborated: "Corroborated only",
      label_search: "Search",
      search_placeholder: "Filter by entity, domain, CVE, or data class",
      btn_refresh: "Refresh",
      btn_check_updates: "Check for updates",
      btn_report_breach: "Report a Breach",
      smb_tip_link: "Submit a Sanitized Breach Tip to EyeEh \u2192",
      btn_filters: "Filters",
      btn_filters_active: "Filters ({count})",
      btn_reset: "Reset filters",
      btn_export_csv: "Export CSV",
      btn_export_json: "Export JSON",
      loading_short: "Loading breaches & advisories",
      loading_full: "Loading Canadian and global breach & cyber advisory entries\u2026",
      feed_unreachable: "Feed unreachable",
      feed_unreachable_detail: "Unable to load /v1/breaches.json right now. Use the source links below.",
      empty_filtered: "No entries match your active filters.",
      showing_count: "Showing {shown} of {total} entries",
      showing_range: "Showing {start}\u2013{end} of {filtered} matching ({total} total)",
      health_heading: "Source Health & Freshness",
      health_heading_count: "Source Health & Freshness ({count} sources)",
      health_loading: "Source sync telemetry loads with /v1/breaches.json.",
      health_live_note: "Live sync status reported by the feed snapshot.",
      health_fallback_note: "Per-source sync telemetry is unavailable in this snapshot; showing observed entry counts across the 10 tracked sources.",
      health_ok: "Healthy",
      health_warn: "Stale / No recent sync",
      health_err: "Error",
      health_observed: "Observed",
      health_entries_one: "{n} entry",
      health_entries_many: "{n} entries",
      health_corrob_suffix: " (+{n} corrob.)",
      health_last_sync: "Last sync: {age}",
      health_no_sync: "Last sync: unknown",
      feed_heading: "Recent Entries",
      direct_feed_label: "Direct feeds:",
      pagination_label: "Pagination",
      page_prev: "Previous",
      page_next: "Next",
      page_info: "Page {page} of {pages} ({total} entries)",
      page_info_all: "Showing all {total} entries",
      page_show_all: "Show all",
      page_show_paged: "Show 24 per page",
      canada_badge: "Canada",
      also_on: "Also on: ",
      accounts_suffix: " accounts",
      ai_note_claim: "AI note (unverified claim): ",
      ai_note_default: "AI takeaway: ",
      view_hibp: "View on Have I Been Pwned",
      view_source: "View source notice",
      sr_new_tab: " (opens in new tab)",
      smb_heading: "Canadian SMB Incident Response Quick Guide",
      smb_cccs_title: "Report & Monitor (CCCS)",
      smb_cccs_body: "Suspected cyber incidents affecting Canadian organizations can be reported to the Canadian Centre for Cyber Security for triage, technical guidance, and national threat tracking.",
      smb_cccs_link: "CCCS Incident Reporting (cyber.gc.ca)",
      smb_reg_title: "PIPEDA & Provincial Regulators",
      smb_reg_body: "Assess mandatory breach notification duties under PIPEDA or applicable provincial laws if personal information faces a real risk of significant harm.",
      smb_steps_title: "Practical First Steps",
      smb_step_1: "Verify claims directly with the vendor or official notice before acting — ransomware leak posts are unverified until confirmed.",
      smb_step_2: "Rotate exposed credentials, API keys, and OAuth tokens, and enforce phishing-resistant MFA on affected accounts.",
      smb_step_3: "Preserve authentication and access logs for at least 24 months as required for breach recordkeeping.",
      footer_last_update: "Last feed update:",
      footer_attribution: "Attribution & Sources:",
      footer_privacy_label: "Privacy:",
      footer_privacy_body: "This dashboard uses cookieless Cloudflare Web Analytics. No tracking cookies or personal data are collected.",
      footer_status_link: "Service Status Dashboard",
      ann_theme: "Color theme set to {theme}.",
      ann_lang: "Language set to English.",
      ann_reset: "Filters reset. Showing all entries.",
      ann_search_cleared: "Search cleared.",
      ann_refresh_start: "Refreshing breaches and advisories feed.",
      ann_refresh_done: "Feed refreshed. {count} entries loaded.",
      ann_refresh_err: "Feed refresh failed. Unable to reach breaches.json.",
      ann_export_csv: "Exported {count} entries to CSV.",
      ann_export_json: "Exported {count} entries to JSON.",
      ann_kpi_filter: "Filtered by {label}.",
      ann_kpi_clear: "Category filter cleared.",
      ann_page: "Page {page} of {pages}.",
      sev_critical: "CRITICAL",
      sev_high: "HIGH",
      sev_medium: "MEDIUM",
      sev_low: "LOW"
    },
    fr: {
      doc_title: "EyeEh — Fuites de données canadiennes et avis cyber",
      skip_to_main: "Passer au contenu principal",
      tagline: "Fuites et avis canadiens",
      nav_primary: "Navigation principale",
      nav_menu: "Menu",
      nav_status: "État",
      nav_sectors: "Secteurs",
      nav_network: "Réseau (CA)",
      nav_breaches: "Fuites",
      nav_knowledge: "Guides",
      nav_intelligence: "Renseignements",
      nav_builder: "Concepteur",
      nav_feeds: "Flux et badges",
      lang_group: "Langue",
      theme_group: "Thème de couleur",
      theme_system: "Système",
      theme_light: "Clair",
      theme_dark: "Sombre",
      page_heading: "Fuites de données canadiennes et avis cyber",
      banner_title: "Flux canadien et mondial de fuites, d’allégations et d’avis cyber",
      banner_detail: "Agrégé à partir de 10 flux structurés de fuites, de rançongiciels et d’avis cyber avec déduplication inter-sources et étiquettes de vérification explicites. Les allégations de rançongiciel ne sont pas vérifiées tant qu’elles ne sont pas confirmées par la victime ou un régulateur.",
      stale_default: "L’instantané des fuites et avis est indisponible ou date de plus de 6 heures.",
      stale_unreachable: "Impossible de joindre /v1/breaches.json pour le moment. Vérifiez directement auprès des sources officielles ci-dessous.",
      stale_age: "L’instantané des fuites et avis peut être obsolète (généré {age}). Vérifiez les avis critiques directement auprès de la source.",
      kpi_heading: "Résumé des fuites et avis",
      kpi_group: "Filtrer les totaux",
      kpi_canadian: "Entités canadiennes",
      kpi_confirmed: "Fuites confirmées / indexées",
      kpi_claims: "Allégations de rançongiciel",
      kpi_advisories: "Avis et CVE (KEV)",
      kpi_news: "Articles de presse",
      filter_heading: "Filtrer les fuites et avis",
      cat_group: "Filtrer par catégorie",
      cat_all: "Tout",
      cat_canadian: "Entités canadiennes",
      cat_confirmed: "Fuites confirmées / indexées",
      cat_claims: "Allégations de rançongiciel",
      cat_advisories: "Avis et CVE (KEV)",
      cat_news: "Articles de presse",
      label_source: "Source",
      opt_src_all: "Les 10 sources",
      opt_src_ransomfeed: "Ransomfeed (allégations CA)",
      opt_src_ransomware_live: "Ransomware.live (allégations CA)",
      opt_src_hibp: "Have I Been Pwned (CA)",
      opt_src_xposedornot: "XposedOrNot (CA)",
      opt_src_ransomlook_leaks: "CIRCL RansomLook (fuites CA)",
      opt_src_databreaches: "DataBreaches.net",
      opt_src_therecord: "The Record",
      opt_src_cccs: "Alertes du CCC (cyber.gc.ca)",
      opt_src_oipc_ab: "OIPC Alberta",
      opt_src_cisa_kev: "CISA KEV (CVE exploitées)",
      label_severity: "Gravité",
      opt_sev_all: "Toutes les gravités",
      opt_sev_critical: "Critique",
      opt_sev_high: "Élevée",
      opt_sev_medium: "Moyenne",
      opt_sev_low: "Faible",
      label_sort: "Trier",
      opt_sort_reported: "Plus récentes (signalement)",
      opt_sort_severity: "Gravité la plus élevée",
      opt_sort_pwn_count: "Plus grand nombre de comptes",
      opt_sort_breach_date: "Date de la fuite (récente)",
      label_corroborated: "Corroborées seulement",
      label_search: "Recherche",
      search_placeholder: "Filtrer par entité, domaine, CVE ou type de données",
      btn_refresh: "Actualiser",
      btn_check_updates: "V\u00e9rifier les mises \u00e0 jour",
      btn_report_breach: "Signaler une fuite",
      smb_tip_link: "Soumettre un signalement épuré à EyeEh \u2192",
      btn_filters: "Filtres",
      btn_filters_active: "Filtres ({count})",
      btn_reset: "Réinitialiser",
      btn_export_csv: "Exporter CSV",
      btn_export_json: "Exporter JSON",
      loading_short: "Chargement des fuites et avis",
      loading_full: "Chargement des entrées canadiennes et mondiales\u2026",
      feed_unreachable: "Flux inaccessible",
      feed_unreachable_detail: "Impossible de charger /v1/breaches.json pour le moment. Utilisez les liens de sources ci-dessous.",
      empty_filtered: "Aucune entrée ne correspond aux filtres actifs.",
      showing_count: "Affichage de {shown} sur {total} entrées",
      showing_range: "Affichage {start}\u2013{end} sur {filtered} correspondantes ({total} au total)",
      health_heading: "Santé et fraîcheur des sources",
      health_heading_count: "Santé et fraîcheur des sources ({count} sources)",
      health_loading: "La télémétrie de synchronisation se charge avec /v1/breaches.json.",
      health_live_note: "État de synchronisation en direct fourni par l’instantané du flux.",
      health_fallback_note: "La télémétrie détaillée n’est pas présente dans cet instantané; affichage des comptes observés pour les 10 sources suivies.",
      health_ok: "Saine",
      health_warn: "Obsolète / aucune synchro récente",
      health_err: "Erreur",
      health_observed: "Observé",
      health_entries_one: "{n} entrée",
      health_entries_many: "{n} entrées",
      health_corrob_suffix: " (+{n} corrob.)",
      health_last_sync: "Dernière synchro : {age}",
      health_no_sync: "Dernière synchro : inconnue",
      feed_heading: "Entrées récentes",
      direct_feed_label: "Flux directs :",
      pagination_label: "Pagination",
      page_prev: "Précédent",
      page_next: "Suivant",
      page_info: "Page {page} sur {pages} ({total} entrées)",
      page_info_all: "Affichage des {total} entrées",
      page_show_all: "Tout afficher",
      page_show_paged: "24 par page",
      canada_badge: "Canada",
      also_on: "Aussi sur : ",
      accounts_suffix: " comptes",
      ai_note_claim: "Note IA (allégation non vérifiée) : ",
      ai_note_default: "Résumé IA : ",
      view_hibp: "Voir sur Have I Been Pwned",
      view_source: "Voir l’avis source",
      sr_new_tab: " (s’ouvre dans un nouvel onglet)",
      smb_heading: "Guide rapide de réponse aux incidents (PME canadiennes)",
      smb_cccs_title: "Signaler et suivre (CCC)",
      smb_cccs_body: "Les cyberincidents présumés touchant des organisations canadiennes peuvent être signalés au Centre canadien pour la cybersécurité pour triage, conseils et suivi national.",
      smb_cccs_link: "Signalement au CCC (cyber.gc.ca)",
      smb_reg_title: "LPRPDE et régulateurs provinciaux",
      smb_reg_body: "Évaluez vos obligations de déclaration en vertu de la LPRPDE ou des lois provinciales applicables en cas de risque réel de préjudice grave.",
      smb_steps_title: "Premières mesures pratiques",
      smb_step_1: "Vérifiez directement auprès du fournisseur ou de l’avis officiel avant d’agir — les publications de rançongiciel sont non vérifiées jusqu’à confirmation.",
      smb_step_2: "Renouvelez les identifiants, clés API et jetons OAuth exposés et activez l’AMF résistante à l’hameçonnage sur les comptes touchés.",
      smb_step_3: "Conservez les journaux d’authentification et d’accès pendant au moins 24 mois conformément aux exigences de tenue de registres.",
      footer_last_update: "Dernière mise à jour du flux :",
      footer_attribution: "Attribution et sources :",
      footer_privacy_label: "Confidentialité :",
      footer_privacy_body: "Ce tableau de bord utilise Cloudflare Web Analytics sans témoins. Aucun témoin de suivi ni aucune donnée personnelle n’est collecté.",
      footer_status_link: "Tableau d’état des services",
      ann_theme: "Thème de couleur réglé sur {theme}.",
      ann_lang: "Langue réglée sur le français.",
      ann_reset: "Filtres réinitialisés. Affichage de toutes les entrées.",
      ann_search_cleared: "Recherche effacée.",
      ann_refresh_start: "Actualisation du flux de fuites et avis.",
      ann_refresh_done: "Flux actualisé. {count} entrées chargées.",
      ann_refresh_err: "Échec de l’actualisation. Impossible de joindre breaches.json.",
      ann_export_csv: "{count} entrées exportées en CSV.",
      ann_export_json: "{count} entrées exportées en JSON.",
      ann_kpi_filter: "Filtré par {label}.",
      ann_kpi_clear: "Filtre de catégorie retiré.",
      ann_page: "Page {page} sur {pages}.",
      sev_critical: "CRITIQUE",
      sev_high: "ÉLEVÉE",
      sev_medium: "MOYENNE",
      sev_low: "FAIBLE"
    }
  };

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
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatTemplate(str, vars) {
    if (!vars) return str;
    return str.replace(/\{([a-z_]+)\}/g, function (match, key) {
      return Object.prototype.hasOwnProperty.call(vars, key) ? String(vars[key]) : match;
    });
  }

  function csvCell(val) {
    var s = val === null || val === undefined ? "" : String(val);
    if (CSV_FORMULA_RE.test(s)) {
      s = "'" + s;
    }
    if (s.indexOf('"') !== -1 || s.indexOf(",") !== -1 || s.indexOf("\n") !== -1 || s.indexOf("\r") !== -1) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function formatAge(ms, lang) {
    if (typeof ms !== "number" || !Number.isFinite(ms)) {
      return lang === "fr" ? "inconnue" : "unknown";
    }
    var safeMs = ms < 0 ? 0 : ms;
    var totalMinutes = Math.floor(safeMs / 60000);
    if (totalMinutes < 1) {
      return lang === "fr" ? "à l’instant" : "just now";
    }
    if (totalMinutes < 60) {
      return lang === "fr" ? "il y a " + totalMinutes + " min" : totalMinutes + "m ago";
    }
    var hours = Math.floor(totalMinutes / 60);
    var remMinutes = totalMinutes % 60;
    if (hours < 24) {
      if (lang === "fr") {
        return remMinutes > 0 ? "il y a " + hours + " h " + remMinutes + " min" : "il y a " + hours + " h";
      }
      return remMinutes > 0 ? hours + "h " + remMinutes + "m ago" : hours + "h ago";
    }
    var days = Math.floor(hours / 24);
    return lang === "fr" ? "il y a " + days + " j" : days + "d ago";
  }

  function computeStale(generatedAtIso, nowMs, lang) {
    var now = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
    if (typeof generatedAtIso !== "string" || !generatedAtIso.trim()) {
      return { stale: true, ageMs: null, ageLabel: lang === "fr" ? "inconnue" : "unknown" };
    }
    var parsedMs = Date.parse(generatedAtIso);
    if (!Number.isFinite(parsedMs) || parsedMs <= 0) {
      return { stale: true, ageMs: null, ageLabel: lang === "fr" ? "inconnue" : "unknown" };
    }
    var ageMs = now - parsedMs;
    if (ageMs < 0) ageMs = 0;
    return {
      stale: ageMs > STALE_THRESHOLD_MS,
      ageMs: ageMs,
      ageLabel: formatAge(ageMs, lang)
    };
  }

  function parseTimestampMs(raw) {
    if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
      return raw;
    }
    if (typeof raw === "string" && raw.trim()) {
      var parsed = Date.parse(raw.trim());
      if (Number.isFinite(parsed) && parsed > 0) {
        return parsed;
      }
    }
    return null;
  }

  function defaultFilters() {
    return {
      cat: "all",
      src: "all",
      sev: "all",
      sort: "reported",
      corrob: false,
      q: ""
    };
  }

  function parseHashString(rawHash) {
    var out = defaultFilters();
    try {
      var params = new URLSearchParams(String(rawHash || "").replace(/^#/, ""));
      var cat = params.get("cat");
      if (cat && Object.prototype.hasOwnProperty.call(ALLOWED_CATS, cat)) {
        out.cat = cat;
      }
      var src = params.get("src");
      if (src && (src === "all" || Object.prototype.hasOwnProperty.call(SOURCE_LABELS, src))) {
        out.src = src;
      }
      var sev = params.get("sev");
      if (sev && Object.prototype.hasOwnProperty.call(ALLOWED_SEVS, sev)) {
        out.sev = sev;
      }
      var sort = params.get("sort");
      if (sort && Object.prototype.hasOwnProperty.call(ALLOWED_SORTS, sort)) {
        out.sort = sort;
      }
      if (params.get("corrob") === "1") {
        out.corrob = true;
      }
      var q = params.get("q");
      if (typeof q === "string") {
        out.q = q.slice(0, 80);
      }
    } catch (_err) { /* ignore */ }
    return out;
  }

  function countActiveSecondaryFilters(f) {
    if (!f) return 0;
    var count = 0;
    if (f.cat && f.cat !== "all") count += 1;
    if (f.src && f.src !== "all") count += 1;
    if (f.sev && f.sev !== "all") count += 1;
    if (f.sort && f.sort !== "reported") count += 1;
    if (f.corrob) count += 1;
    return count;
  }

  function parseHash() {
    return parseHashString(typeof window !== "undefined" ? window.location.hash : "");
  }

  function writeHash(f) {
    var p = new URLSearchParams();
    if (f.cat && f.cat !== "all") p.set("cat", f.cat);
    if (f.src && f.src !== "all") p.set("src", f.src);
    if (f.sev && f.sev !== "all") p.set("sev", f.sev);
    if (f.sort && f.sort !== "reported") p.set("sort", f.sort);
    if (f.corrob) p.set("corrob", "1");
    if (f.q && f.q.trim()) p.set("q", f.q.trim().slice(0, 80));
    var s = p.toString();
    try {
      window.history.replaceState(null, "", window.location.pathname + (s ? "#" + s : ""));
    } catch (_err) { /* ignore */ }
  }

  globalThis.__EYEEH_BREACHES_PURE__ = {
    BREACHES_URL: BREACHES_URL,
    safeHttpsUrl: safeHttpsUrl,
    csvCell: csvCell,
    formatAge: formatAge,
    computeStale: computeStale,
    defaultFilters: defaultFilters,
    parseHashString: parseHashString,
    countActiveSecondaryFilters: countActiveSecondaryFilters,
    el: el
  };

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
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

  function readLang() {
    try {
      var v = window.localStorage.getItem(LANG_STORAGE_KEY);
      if (v === "en" || v === "fr") return v;
    } catch (_err) { /* ignore */ }
    return "en";
  }

  function saveLang(v) {
    try {
      if (v === "en") window.localStorage.removeItem(LANG_STORAGE_KEY);
      else window.localStorage.setItem(LANG_STORAGE_KEY, v);
    } catch (_err) { /* ignore */ }
  }

  var state = {
    items: [],
    counts: {},
    feedHealth: null,
    generatedAt: null,
    loaded: false,
    error: false,
    inFlight: false,
    lang: readLang(),
    theme: readTheme(),
    filters: parseHash(),
    mobileDrawerOpen: false,
    page: 1,
    showAll: false,
    lastVisible: []
  };

  var refs = {};

  function t(key, vars) {
    var dict = I18N[state.lang] || I18N.en;
    var raw = Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : (I18N.en[key] || key);
    return formatTemplate(raw, vars);
  }

  function sourceLabel(key) {
    var map = state.lang === "fr" ? SOURCE_LABELS_FR : SOURCE_LABELS;
    return map[key] || SOURCE_LABELS[key] || String(key || "Source");
  }

  function verifInfo(key) {
    var vm = VERIFICATION_META[key] || VERIFICATION_META.confirmed_breach;
    return {
      label: state.lang === "fr" ? vm.labelFr : vm.label,
      cls: vm.cls
    };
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

  function applyTheme(choice, shouldAnnounce) {
    var theme = choice === "light" || choice === "dark" ? choice : "system";
    state.theme = theme;
    if (theme === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", theme);
    for (var i = 0; i < refs.themeBtns.length; i += 1) {
      refs.themeBtns[i].setAttribute(
        "aria-pressed",
        refs.themeBtns[i].getAttribute("data-theme-choice") === theme ? "true" : "false"
      );
    }
    if (shouldAnnounce) {
      announce(t("ann_theme", { theme: theme }));
    }
  }

  function applyLang(langChoice, shouldAnnounce) {
    var lang = langChoice === "fr" ? "fr" : "en";
    state.lang = lang;
    document.documentElement.lang = lang === "fr" ? "fr-CA" : "en";
    document.title = t("doc_title");

    for (var i = 0; i < refs.langBtns.length; i += 1) {
      refs.langBtns[i].setAttribute(
        "aria-pressed",
        refs.langBtns[i].getAttribute("data-lang-choice") === lang ? "true" : "false"
      );
    }

    var textNodes = document.querySelectorAll("[data-i18n]");
    for (var j = 0; j < textNodes.length; j += 1) {
      var key = textNodes[j].getAttribute("data-i18n");
      if (key) textNodes[j].textContent = t(key);
    }
    var ariaNodes = document.querySelectorAll("[data-i18n-aria]");
    for (var k = 0; k < ariaNodes.length; k += 1) {
      var aKey = ariaNodes[k].getAttribute("data-i18n-aria");
      if (aKey) ariaNodes[k].setAttribute("aria-label", t(aKey));
    }
    var placeholderNodes = document.querySelectorAll("[data-i18n-placeholder]");
    for (var m = 0; m < placeholderNodes.length; m += 1) {
      var pKey = placeholderNodes[m].getAttribute("data-i18n-placeholder");
      if (pKey) placeholderNodes[m].setAttribute("placeholder", t(pKey));
    }

    if (shouldAnnounce) {
      announce(t("ann_lang"));
    }
  }

  function formatDate(iso) {
    if (!iso) return "—";
    var ms = Date.parse(String(iso));
    if (!Number.isFinite(ms) || ms <= 0) return "—";
    try {
      return new Intl.DateTimeFormat(state.lang === "fr" ? "fr-CA" : "en-CA", {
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

  function computeCounts() {
    var derived = {
      canadian: 0,
      confirmed: 0,
      claims: 0,
      advisories: 0,
      news: 0
    };
    for (var i = 0; i < state.items.length; i += 1) {
      var item = state.items[i];
      var v = item.verification || "confirmed_breach";
      if (item.is_canadian) derived.canadian += 1;
      if (v === "confirmed_breach" || v === "data_leak") derived.confirmed += 1;
      else if (v === "ransomware_claim") derived.claims += 1;
      else if (v === "news_report") derived.news += 1;
      else if (v === "cyber_advisory" || v === "regulator_notice" || v === "exploited_cve") derived.advisories += 1;
    }

    var c = state.counts && typeof state.counts === "object" ? state.counts : {};
    var hasNum = function (k) {
      return typeof c[k] === "number" && Number.isFinite(c[k]) && c[k] >= 0;
    };

    return {
      canadian: hasNum("canadian_total") ? c.canadian_total : derived.canadian,
      confirmed: (hasNum("confirmed_breaches") || hasNum("data_leaks"))
        ? ((hasNum("confirmed_breaches") ? c.confirmed_breaches : 0) + (hasNum("data_leaks") ? c.data_leaks : 0))
        : derived.confirmed,
      claims: hasNum("ransomware_claims") ? c.ransomware_claims : derived.claims,
      advisories: (hasNum("cyber_advisories") || hasNum("exploited_cves"))
        ? ((hasNum("cyber_advisories") ? c.cyber_advisories : 0) + (hasNum("exploited_cves") ? c.exploited_cves : 0))
        : derived.advisories,
      news: hasNum("news_reports") ? c.news_reports : derived.news
    };
  }

  function matches(item) {
    var f = state.filters;
    var verif = item.verification || "confirmed_breach";
    if (f.cat === "canadian" && !item.is_canadian) return false;
    if (f.cat === "confirmed_breach" && verif !== "confirmed_breach" && verif !== "data_leak") return false;
    if (f.cat === "ransomware_claim" && verif !== "ransomware_claim") return false;
    if (f.cat === "advisories_kev" && verif !== "cyber_advisory" && verif !== "regulator_notice" && verif !== "exploited_cve") return false;
    if (f.cat === "news_report" && verif !== "news_report") return false;

    if (f.src !== "all") {
      var inCorrob = Array.isArray(item.corroborated_by) && item.corroborated_by.indexOf(f.src) !== -1;
      if (item.source !== f.src && !inCorrob) return false;
    }
    if (f.sev !== "all" && item.severity !== f.sev) return false;
    if (f.corrob && !(Array.isArray(item.corroborated_by) && item.corroborated_by.length > 0)) return false;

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

  function reportedMs(item) {
    return parseTimestampMs(item.reported_at) || parseTimestampMs(item.breach_date) || 0;
  }

  function getFilteredAndSorted() {
    var filtered = state.items.filter(matches);
    var sortKey = state.filters.sort || "reported";
    if (sortKey === "severity") {
      filtered.sort(function (a, b) {
        var diff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
        if (diff !== 0) return diff;
        return reportedMs(b) - reportedMs(a);
      });
    } else if (sortKey === "pwn_count") {
      filtered.sort(function (a, b) {
        var pa = typeof a.pwn_count === "number" && Number.isFinite(a.pwn_count) && a.pwn_count > 0 ? a.pwn_count : -1;
        var pb = typeof b.pwn_count === "number" && Number.isFinite(b.pwn_count) && b.pwn_count > 0 ? b.pwn_count : -1;
        if (pb !== pa) return pb - pa;
        return reportedMs(b) - reportedMs(a);
      });
    } else if (sortKey === "breach_date") {
      filtered.sort(function (a, b) {
        var da = parseTimestampMs(a.breach_date) || -1;
        var db = parseTimestampMs(b.breach_date) || -1;
        if (db !== da) return db - da;
        return reportedMs(b) - reportedMs(a);
      });
    } else {
      filtered.sort(function (a, b) {
        return reportedMs(b) - reportedMs(a);
      });
    }
    return filtered;
  }

  function normalizeHealthMap(rawHealth) {
    if (!rawHealth || typeof rawHealth !== "object") {
      return null;
    }
    var map = {};
    var count = 0;
    if (Array.isArray(rawHealth)) {
      for (var i = 0; i < rawHealth.length; i += 1) {
        var row = rawHealth[i];
        if (row && typeof row === "object" && typeof row.source === "string" && row.source) {
          map[row.source] = row;
          count += 1;
        }
      }
    } else {
      var keys = Object.keys(rawHealth);
      for (var j = 0; j < keys.length; j += 1) {
        var k = keys[j];
        var val = rawHealth[k];
        if (val && typeof val === "object") {
          map[k] = val;
          count += 1;
        }
      }
    }
    return count > 0 ? map : null;
  }

  function renderSourceHealth() {
    if (!refs.healthGrid || !refs.healthNote || !refs.healthSummary) {
      return;
    }
    clearNode(refs.healthGrid);

    if (!state.loaded) {
      refs.healthSummary.textContent = t("health_heading");
      refs.healthNote.textContent = t("health_loading");
      return;
    }

    var primaryCounts = {};
    var corrobCounts = {};
    for (var i = 0; i < state.items.length; i += 1) {
      var item = state.items[i];
      if (item.source) {
        primaryCounts[item.source] = (primaryCounts[item.source] || 0) + 1;
      }
      if (Array.isArray(item.corroborated_by)) {
        for (var j = 0; j < item.corroborated_by.length; j += 1) {
          var cs = item.corroborated_by[j];
          corrobCounts[cs] = (corrobCounts[cs] || 0) + 1;
        }
      }
    }

    var healthMap = normalizeHealthMap(state.feedHealth);
    var keys = SOURCE_ORDER.slice();
    if (healthMap) {
      var extraKeys = Object.keys(healthMap);
      for (var ek = 0; ek < extraKeys.length; ek += 1) {
        if (keys.indexOf(extraKeys[ek]) === -1) keys.push(extraKeys[ek]);
      }
    }
    var itemSources = Object.keys(primaryCounts);
    for (var ik = 0; ik < itemSources.length; ik += 1) {
      if (keys.indexOf(itemSources[ik]) === -1) keys.push(itemSources[ik]);
    }

    refs.healthSummary.textContent = t("health_heading_count", { count: keys.length });
    refs.healthNote.textContent = healthMap ? t("health_live_note") : t("health_fallback_note");

    var nowMs = Date.now();
    for (var s = 0; s < keys.length; s += 1) {
      var srcKey = keys[s];
      var info = healthMap ? healthMap[srcKey] : null;
      var pCount = primaryCounts[srcKey] || 0;
      var cCount = corrobCounts[srcKey] || 0;
      var dotCls = "health-dot--ok";
      var statusText = t("health_observed");
      var detailParts = [];

      if (info) {
        var entryCount = typeof info.entry_count === "number"
          ? info.entry_count
          : (typeof info.count === "number"
            ? info.count
            : (typeof info.items === "number" ? info.items : pCount));
        var httpCode = typeof info.last_status === "number"
          ? info.last_status
          : (typeof info.http_status === "number"
            ? info.http_status
            : (typeof info.last_http_status === "number" ? info.last_http_status : null));
        var syncMs = parseTimestampMs(info.last_synced_at)
          || parseTimestampMs(info.last_synced_at_ms)
          || parseTimestampMs(info.last_sync_ms)
          || parseTimestampMs(info.updated_at);
        var rawStatus = typeof info.status === "string" ? info.status.toLowerCase() : "";
        var hasErr = Boolean(info.last_error || info.error)
          || rawStatus === "err"
          || rawStatus === "error"
          || rawStatus === "failed"
          || (httpCode !== null && (httpCode === 0 || httpCode >= 400));
        var isStale = syncMs === null || (nowMs - syncMs > STALE_THRESHOLD_MS + 60 * 60 * 1000);
        var isWarn = !hasErr && (
          rawStatus === "warn"
          || rawStatus === "stale"
          || rawStatus === "degraded"
          || rawStatus === "backoff"
          || info.ok === false
          || isStale
        );

        if (hasErr) {
          dotCls = "health-dot--err";
          statusText = t("health_err");
        } else if (isWarn) {
          dotCls = "health-dot--warn";
          statusText = t("health_warn");
        } else {
          dotCls = "health-dot--ok";
          statusText = t("health_ok");
        }

        if (httpCode !== null) {
          detailParts.push(httpCode === 0
            ? (state.lang === "fr" ? "Erreur réseau" : "Network error")
            : "HTTP " + httpCode);
        }
        detailParts.push(syncMs !== null
          ? t("health_last_sync", { age: formatAge(nowMs - syncMs, state.lang) })
          : t("health_no_sync"));
        detailParts.push(
          t(entryCount === 1 ? "health_entries_one" : "health_entries_many", { n: entryCount })
          + (cCount > 0 ? t("health_corrob_suffix", { n: cCount }) : "")
        );
      } else {
        if (state.error) {
          dotCls = "health-dot--err";
          statusText = t("health_err");
        } else if (pCount === 0 && cCount === 0) {
          dotCls = "health-dot--warn";
        } else {
          dotCls = "health-dot--ok";
        }
        detailParts.push(
          t(pCount === 1 ? "health_entries_one" : "health_entries_many", { n: pCount })
          + (cCount > 0 ? t("health_corrob_suffix", { n: cCount }) : "")
        );
      }

      refs.healthGrid.appendChild(
        el("div", { class: "health-item", role: "listitem" }, [
          el("div", null, [
            el("strong", null, sourceLabel(srcKey)),
            el("div", null, statusText + " \u00B7 " + detailParts.join(" \u00B7 "))
          ]),
          el("span", { class: "health-dot " + dotCls, "aria-hidden": "true" })
        ])
      );
    }
  }

  function renderStaleBanner() {
    if (!refs.staleBanner || !refs.staleBannerText) {
      return;
    }
    if (!state.loaded) {
      refs.staleBanner.hidden = true;
      return;
    }
    if (state.error) {
      refs.staleBanner.hidden = false;
      refs.staleBannerText.textContent = t("stale_unreachable");
      return;
    }
    var staleInfo = computeStale(state.generatedAt, Date.now(), state.lang);
    if (staleInfo.stale) {
      refs.staleBanner.hidden = false;
      refs.staleBannerText.textContent = t("stale_age", { age: staleInfo.ageLabel });
    } else {
      refs.staleBanner.hidden = true;
    }
  }

  function scrollToFeedTop() {
    if (!refs.feedHeading || typeof refs.feedHeading.scrollIntoView !== "function") {
      return;
    }
    var reduce = false;
    try {
      reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    } catch (_err) { /* ignore */ }
    try {
      refs.feedHeading.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    } catch (_err) {
      refs.feedHeading.scrollIntoView();
    }
  }

  function renderPagination(totalFiltered) {
    if (!refs.pagination) {
      return;
    }
    clearNode(refs.pagination);
    if (totalFiltered <= PAGE_SIZE && !state.showAll) {
      refs.pagination.hidden = true;
      return;
    }
    refs.pagination.hidden = false;

    var totalPages = Math.max(1, Math.ceil(totalFiltered / PAGE_SIZE));
    if (state.page > totalPages) state.page = totalPages;
    if (state.page < 1) state.page = 1;

    var prevBtn = el("button", {
      type: "button",
      class: "page-btn",
      disabled: state.showAll || state.page <= 1
    }, t("page_prev"));
    prevBtn.addEventListener("click", function () {
      if (state.page > 1) {
        state.page -= 1;
        state.showAll = false;
        render();
        scrollToFeedTop();
        announce(t("ann_page", { page: state.page, pages: totalPages }));
      }
    });

    var infoText = state.showAll
      ? t("page_info_all", { total: totalFiltered })
      : t("page_info", { page: state.page, pages: totalPages, total: totalFiltered });

    var nextBtn = el("button", {
      type: "button",
      class: "page-btn",
      disabled: state.showAll || state.page >= totalPages
    }, t("page_next"));
    nextBtn.addEventListener("click", function () {
      if (state.page < totalPages) {
        state.page += 1;
        state.showAll = false;
        render();
        scrollToFeedTop();
        announce(t("ann_page", { page: state.page, pages: totalPages }));
      }
    });

    var toggleBtn = el("button", {
      type: "button",
      class: "page-btn",
      "aria-pressed": state.showAll ? "true" : "false"
    }, state.showAll ? t("page_show_paged") : t("page_show_all"));
    toggleBtn.addEventListener("click", function () {
      state.showAll = !state.showAll;
      state.page = 1;
      render();
      scrollToFeedTop();
    });

    refs.pagination.appendChild(prevBtn);
    refs.pagination.appendChild(el("span", { class: "page-info" }, infoText));
    refs.pagination.appendChild(nextBtn);
    refs.pagination.appendChild(toggleBtn);
  }

  function render() {
    var counts = computeCounts();
    refs.kpiCanadian.textContent = String(counts.canadian);
    refs.kpiConfirmed.textContent = String(counts.confirmed);
    refs.kpiClaims.textContent = String(counts.claims);
    refs.kpiAdvisories.textContent = String(counts.advisories);
    if (refs.kpiNews) refs.kpiNews.textContent = String(counts.news);

    if (state.generatedAt) {
      refs.lastUpdated.textContent = formatDate(state.generatedAt);
      refs.lastUpdated.setAttribute("datetime", String(state.generatedAt));
    } else {
      refs.lastUpdated.textContent = "—";
      refs.lastUpdated.removeAttribute("datetime");
    }

    for (var k = 0; k < refs.kpiBtns.length; k += 1) {
      var kCat = refs.kpiBtns[k].getAttribute("data-kpi-cat");
      refs.kpiBtns[k].setAttribute("aria-pressed", kCat === state.filters.cat ? "true" : "false");
    }
    for (var c = 0; c < refs.catBtns.length; c += 1) {
      refs.catBtns[c].setAttribute(
        "aria-pressed",
        refs.catBtns[c].getAttribute("data-cat") === state.filters.cat ? "true" : "false"
      );
    }

    refs.sourceSelect.value = state.filters.src;
    refs.severitySelect.value = state.filters.sev;
    if (refs.sortSelect) refs.sortSelect.value = state.filters.sort;
    if (refs.corrobCheck) refs.corrobCheck.checked = state.filters.corrob;
    if (refs.searchInput.value !== state.filters.q) refs.searchInput.value = state.filters.q;

    var hasActive = (
      state.filters.cat !== "all" ||
      state.filters.src !== "all" ||
      state.filters.sev !== "all" ||
      state.filters.sort !== "reported" ||
      state.filters.corrob ||
      Boolean(state.filters.q.trim())
    );
    refs.clearBtn.hidden = !hasActive;
    if (refs.filtersToggle) {
      var activeSec = countActiveSecondaryFilters(state.filters);
      refs.filtersToggle.textContent = activeSec > 0
        ? t("btn_filters_active", { count: activeSec })
        : t("btn_filters");
    }

    renderStaleBanner();
    renderSourceHealth();
    clearNode(refs.list);

    if (!state.loaded) {
      state.lastVisible = [];
      if (refs.exportCsvBtn) refs.exportCsvBtn.disabled = true;
      if (refs.exportJsonBtn) refs.exportJsonBtn.disabled = true;
      if (refs.pagination) refs.pagination.hidden = true;
      refs.resultsCount.textContent = t("loading_short") + "\u2026";
      refs.list.appendChild(el("p", { class: "empty-state" }, t("loading_full")));
      return;
    }

    if (state.error && state.items.length === 0) {
      state.lastVisible = [];
      if (refs.exportCsvBtn) refs.exportCsvBtn.disabled = true;
      if (refs.exportJsonBtn) refs.exportJsonBtn.disabled = true;
      if (refs.pagination) refs.pagination.hidden = true;
      refs.resultsCount.textContent = t("feed_unreachable");
      refs.list.appendChild(el("p", { class: "empty-state" }, t("feed_unreachable_detail")));
      return;
    }

    var visible = getFilteredAndSorted();
    state.lastVisible = visible;
    if (refs.exportCsvBtn) refs.exportCsvBtn.disabled = visible.length === 0;
    if (refs.exportJsonBtn) refs.exportJsonBtn.disabled = visible.length === 0;

    if (visible.length === 0) {
      if (refs.pagination) refs.pagination.hidden = true;
      refs.resultsCount.textContent = t("showing_count", { shown: 0, total: state.items.length });
      refs.list.appendChild(el("p", { class: "empty-state" }, t("empty_filtered")));
      return;
    }

    var totalPages = Math.max(1, Math.ceil(visible.length / PAGE_SIZE));
    if (state.page > totalPages) state.page = totalPages;
    if (state.page < 1) state.page = 1;

    var startIdx = state.showAll ? 0 : (state.page - 1) * PAGE_SIZE;
    var endIdx = state.showAll ? visible.length : Math.min(visible.length, startIdx + PAGE_SIZE);
    var pageItems = visible.slice(startIdx, endIdx);

    if (visible.length > PAGE_SIZE && !state.showAll) {
      refs.resultsCount.textContent = t("showing_range", {
        start: startIdx + 1,
        end: endIdx,
        filtered: visible.length,
        total: state.items.length
      });
    } else {
      refs.resultsCount.textContent = t("showing_count", {
        shown: visible.length,
        total: state.items.length
      });
    }

    var locale = state.lang === "fr" ? "fr-CA" : "en-CA";
    for (var i = 0; i < pageItems.length; i += 1) {
      var b = pageItems[i];
      var sev = b.severity === "critical" || b.severity === "high" || b.severity === "medium" ? b.severity : "low";
      var vm = verifInfo(b.verification);
      var metaParts = [sourceLabel(b.source)];
      if (Array.isArray(b.corroborated_by) && b.corroborated_by.length > 0) {
        var extraLabels = b.corroborated_by.map(sourceLabel);
        metaParts.push(t("also_on") + extraLabels.join(", "));
      }
      if (b.domain) metaParts.push(b.domain);
      if (
        b.sector &&
        b.sector.indexOf("Ransomware Leak Claim") === -1 &&
        b.sector !== "Canadian Entity Breach" &&
        b.sector !== "Indexed Data Leak (Canada)"
      ) {
        metaParts.push(b.sector);
      }
      if (b.breach_date) metaParts.push(b.breach_date);
      if (typeof b.pwn_count === "number" && Number.isFinite(b.pwn_count) && b.pwn_count > 0) {
        metaParts.push(b.pwn_count.toLocaleString(locale) + t("accounts_suffix"));
      }
      var safeRef = safeHttpsUrl(b.reference_url);
      var classes = Array.isArray(b.data_classes) ? b.data_classes.slice(0, 8) : [];
      var pillRow = [
        el("span", { class: "verif-pill " + vm.cls }, vm.label),
        el("span", { class: "sev-pill sev-pill--" + sev }, t("sev_" + sev))
      ];
      if (b.is_canadian) {
        pillRow.push(el("span", { class: "badge-ca" }, t("canada_badge")));
      }

      var aiPrefix = b.verification === "ransomware_claim" ? t("ai_note_claim") : t("ai_note_default");

      refs.list.appendChild(
        el("article", { class: "breach-card breach-card--" + sev }, [
          el("h3", { class: "incident-title" }, b.title || b.entity_name || "Security notice"),
          el("div", { class: "card-network-row" }, pillRow),
          el("p", { class: "breach-meta" }, metaParts.join(" \u00B7 ")),
          b.summary ? el("p", { class: "incident-summary" }, b.summary) : null,
          b.ai_summary ? el("p", { class: "ai-analysis-text" }, aiPrefix + b.ai_summary) : null,
          classes.length > 0
            ? el("div", { class: "data-class-row" }, classes.map(function (cls) {
                return el("span", { class: "data-class-chip" }, String(cls));
              }))
            : null,
          safeRef
            ? el("p", { class: "breach-meta" }, el("a", {
                class: "ext-link",
                href: safeRef,
                target: "_blank",
                rel: "noopener noreferrer"
              }, [
                b.source === "hibp" ? t("view_hibp") : t("view_source"),
                el("span", { class: "visually-hidden" }, t("sr_new_tab"))
              ]))
            : null
        ])
      );
    }

    renderPagination(visible.length);
  }

  function flashButton(btn) {
    if (!btn) return;
    btn.classList.add("is-copied");
    window.setTimeout(function () {
      btn.classList.remove("is-copied");
    }, 1800);
  }

  function triggerDownload(filename, mimeType, content) {
    var blob = new Blob([content], { type: mimeType });
    var url = window.URL.createObjectURL(blob);
    var anchor = document.createElement("a");
    anchor.setAttribute("href", url);
    anchor.setAttribute("download", filename);
    anchor.className = "visually-hidden";
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    window.setTimeout(function () {
      window.URL.revokeObjectURL(url);
    }, 1000);
  }

  function exportCsv() {
    var rows = state.lastVisible;
    if (!rows || rows.length === 0) return;
    var headers = [
      "breach_id",
      "source",
      "corroborated_by",
      "verification",
      "severity",
      "is_canadian",
      "entity_name",
      "domain",
      "title",
      "sector",
      "breach_date",
      "reported_at",
      "pwn_count",
      "data_classes",
      "reference_url"
    ];
    var lines = [headers.join(",")];
    for (var i = 0; i < rows.length; i += 1) {
      var r = rows[i];
      var values = [
        r.breach_id || "",
        r.source || "",
        Array.isArray(r.corroborated_by) ? r.corroborated_by.join("; ") : "",
        r.verification || "",
        r.severity || "",
        r.is_canadian ? "true" : "false",
        r.entity_name || "",
        r.domain || "",
        r.title || "",
        r.sector || "",
        r.breach_date || "",
        r.reported_at || "",
        typeof r.pwn_count === "number" ? String(r.pwn_count) : "",
        Array.isArray(r.data_classes) ? r.data_classes.join("; ") : "",
        safeHttpsUrl(r.reference_url) || ""
      ];
      lines.push(values.map(csvCell).join(","));
    }
    triggerDownload("eyeeh-breaches.csv", "text/csv;charset=utf-8", lines.join("\n") + "\n");
    flashButton(refs.exportCsvBtn);
    announce(t("ann_export_csv", { count: rows.length }));
  }

  function exportJson() {
    var rows = state.lastVisible;
    if (!rows || rows.length === 0) return;
    var payload = {
      exported_at: new Date().toISOString(),
      source_feed: BREACHES_URL,
      generated_at: state.generatedAt,
      filters: state.filters,
      count: rows.length,
      entries: rows
    };
    triggerDownload("eyeeh-breaches.json", "application/json;charset=utf-8", JSON.stringify(payload, null, 2) + "\n");
    flashButton(refs.exportJsonBtn);
    announce(t("ann_export_json", { count: rows.length }));
  }

  function resetPageAndRender() {
    state.page = 1;
    state.showAll = false;
    writeHash(state.filters);
    render();
  }

  function loadData(isManual) {
    if (state.inFlight) return;
    state.inFlight = true;
    refs.refreshBtn.disabled = true;
    if (isManual) announce(t("ann_refresh_start"));
    window.fetch(BREACHES_URL, { method: "GET" })
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        state.items = data && Array.isArray(data.breaches) ? data.breaches : [];
        state.counts = data && data.counts && typeof data.counts === "object" ? data.counts : {};
        state.feedHealth = data && data.feed_health ? data.feed_health : null;
        state.generatedAt = data && data.generated_at ? data.generated_at : null;
        state.error = false;
        state.loaded = true;
        render();
        if (isManual) announce(t("ann_refresh_done", { count: state.items.length }));
      })
      .catch(function () {
        if (state.items.length === 0) {
          state.counts = {};
          state.feedHealth = null;
        }
        state.error = true;
        state.loaded = true;
        render();
        if (isManual) announce(t("ann_refresh_err"));
      })
      .finally(function () {
        state.inFlight = false;
        refs.refreshBtn.disabled = false;
      });
  }

  function isEditableTarget(target) {
    if (!target || !target.tagName) return false;
    var tag = target.tagName.toUpperCase();
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable === true;
  }

  function init() {
    refs.themeBtns = document.querySelectorAll(".theme-btn[data-theme-choice]");
    refs.langBtns = document.querySelectorAll(".lang-btn[data-lang-choice]");
    refs.catBtns = document.querySelectorAll(".cat-btn[data-cat]");
    refs.kpiBtns = document.querySelectorAll(".kpi-btn[data-kpi-cat]");
    refs.kpiCanadian = document.getElementById("kpi-canadian");
    refs.kpiConfirmed = document.getElementById("kpi-confirmed");
    refs.kpiClaims = document.getElementById("kpi-claims");
    refs.kpiAdvisories = document.getElementById("kpi-advisories");
    refs.kpiNews = document.getElementById("kpi-news");
    refs.sourceSelect = document.getElementById("source-filter");
    refs.severitySelect = document.getElementById("severity-filter");
    refs.sortSelect = document.getElementById("sort-filter");
    refs.corrobCheck = document.getElementById("corroborated-filter");
    refs.searchInput = document.getElementById("breach-search");
    refs.filtersToggle = document.getElementById("breach-filters-toggle");
    refs.filterDrawer = document.getElementById("breach-filter-drawer");
    refs.refreshBtn = document.getElementById("breach-refresh-btn");
    refs.clearBtn = document.getElementById("breach-clear-btn");
    refs.exportCsvBtn = document.getElementById("export-csv-btn");
    refs.exportJsonBtn = document.getElementById("export-json-btn");
    refs.resultsCount = document.getElementById("breach-results-count");
    refs.list = document.getElementById("breaches-list");
    refs.pagination = document.getElementById("breaches-pagination");
    refs.feedHeading = document.getElementById("breaches-feed-heading");
    refs.lastUpdated = document.getElementById("breach-last-updated");
    refs.staleBanner = document.getElementById("breach-stale-banner");
    refs.staleBannerText = document.getElementById("breach-stale-banner-text");
    refs.announcer = document.getElementById("announcer");
    refs.healthSummary = document.getElementById("source-health-summary");
    refs.healthNote = document.getElementById("source-health-note");
    refs.healthGrid = document.getElementById("source-health-grid");

    applyTheme(state.theme, false);
    applyLang(state.lang, false);

    if (refs.filtersToggle && refs.filterDrawer) {
      refs.filtersToggle.addEventListener("click", function () {
        state.mobileDrawerOpen = !state.mobileDrawerOpen;
        var next = state.mobileDrawerOpen ? "true" : "false";
        refs.filtersToggle.setAttribute("aria-expanded", next);
        refs.filterDrawer.setAttribute("data-mobile-open", next);
      });
    }

    for (var tIdx = 0; tIdx < refs.themeBtns.length; tIdx += 1) {
      refs.themeBtns[tIdx].addEventListener("click", function (ev) {
        var c = ev.currentTarget.getAttribute("data-theme-choice");
        saveTheme(c);
        applyTheme(c, true);
      });
    }

    for (var lIdx = 0; lIdx < refs.langBtns.length; lIdx += 1) {
      refs.langBtns[lIdx].addEventListener("click", function (ev) {
        var l = ev.currentTarget.getAttribute("data-lang-choice");
        saveLang(l);
        applyLang(l, true);
        render();
      });
    }

    for (var cIdx = 0; cIdx < refs.catBtns.length; cIdx += 1) {
      refs.catBtns[cIdx].addEventListener("click", function (ev) {
        state.filters.cat = ev.currentTarget.getAttribute("data-cat") || "all";
        resetPageAndRender();
      });
    }

    for (var kIdx = 0; kIdx < refs.kpiBtns.length; kIdx += 1) {
      refs.kpiBtns[kIdx].addEventListener("click", function (ev) {
        var targetCat = ev.currentTarget.getAttribute("data-kpi-cat") || "all";
        var labelNode = ev.currentTarget.querySelector(".kpi-btn-label");
        var labelText = labelNode ? labelNode.textContent : targetCat;
        if (state.filters.cat === targetCat) {
          state.filters.cat = "all";
          announce(t("ann_kpi_clear"));
        } else {
          state.filters.cat = targetCat;
          announce(t("ann_kpi_filter", { label: labelText }));
        }
        resetPageAndRender();
      });
    }

    refs.sourceSelect.addEventListener("change", function () {
      state.filters.src = refs.sourceSelect.value || "all";
      resetPageAndRender();
    });

    refs.severitySelect.addEventListener("change", function () {
      state.filters.sev = refs.severitySelect.value || "all";
      resetPageAndRender();
    });

    if (refs.sortSelect) {
      refs.sortSelect.addEventListener("change", function () {
        var val = refs.sortSelect.value || "reported";
        state.filters.sort = Object.prototype.hasOwnProperty.call(ALLOWED_SORTS, val) ? val : "reported";
        resetPageAndRender();
      });
    }

    if (refs.corrobCheck) {
      refs.corrobCheck.addEventListener("change", function () {
        state.filters.corrob = Boolean(refs.corrobCheck.checked);
        resetPageAndRender();
      });
    }

    var searchTimer = null;
    refs.searchInput.addEventListener("input", function () {
      state.filters.q = refs.searchInput.value;
      state.page = 1;
      state.showAll = false;
      writeHash(state.filters);
      if (searchTimer !== null) window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(render, 120);
    });

    refs.clearBtn.addEventListener("click", function () {
      state.filters = defaultFilters();
      resetPageAndRender();
      announce(t("ann_reset"));
    });

    if (refs.exportCsvBtn) refs.exportCsvBtn.addEventListener("click", exportCsv);
    if (refs.exportJsonBtn) refs.exportJsonBtn.addEventListener("click", exportJson);

    refs.refreshBtn.addEventListener("click", function () {
      loadData(true);
    });

    var staleRefreshBtn = document.getElementById("breach-stale-refresh-btn");
    if (staleRefreshBtn) {
      staleRefreshBtn.addEventListener("click", function () {
        loadData(true);
      });
    }

    window.addEventListener("hashchange", function () {
      state.filters = parseHash();
      state.page = 1;
      state.showAll = false;
      render();
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
      if (ev.key === "Escape" && document.activeElement === refs.searchInput && refs.searchInput.value) {
        refs.searchInput.value = "";
        state.filters.q = "";
        resetPageAndRender();
        announce(t("ann_search_cleared"));
        return;
      }
      if (isEditableTarget(ev.target)) return;
      if (ev.key === "/") {
        ev.preventDefault();
        refs.searchInput.focus();
      } else if (ev.key === "r" || ev.key === "R") {
        loadData(true);
      }
    });

    render();
    loadData(false);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
