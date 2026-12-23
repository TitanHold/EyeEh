(function () {
  "use strict";

  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var ASSESSMENT_STORAGE_KEY = "eyeeh-kb-med-assessment-v1";
  var VENDOR_STORAGE_KEY = "eyeeh-kb-med-vendor-v1";
  var AWARDS_PAGE_SIZE = 25;
  var COPY_FEEDBACK_MS = 1800;

  var VALID_TABS = ["overview", "assessment", "vendor", "breach", "funding", "legal"];
  var ALLOWED_TAGS = {
    a: true, article: true, aside: true, button: true, code: true, div: true,
    em: true, h2: true, h3: true, h4: true, input: true, label: true, li: true,
    meter: true, ol: true, option: true, p: true, pre: true, section: true,
    select: true, span: true, strong: true, table: true, tbody: true, td: true,
    th: true, thead: true, tr: true, ul: true
  };
  var FORBIDDEN_ATTR_RE = /^(on|style$|srcdoc$|formaction$)/i;

  var I18N = {
    tagline: ["Regulated-Industry Knowledgebase", "Base de connaissances sectorielle"],
    nav_primary: ["Primary", "Navigation principale"],
    nav_menu: ["Menu", "Menu"],
    nav_status: ["Status", "État"],
    nav_sectors: ["Sectors", "Secteurs"],
    nav_network: ["Network (CA)", "Réseau (CA)"],
    nav_breaches: ["Breaches", "Fuites"],
    nav_knowledge: ["Knowledge", "Guides"],
    nav_builder: ["Custom Builder", "Concepteur"],
    lang_group: ["Language", "Langue"],
    theme_group: ["Color theme", "Thème de couleur"],
    theme_system: ["System", "Système"],
    theme_light: ["Light", "Clair"],
    theme_dark: ["Dark", "Sombre"],
    skip_to_main: ["Skip to main content", "Aller au contenu principal"],
    bc_home: ["EyeEh", "EyeEh"],
    bc_knowledge: ["Knowledgebase", "Guides"],
    kb_all_industries: ["All Industries", "Tous les secteurs"],
    hub_title: ["Regulated-Industry IT Knowledgebase", "Base de connaissances TI pour secteurs réglementés"],
    hub_tagline: [
      "Practical, plain-English IT accountability playbooks, interactive self-assessments, vendor contract checklists, breach response sheets, and Canadian policy/funding trackers built on one reusable framework.",
      "Guides pratiques de gouvernance TI, auto-évaluations interactives, vérifications contractuelles, plans de réponse aux incidents et suivis de financement canadien bâtis sur un modèle réutilisable."
    ],
    hub_industries_heading: ["Industry Playbooks & Roadmap", "Guides sectoriels et feuille de route"],
    hub_blueprint_heading: ["Reusable 10-Module Regulated-Industry Blueprint", "Modèle réutilisable en 10 modules"],
    hub_blueprint_note: [
      "Every regulated-industry playbook added to EyeEh follows the same pure-static, zero-XSS, JSON-driven schema so future verticals launch without changing Worker or R2 infrastructure.",
      "Chaque nouveau guide sectoriel suit le même schéma JSON statique et sans XSS, sans modifier les Workers ni R2."
    ],
    filter_all: ["All", "Tous"],
    filter_active: ["Published", "Publiés"],
    filter_planned: ["Planned", "Prévus"],
    search_label: ["Search industries or frameworks", "Rechercher un secteur ou cadre"],
    btn_live_sector: ["Live Healthcare Status \u2192", "État santé en direct \u2192"],
    btn_print: ["Print / Save PDF", "Imprimer / PDF"],
    kb_meta_local: ["Browser-local interactive tools (zero uploads)", "Outils interactifs locaux au navigateur (aucun envoi)"],
    footer_updated: ["Knowledgebase snapshot:", "Version de la base :"],
    footer_local_only: [
      "Interactive checklists stay strictly inside your browser \u2014 zero server uploads or cookies.",
      "Les listes interactives restent dans votre navigateur \u2014 aucun envoi serveur ni témoin."
    ]
  };

  function isBlockedHost(hostname) {
    var h = String(hostname || "").toLowerCase();
    if (!h || h === "localhost" || h.endsWith(".local") || h.endsWith(".")) return true;
    if (h.indexOf(":") !== -1 || h.indexOf("[") !== -1) return true;
    if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
    var parts = h.split(".");
    if (parts.length === 4 && parts.every(function (p) { return /^\d+$/.test(p); })) {
      var a = Number(parts[0]);
      var b = Number(parts[1]);
      if (a === 10 || a === 127 || a === 0) return true;
      if (a === 169 && b === 254) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
      if (a === 192 && b === 168) return true;
    }
    return false;
  }

  function safeHttpsUrl(raw, allowedHosts) {
    if (typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed || /[\u0000-\u001f\u007f\\]/.test(trimmed)) return null;
    var parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_e) {
      return null;
    }
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.port && parsed.port !== "443") return null;
    var host = parsed.hostname.toLowerCase();
    if (isBlockedHost(host)) return null;
    if (Array.isArray(allowedHosts)) {
      var match = allowedHosts.some(function (h) {
        return typeof h === "string" && h.toLowerCase() === host;
      });
      if (!match) return null;
    }
    return parsed.toString();
  }

  function safeHref(raw) {
    if (typeof raw !== "string") return null;
    if (raw.startsWith("#") || (raw.startsWith("/") && !raw.startsWith("//") && raw.indexOf("\\") === -1)) {
      return raw;
    }
    return safeHttpsUrl(raw);
  }

  function el(tag, attrs, children) {
    var lower = String(tag || "").toLowerCase();
    if (!ALLOWED_TAGS[lower]) {
      throw new Error("Disallowed tag: " + lower);
    }
    var node = document.createElement(lower);
    if (attrs && typeof attrs === "object") {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (FORBIDDEN_ATTR_RE.test(k)) {
          throw new Error("Disallowed attribute: " + k);
        }
        if (k === "href") {
          var checked = safeHref(String(v));
          if (!checked) throw new Error("Unsafe href: " + String(v));
          node.setAttribute("href", checked);
          return;
        }
        if (k === "src") {
          var safeSrc = safeHttpsUrl(String(v));
          if (!safeSrc) throw new Error("Unsafe src: " + String(v));
          node.setAttribute("src", safeSrc);
          return;
        }
        if (k === "checked" || k === "disabled" || k === "hidden" || k === "selected") {
          node[k] = Boolean(v);
          return;
        }
        if (k === "value") {
          node.value = String(v);
          return;
        }
        node.setAttribute(k, v === true ? "" : String(v));
      });
    }
    appendChildren(node, children);
    return node;
  }

  function appendChildren(parent, children) {
    if (children === null || children === undefined || children === false) return;
    if (Array.isArray(children)) {
      children.forEach(function (c) { appendChildren(parent, c); });
      return;
    }
    if (typeof children === "string" || typeof children === "number") {
      parent.appendChild(document.createTextNode(String(children)));
      return;
    }
    parent.appendChild(children);
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function formatCad(amount) {
    var num = Number(amount);
    if (!Number.isFinite(num)) return "$0 CAD";
    return "$" + Math.round(num).toLocaleString("en-CA") + " CAD";
  }

  function formatCadShort(amount) {
    var num = Number(amount);
    if (!Number.isFinite(num)) return "$0";
    if (num >= 1e9) return "$" + (num / 1e9).toFixed(2).replace(/(\.[0-9]*[1-9])0+$/, "$1").replace(/\.0+$/, "") + "B";
    if (num >= 1e6) return "$" + (num / 1e6).toFixed(1).replace(/\.0$/, "") + "M";
    if (num >= 1e3) return "$" + Math.round(num / 1e3) + "K";
    return "$" + Math.round(num);
  }

  function parseTabHash(hashStr) {
    var raw = String(hashStr || "").replace(/^#/, "");
    if (!raw) return "overview";
    var params = new URLSearchParams(raw);
    var tab = (params.get("tab") || raw).toLowerCase();
    return VALID_TABS.indexOf(tab) !== -1 ? tab : "overview";
  }

  function filterIndustries(industries, statusFilter, query) {
    var st = statusFilter === "active" || statusFilter === "planned" ? statusFilter : "all";
    var q = String(query || "").trim().toLowerCase();
    return (Array.isArray(industries) ? industries : []).filter(function (ind) {
      if (st !== "all" && ind.status !== st) return false;
      if (!q) return true;
      var hay = [
        ind.title_en, ind.title_fr, ind.tagline_en, ind.jurisdiction_en,
        ind.code, ind.slug, (ind.frameworks || []).join(" ")
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function computeTriage(questions, answers) {
    var safeQs = Array.isArray(questions) ? questions : [];
    var ans = answers && typeof answers === "object" ? answers : {};
    var answered = 0;
    var yesCount = 0;
    var tierGaps = { 1: [], 2: [], 3: [] };
    safeQs.forEach(function (q) {
      var val = ans[q.id];
      if (val === "yes") {
        answered += 1;
        yesCount += 1;
      } else if (val === "no") {
        answered += 1;
        if (tierGaps[q.tier]) tierGaps[q.tier].push(q);
      }
    });
    return {
      total: safeQs.length,
      answered: answered,
      yesCount: yesCount,
      gapCount: tierGaps[1].length + tierGaps[2].length + tierGaps[3].length,
      tierGaps: tierGaps
    };
  }

  var DEFAULT_LABELS_MEDICAL = {
    tab_overview: "Overview & 8 Modules",
    tab_assessment: "5-Min Self-Assessment",
    tab_vendor: "IT Sign-Off & Vendors",
    tab_breach: "Breach Playbook & Templates",
    tab_funding: "AI Funding Tracker",
    tab_legal: "Legal & Sources",
    exec_heading: "Executive Summary: Why Clinic IT Carries Direct Legal Risk",
    myth_label: "The 'Cloud EMR' Misconception",
    modules_heading: "8 Plain-English Clinic IT & PHIPA Modules",
    translator_heading: "Doctor-to-IT Translator & Red-Flag Checklist",
    col_term: "IT Term",
    col_ask: "Question to Ask Your IT Provider",
    col_red_flag: "Red-Flag Answer",
    assessment_heading: "5-Minute Ontario Clinic IT & PHIPA Self-Assessment",
    vendor_a_heading: "Part A: Mandatory Clinic Infrastructure Verification (PHIPA s. 10 & s. 12(1))",
    vendor_b_heading: "Part B: Statutory Vendor Roles & Mandatory PHIPA Contract Terms",
    vendor_c_heading: "Part C: Active Vendor Register & Printable Sign-Off",
    role_heading: "Mandatory Written Addendum Clauses",
    signoff_left_label: "IT Provider Representative & Firm",
    signoff_right_label: "Clinic HIC / Privacy Contact (PHIPA s. 15)",
    breach_heading: "First-Hour Cyber & Privacy Breach Playbook",
    log_heading: "Printable Blank March 1 Internal Breach Log (No PHI Allowed)",
    templates_heading: "Plug-and-Play Governance Templates & EMR Macros",
    funding_heading: "Canadian AI Healthcare Funding & Policy Tracker",
    funding_policies_heading: "Federal Policy Commitments & Headline Envelopes",
    funding_opportunities_heading: "Open & Monitored Funding Opportunities",
    funding_programs_heading: "Support Programs, Grants & Incentives",
    legal_matrix_heading: "Rule-to-Statute Quick Cross-Reference",
    legal_col_rule: "Clinic Rule",
    legal_search_placeholder: "Filter rules or statutes (e.g., s. 12, Decision 249, AI, lock-box)...",
    decisions_heading: "Leading IPC PHIPA Decisions & Court Precedents",
    sources_heading: "First-Hand Authoritative Sources Directory"
  };

  var DEFAULT_LABELS_GENERIC = {
    tab_overview: "Overview & 8 Modules",
    tab_assessment: "5-Min Self-Assessment",
    tab_vendor: "Vendor Audit & Contracts",
    tab_breach: "Breach Playbook & Templates",
    tab_funding: "Funding & Policy",
    tab_legal: "Legal & Sources",
    exec_heading: "Executive Summary: Accountability & Cyber Risk",
    myth_label: "Common Cloud Misconception",
    modules_heading: "8 Plain-English Operational IT Modules",
    translator_heading: "Operator-to-IT Translator & Red-Flag Checklist",
    col_term: "IT Term",
    col_ask: "Question to Ask Your IT Provider",
    col_red_flag: "Red-Flag Answer",
    assessment_heading: "5-Minute Operational IT Self-Assessment",
    vendor_a_heading: "Part A: Mandatory Infrastructure Verification",
    vendor_b_heading: "Part B: Vendor Roles & Mandatory Contract Terms",
    vendor_c_heading: "Part C: Active Vendor Register & Printable Sign-Off",
    role_heading: "Mandatory Written Addendum Clauses",
    signoff_left_label: "IT Provider Representative & Firm",
    signoff_right_label: "Organization Privacy / Security Officer",
    breach_heading: "First-Hour Cyber & Privacy Incident Playbook",
    log_heading: "Printable Blank Internal Incident Log",
    templates_heading: "Copy-Ready Governance Templates & Notices",
    funding_heading: "Canadian Funding & Policy Programs",
    funding_policies_heading: "Policy Commitments & Regulatory Envelopes",
    funding_opportunities_heading: "Open & Monitored Funding Pathways",
    funding_programs_heading: "Support Programs, Grants & Incentives",
    legal_matrix_heading: "Rule-to-Authority Quick Cross-Reference",
    legal_col_rule: "Operational Rule",
    legal_search_placeholder: "Filter rules, statutes, or regulatory guidance...",
    decisions_heading: "Notable Regulatory Actions & Bulletins",
    sources_heading: "First-Hand Authoritative Sources Directory"
  };

  function resolveLabels(data) {
    var slug = data && data.slug ? String(data.slug) : "medical-it";
    var defaults = slug === "medical-it" ? DEFAULT_LABELS_MEDICAL : DEFAULT_LABELS_GENERIC;
    var custom = data && data.labels && typeof data.labels === "object" ? data.labels : {};
    var merged = {};
    Object.keys(defaults).forEach(function (k) {
      merged[k] = typeof custom[k] === "string" && custom[k].trim() ? custom[k].trim() : defaults[k];
    });
    Object.keys(custom).forEach(function (k) {
      if (typeof custom[k] === "string" && custom[k].trim()) {
        merged[k] = custom[k].trim();
      } else if (Array.isArray(custom[k])) {
        merged[k] = custom[k];
      }
    });
    return merged;
  }

  function isProgramsMode(funding) {
    if (!funding || typeof funding !== "object") return true;
    if (funding.mode === "programs") return true;
    return !Array.isArray(funding.awards) || funding.awards.length === 0;
  }

  function getStorageKeys(slug) {
    var clean = String(slug || "medical-it").toLowerCase().replace(/[^a-z0-9-]/g, "");
    if (!clean || clean === "medical-it") {
      return {
        assessment: ASSESSMENT_STORAGE_KEY,
        vendor: VENDOR_STORAGE_KEY
      };
    }
    return {
      assessment: "eyeeh-kb-" + clean + "-assessment-v1",
      vendor: "eyeeh-kb-" + clean + "-vendor-v1"
    };
  }

  function filterPrograms(programs, query) {
    var list = Array.isArray(programs) ? programs : [];
    var q = String(query || "").trim().toLowerCase();
    if (!q) return list;
    return list.filter(function (p) {
      var hay = [p.name, p.agency, p.focus, p.terms].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterAwards(awards, opts) {
    var list = Array.isArray(awards) ? awards : [];
    var o = opts && typeof opts === "object" ? opts : {};
    var pt = String(o.pt || "all");
    var prog = String(o.program || "all");
    var cls = String(o.cls || "all");
    var itOnly = Boolean(o.healthItOnly);
    var q = String(o.query || "").trim().toLowerCase();
    return list.filter(function (a) {
      if (pt !== "all" && a.pt !== pt) return false;
      if (prog !== "all" && a.program_id !== prog) return false;
      if (cls !== "all" && a.cls !== cls) return false;
      if (itOnly && !a.health_it_relevant) return false;
      if (!q) return true;
      var hay = [a.recipient, a.city, a.pt, a.program_name, a.agency, a.project, a.date].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  /* Export pure functions for deterministic Node testing */
  globalThis.__EYEEH_KB_PURE__ = {
    VALID_TABS: VALID_TABS,
    safeHttpsUrl: safeHttpsUrl,
    safeHref: safeHref,
    el: el,
    formatCad: formatCad,
    formatCadShort: formatCadShort,
    parseTabHash: parseTabHash,
    filterIndustries: filterIndustries,
    computeTriage: computeTriage,
    filterAwards: filterAwards,
    filterPrograms: filterPrograms,
    resolveLabels: resolveLabels,
    isProgramsMode: isProgramsMode,
    getStorageKeys: getStorageKeys
  };

  if (typeof window === "undefined" || typeof document === "undefined" || typeof fetch !== "function") {
    return;
  }

  function readStorageJson(key, fallback) {
    try {
      var raw = localStorage.getItem(key);
      if (!raw) return fallback;
      var parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : fallback;
    } catch (_e) {
      return fallback;
    }
  }

  function writeStorageJson(key, val) {
    try {
      localStorage.setItem(key, JSON.stringify(val));
    } catch (_e) {
      /* Storage unavailable */
    }
  }

  function announce(msg) {
    var box = document.getElementById("announcer");
    if (!box) return;
    box.textContent = "";
    window.setTimeout(function () { box.textContent = String(msg || ""); }, 25);
  }

  function copyText(text, btn, label) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      announce("Clipboard unavailable. Select text manually.");
      return;
    }
    var orig = btn.textContent;
    navigator.clipboard.writeText(String(text)).then(function () {
      btn.textContent = "Copied";
      announce((label || "Text") + " copied to clipboard.");
      window.setTimeout(function () { btn.textContent = orig; }, COPY_FEEDBACK_MS);
    }).catch(function () {
      announce("Copy failed. Select text manually.");
    });
  }

  var state = {
    lang: "en",
    theme: "system",
    hubStatus: "all",
    hubQuery: "",
    activeTab: "overview",
    assessmentKey: ASSESSMENT_STORAGE_KEY,
    vendorKey: VENDOR_STORAGE_KEY,
    assessmentAnswers: {},
    vendorChecks: {},
    awardsPt: "all",
    awardsProg: "all",
    awardsCls: "all",
    awardsItOnly: false,
    awardsQuery: "",
    awardsPage: 1,
    programsQuery: "",
    legalQuery: ""
  };

  function applyTheme(choice) {
    var valid = choice === "light" || choice === "dark" ? choice : "system";
    state.theme = valid;
    if (valid === "system") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", valid);
    }
    document.querySelectorAll("[data-theme-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-theme-choice") === valid ? "true" : "false");
    });
    try { localStorage.setItem(THEME_STORAGE_KEY, valid); } catch (_e) {}
  }

  function applyLang(choice) {
    var valid = choice === "fr" ? "fr" : "en";
    state.lang = valid;
    document.documentElement.setAttribute("lang", valid);
    var idx = valid === "fr" ? 1 : 0;
    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      var key = node.getAttribute("data-i18n");
      if (I18N[key]) node.textContent = I18N[key][idx];
    });
    document.querySelectorAll("[data-i18n-aria]").forEach(function (node) {
      var key = node.getAttribute("data-i18n-aria");
      if (I18N[key]) node.setAttribute("aria-label", I18N[key][idx]);
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-lang-choice") === valid ? "true" : "false");
    });
    var liveBtn = document.getElementById("kb-live-sector-btn");
    if (liveBtn) {
      var liveAttr = liveBtn.getAttribute(valid === "fr" ? "data-label-fr" : "data-label-en");
      if (liveAttr) liveBtn.textContent = liveAttr;
    }
    try { localStorage.setItem(LANG_STORAGE_KEY, valid); } catch (_e) {}
  }

  function initChrome() {
    var savedTheme = "system";
    var savedLang = "en";
    try {
      savedTheme = localStorage.getItem(THEME_STORAGE_KEY) || "system";
      savedLang = localStorage.getItem(LANG_STORAGE_KEY) || "en";
    } catch (_e) {}
    applyTheme(savedTheme);
    applyLang(savedLang);

    document.querySelectorAll("[data-theme-choice]").forEach(function (btn) {
      btn.addEventListener("click", function () { applyTheme(btn.getAttribute("data-theme-choice")); });
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (btn) {
      btn.addEventListener("click", function () { applyLang(btn.getAttribute("data-lang-choice")); });
    });
    var printBtn = document.getElementById("kb-print-btn");
    if (printBtn) {
      printBtn.addEventListener("click", function () { window.print(); });
    }
  }

  function renderHub(cfg) {
    var grid = document.getElementById("kb-industries-grid");
    var bpGrid = document.getElementById("kb-blueprint-grid");
    var updated = document.getElementById("kb-updated");
    if (updated && cfg.updated_at) updated.textContent = String(cfg.updated_at);

    function drawIndustries() {
      if (!grid) return;
      clearNode(grid);
      var rows = filterIndustries(cfg.industries, state.hubStatus, state.hubQuery);
      if (!rows.length) {
        grid.appendChild(el("p", { class: "section-note" }, "No matching regulated-industry playbooks found."));
        return;
      }
      rows.forEach(function (ind) {
        var isActive = ind.status === "active";
        var card = el("article", {
          id: isActive ? "active-" + ind.slug : "planned-" + ind.slug,
          class: isActive ? "kb-card kb-card--active" : "kb-card"
        });
        card.appendChild(el("div", { class: "kb-card-head" }, [
          el("div", { class: "kb-card-title-row" }, [
            el("span", { class: "sector-code", "aria-hidden": "true" }, ind.code),
            el("h3", { class: "kb-card-title" }, state.lang === "fr" ? ind.title_fr : ind.title_en)
          ]),
          el("span", {
            class: isActive ? "kb-chip-status kb-chip-status--active" : "kb-chip-status kb-chip-status--planned"
          }, isActive ? "Published" : "Planned")
        ]));
        card.appendChild(el("p", { class: "kb-card-jurisdiction" }, state.lang === "fr" ? ind.jurisdiction_fr : ind.jurisdiction_en));
        card.appendChild(el("p", { class: "kb-card-body" }, state.lang === "fr" ? ind.tagline_fr : ind.tagline_en));
        var tags = el("ul", { class: "kb-tag-list", role: "list" });
        (ind.frameworks || []).forEach(function (fw) {
          tags.appendChild(el("li", { class: "kb-tag" }, fw));
        });
        card.appendChild(tags);
        var actions = el("div", { class: "kb-card-actions" });
        if (isActive) {
          actions.appendChild(el("a", {
            class: "btn btn-small btn-primary",
            href: "/knowledge/" + ind.slug + "/"
          }, "Open Playbook \u2192"));
        }
        if (ind.sector_url) {
          actions.appendChild(el("a", {
            class: "btn btn-small btn-secondary",
            href: ind.sector_url
          }, "Sector Status Edition"));
        }
        card.appendChild(actions);
        grid.appendChild(card);
      });
    }

    if (bpGrid && Array.isArray(cfg.module_blueprint)) {
      clearNode(bpGrid);
      cfg.module_blueprint.forEach(function (m, i) {
        bpGrid.appendChild(el("article", { class: "kb-blueprint-card" }, [
          el("h3", null, (i + 1) + ". " + (state.lang === "fr" ? m.title_fr : m.title_en)),
          el("p", null, m.summary_en)
        ]));
      });
    }

    document.querySelectorAll(".kb-status-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.hubStatus = btn.getAttribute("data-kb-filter") || "all";
        document.querySelectorAll(".kb-status-btn").forEach(function (b) {
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        });
        drawIndustries();
      });
    });

    var search = document.getElementById("kb-hub-search");
    if (search) {
      search.addEventListener("input", function () {
        state.hubQuery = search.value || "";
        drawIndustries();
      });
    }

    drawIndustries();
  }

  function renderOverview(panel, data, labels) {
    clearNode(panel);
    var eb = data.executive_brief;
    var mythLabel = String(labels.myth_label || "").replace(/[\s:]+$/, "") + ": ";
    var mythBody = eb.cloud_emr_myth || eb.myth || "";

    var execSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-exec-h" });
    execSec.appendChild(el("h2", { id: "kb-exec-h" }, labels.exec_heading));
    execSec.appendChild(el("div", { class: "kb-lead-box" }, eb.lead));

    var kpiGrid = el("div", { class: "kb-kpi-grid" });
    eb.highlights.forEach(function (h) {
      kpiGrid.appendChild(el("article", { class: "kb-stat-card" }, [
        el("p", { class: "kb-stat-value" }, h.stat),
        el("p", { class: "kb-stat-label" }, h.label),
        el("p", { class: "kb-stat-detail" }, h.detail)
      ]));
    });
    execSec.appendChild(kpiGrid);
    if (mythBody) {
      execSec.appendChild(el("div", { class: "kb-myth-box" }, [
        el("strong", null, mythLabel),
        mythBody
      ]));
    }
    panel.appendChild(execSec);

    var modSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-mods-h" });
    modSec.appendChild(el("h2", { id: "kb-mods-h" }, labels.modules_heading));
    var modGrid = el("div", { class: "kb-modules-grid" });
    data.core_modules.forEach(function (m) {
      var list = el("ul", { class: "kb-point-list" });
      m.points.forEach(function (pt) { list.appendChild(el("li", null, pt)); });
      modGrid.appendChild(el("article", { class: "kb-module-card" }, [
        el("div", { class: "kb-module-head" }, [
          el("h3", { class: "kb-module-title" }, m.number + ". " + m.title),
          el("span", { class: "kb-module-auth" }, m.authority)
        ]),
        el("p", { class: "kb-module-summary" }, m.summary),
        list
      ]));
    });
    modSec.appendChild(modGrid);
    panel.appendChild(modSec);

    var trSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-tr-h" });
    trSec.appendChild(el("h2", { id: "kb-tr-h" }, labels.translator_heading));
    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-tr-h" });
    var tbl = el("table", { class: "kb-table" });
    tbl.appendChild(el("thead", null, el("tr", null, [
      el("th", { scope: "col" }, labels.col_term),
      el("th", { scope: "col" }, "Plain-English Meaning"),
      el("th", { scope: "col" }, labels.col_ask),
      el("th", { scope: "col" }, labels.col_red_flag)
    ])));
    var tbody = el("tbody");
    data.translator.forEach(function (row) {
      tbody.appendChild(el("tr", null, [
        el("td", null, el("strong", null, row.jargon)),
        el("td", null, row.plain_english),
        el("td", null, "\u201C" + row.ask_it + "\u201D"),
        el("td", { class: "kb-red-flag" }, "\u201C" + row.red_flag + "\u201D")
      ]));
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    trSec.appendChild(wrap);
    panel.appendChild(trSec);
  }

  function renderAssessment(panel, data, labels) {
    var sa = data.self_assessment;
    var isMedical = data.slug === "medical-it";
    var copyTitle = isMedical
      ? "EyeEh / SecMed Ontario Clinic IT & PHIPA Self-Assessment"
      : ("EyeEh \u2014 " + (data.title_en || labels.assessment_heading));
    var allYesNote = isMedical
      ? "All 10 safeguards marked Yes. Retain verification screenshots and vendor contracts in your PHIPA governance binder."
      : ("All " + sa.questions.length + " safeguards marked Yes. Retain verification screenshots and vendor contracts in your governance binder.");

    function draw() {
      clearNode(panel);
      var sec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-sa-h" });
      sec.appendChild(el("h2", { id: "kb-sa-h" }, labels.assessment_heading));
      sec.appendChild(el("p", { class: "section-note" }, sa.intro));

      var triage = computeTriage(sa.questions, state.assessmentAnswers);
      var prog = el("div", { class: "kb-progress-panel" });
      var copyBtn = el("button", { type: "button", class: "btn btn-small btn-primary" }, "Copy Remediation Plan");
      copyBtn.addEventListener("click", function () {
        var lines = [
          copyTitle,
          "Answered: " + triage.answered + "/" + triage.total + " | Verified Yes: " + triage.yesCount + " | Gaps (No/Unsure): " + triage.gapCount
        ];
        sa.tiers.forEach(function (t) {
          var gaps = triage.tierGaps[t.tier] || [];
          if (!gaps.length) return;
          lines.push("", t.label + " (" + t.timeline + ")");
          gaps.forEach(function (g) {
            lines.push("- [Q" + g.number + "] " + g.title + ": " + g.action);
          });
        });
        if (triage.gapCount === 0 && triage.answered === triage.total) {
          lines.push("", allYesNote);
        }
        copyText(lines.join("\n"), copyBtn, "Remediation plan");
      });

      var resetBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, "Reset Answers");
      resetBtn.addEventListener("click", function () {
        state.assessmentAnswers = {};
        writeStorageJson(state.assessmentKey, state.assessmentAnswers);
        draw();
        announce("Self-assessment answers cleared.");
      });

      prog.appendChild(el("div", { class: "kb-progress-top" }, [
        el("strong", null, "Progress: " + triage.answered + " / " + triage.total + " answered (" + triage.yesCount + " Yes, " + triage.gapCount + " No / Unsure)"),
        el("div", { class: "kb-hero-actions" }, [copyBtn, resetBtn])
      ]));
      prog.appendChild(el("meter", {
        class: "kb-progress-meter",
        min: "0",
        max: String(triage.total),
        value: String(triage.answered),
        "aria-label": "Self-assessment completion"
      }));

      var tg = el("div", { class: "kb-triage-grid" });
      sa.tiers.forEach(function (t) {
        var gaps = triage.tierGaps[t.tier] || [];
        var card = el("article", { class: "kb-triage-card", "data-tier": String(t.tier) }, [
          el("strong", null, t.label),
          el("p", { class: "kb-triage-count" }, gaps.length + (gaps.length === 1 ? " gap" : " gaps")),
          el("p", { class: "kb-q-note" }, el("strong", null, t.timeline + ": "), t.exposure)
        ]);
        tg.appendChild(card);
      });
      prog.appendChild(tg);
      sec.appendChild(prog);

      var qList = el("div", { class: "kb-q-list" });
      sa.questions.forEach(function (q) {
        var ans = state.assessmentAnswers[q.id] || "";
        var card = el("article", { class: "kb-q-card", "data-answer": ans });
        card.appendChild(el("div", { class: "kb-q-head" }, [
          el("h3", { class: "kb-q-title" }, "Q" + q.number + ". " + q.title),
          el("span", { class: "kb-tier-pill" }, "Tier " + q.tier)
        ]));
        card.appendChild(el("p", { class: "kb-q-prompt" }, q.question));

        var yesBtn = el("button", {
          type: "button",
          class: "kb-ans-btn",
          "data-choice": "yes",
          "aria-pressed": ans === "yes" ? "true" : "false"
        }, "Yes (Verified)");
        var noBtn = el("button", {
          type: "button",
          class: "kb-ans-btn",
          "data-choice": "no",
          "aria-pressed": ans === "no" ? "true" : "false"
        }, "No / Unsure");

        yesBtn.addEventListener("click", function () {
          state.assessmentAnswers[q.id] = "yes";
          writeStorageJson(state.assessmentKey, state.assessmentAnswers);
          draw();
          announce("Question " + q.number + " marked Yes.");
        });
        noBtn.addEventListener("click", function () {
          state.assessmentAnswers[q.id] = "no";
          writeStorageJson(state.assessmentKey, state.assessmentAnswers);
          draw();
          announce("Question " + q.number + " marked No or Unsure.");
        });

        card.appendChild(el("div", { class: "kb-q-actions", role: "group", "aria-label": "Answer for question " + q.number }, [yesBtn, noBtn]));
        card.appendChild(el("p", { class: "kb-q-note" }, [el("strong", null, "Why it matters: "), q.why]));
        if (ans === "no") {
          card.appendChild(el("p", { class: "kb-q-note" }, [el("strong", null, "Recommended action: "), q.action]));
        }
        qList.appendChild(card);
      });
      sec.appendChild(qList);
      panel.appendChild(sec);
    }

    draw();
  }

  function renderVendorAudit(panel, data, labels) {
    clearNode(panel);
    var va = data.vendor_audit;

    var secA = el("section", { class: "kb-section-block", "aria-labelledby": "kb-va-h" });
    secA.appendChild(el("h2", { id: "kb-va-h" }, labels.vendor_a_heading));
    secA.appendChild(el("p", { class: "section-note" }, va.intro));

    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-va-h" });
    var tbl = el("table", { class: "kb-table" });
    tbl.appendChild(el("thead", null, el("tr", null, [
      el("th", { scope: "col" }, "Safeguard Area"),
      el("th", { scope: "col" }, "Plain-English Requirement"),
      el("th", { scope: "col" }, "Evidence Required"),
      el("th", { scope: "col" }, "Red Flag"),
      el("th", { scope: "col" }, "Verified / Date")
    ])));
    var tbody = el("tbody");
    va.infrastructure_items.forEach(function (item) {
      var saved = state.vendorChecks[item.id] || { checked: false, date: "" };
      var chk = el("input", { type: "checkbox", checked: Boolean(saved.checked), "aria-label": "Verified: " + item.area });
      var dt = el("input", { type: "date", class: "kb-date-input", value: saved.date || "", "aria-label": "Verification date: " + item.area });
      function saveRow() {
        state.vendorChecks[item.id] = { checked: chk.checked, date: dt.value || "" };
        writeStorageJson(state.vendorKey, state.vendorChecks);
      }
      chk.addEventListener("change", saveRow);
      dt.addEventListener("change", saveRow);

      tbody.appendChild(el("tr", null, [
        el("td", null, el("strong", null, item.area)),
        el("td", null, item.requirement),
        el("td", null, item.evidence),
        el("td", { class: "kb-red-flag" }, "\u201C" + item.red_flag + "\u201D"),
        el("td", null, [el("label", { class: "kb-check-label" }, [chk, "Verified"]), dt])
      ]));
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    secA.appendChild(wrap);
    panel.appendChild(secA);

    var secB = el("section", { class: "kb-section-block", "aria-labelledby": "kb-vb-h" });
    secB.appendChild(el("h2", { id: "kb-vb-h" }, labels.vendor_b_heading));
    var rGrid = el("div", { class: "kb-triage-grid" });
    va.roles.forEach(function (r) {
      rGrid.appendChild(el("article", { class: "kb-card" }, [
        el("h3", { class: "kb-card-title" }, r.role),
        el("p", { class: "kb-card-jurisdiction" }, r.cite),
        el("p", { class: "kb-card-body" }, r.desc)
      ]));
    });
    secB.appendChild(rGrid);
    var clauseList = el("ul", { class: "kb-point-list" });
    va.contract_clauses.forEach(function (c) { clauseList.appendChild(el("li", null, c)); });
    secB.appendChild(el("h3", null, labels.role_heading));
    secB.appendChild(clauseList);
    panel.appendChild(secB);

    var secC = el("section", { class: "kb-section-block", "aria-labelledby": "kb-vc-h" });
    secC.appendChild(el("h2", { id: "kb-vc-h" }, labels.vendor_c_heading));
    var regList = el("ul", { class: "kb-check-list", role: "list" });
    va.vendor_register.forEach(function (v, idx) {
      var key = "reg-" + idx;
      var chk = el("input", { type: "checkbox", checked: Boolean((state.vendorChecks[key] || {}).checked) });
      chk.addEventListener("change", function () {
        state.vendorChecks[key] = { checked: chk.checked };
        writeStorageJson(state.vendorKey, state.vendorChecks);
      });
      regList.appendChild(el("li", null, el("label", { class: "kb-check-label" }, [chk, v])));
    });
    secC.appendChild(regList);
    secC.appendChild(el("div", { class: "kb-signoff-grid" }, [
      el("div", null, [el("strong", null, labels.signoff_left_label), el("div", { class: "kb-blank-line" }), el("strong", null, "Signature & Date"), el("div", { class: "kb-blank-line" })]),
      el("div", null, [el("strong", null, labels.signoff_right_label), el("div", { class: "kb-blank-line" }), el("strong", null, "Signature & Date"), el("div", { class: "kb-blank-line" })])
    ]));
    panel.appendChild(secC);
  }

  function renderBreachAndTemplates(panel, data, labels) {
    clearNode(panel);
    var bp = data.breach_playbook;
    var logNote = bp.march1_note || labels.log_note || "";
    var logCols = Array.isArray(bp.march1_columns) && bp.march1_columns.length
      ? bp.march1_columns
      : (Array.isArray(labels.log_columns) && labels.log_columns.length
        ? labels.log_columns
        : ["Date", "Incident Type", "Systems Affected", "Containment", "External Notice", "Closed By"]);

    var escSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-bp-h" });
    escSec.appendChild(el("h2", { id: "kb-bp-h" }, labels.breach_heading));
    escSec.appendChild(el("p", { class: "section-note" }, bp.posting_note));
    var eGrid = el("div", { class: "kb-escalation-grid" });
    bp.escalation_fields.forEach(function (lbl) {
      eGrid.appendChild(el("div", { class: "kb-escalation-card" }, [
        el("strong", null, lbl),
        el("div", { class: "kb-blank-line" })
      ]));
    });
    escSec.appendChild(eGrid);

    var sGrid = el("div", { class: "kb-modules-grid" });
    bp.steps.forEach(function (st) {
      var ul = el("ul", { class: "kb-point-list" });
      st.actions.forEach(function (a) { ul.appendChild(el("li", null, a)); });
      sGrid.appendChild(el("article", { class: "kb-module-card" }, [
        el("h3", { class: "kb-module-title" }, "Step " + st.number + ": " + st.title),
        ul
      ]));
    });
    escSec.appendChild(sGrid);
    panel.appendChild(escSec);

    var logSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-log-h" });
    logSec.appendChild(el("h2", { id: "kb-log-h" }, labels.log_heading));
    if (logNote) logSec.appendChild(el("div", { class: "kb-myth-box" }, logNote));
    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-log-h" });
    var tbl = el("table", { class: "kb-table" });
    tbl.appendChild(el("thead", null, el("tr", null, logCols.map(function (c) { return el("th", { scope: "col" }, c); }))));
    var tb = el("tbody");
    for (var i = 0; i < 4; i += 1) {
      tb.appendChild(el("tr", null, logCols.map(function () { return el("td", null, "\u00A0"); })));
    }
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    logSec.appendChild(wrap);
    panel.appendChild(logSec);

    var tplSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-tpl-h" });
    tplSec.appendChild(el("h2", { id: "kb-tpl-h" }, labels.templates_heading));
    data.templates.forEach(function (tpl) {
      var btn = el("button", { type: "button", class: "btn btn-small btn-secondary copy-btn" }, "Copy Text");
      btn.addEventListener("click", function () { copyText(tpl.text, btn, tpl.code); });
      tplSec.appendChild(el("article", { class: "kb-template-card" }, [
        el("div", { class: "kb-template-head" }, [
          el("h3", { class: "kb-card-title" }, tpl.code + " \u2014 " + tpl.title),
          btn
        ]),
        el("p", { class: "kb-card-jurisdiction" }, tpl.usage),
        el("pre", { class: "kb-template-pre" }, tpl.text)
      ]));
    });
    panel.appendChild(tplSec);
  }

  function appendAttributionPara(parent, attr) {
    if (!attr || typeof attr !== "object") return;
    var kids = [];
    if (attr.title) {
      kids.push("Compiled from ", el("strong", null, attr.title));
      if (attr.author) {
        kids.push(" by ");
        if (attr.author_url && safeHttpsUrl(attr.author_url)) {
          kids.push(el("a", { href: attr.author_url, rel: "noopener noreferrer" }, attr.author));
        } else {
          kids.push(String(attr.author));
        }
      }
      kids.push(". ");
    }
    if (attr.note) kids.push(String(attr.note));
    if (kids.length) parent.appendChild(el("p", { class: "section-note" }, kids));
  }

  function renderFunding(panel, data, labels) {
    clearNode(panel);
    var f = data.funding || {};
    var s = f.summary || {};
    var programsMode = isProgramsMode(f);
    var policies = Array.isArray(f.policies) ? f.policies : [];
    var opportunities = Array.isArray(f.opportunities) ? f.opportunities : [];
    var programs = Array.isArray(f.programs) ? f.programs : [];
    var asOfSuffix = f.as_of && String(labels.funding_heading).indexOf(String(f.as_of)) === -1
      ? " (as of " + f.as_of + ")"
      : "";

    var headSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-f-h" });
    headSec.appendChild(el("h2", { id: "kb-f-h" }, labels.funding_heading + asOfSuffix));
    if (programsMode) {
      appendAttributionPara(headSec, f.attribution);
    } else if (f.attribution) {
      headSec.appendChild(el("p", { class: "section-note" }, [
        "Adapted from ",
        el("strong", null, f.attribution.title),
        " by ",
        el("a", { href: f.attribution.author_url, rel: "noopener noreferrer" }, f.attribution.author),
        ". ",
        f.attribution.note
      ]));
    }

    var kpis = el("div", { class: "kb-kpi-grid" });
    var kpiItems;
    if (programsMode) {
      var progCount = s.programs_total !== undefined ? s.programs_total : programs.length;
      var polCount = s.policies_count !== undefined ? s.policies_count : policies.length;
      var oppCount = s.opportunities_count !== undefined ? s.opportunities_count : opportunities.length;
      var srcCount = s.sources_count !== undefined ? s.sources_count : (Array.isArray(data.sources) ? data.sources.length : 0);
      kpiItems = [
        [String(progCount), "Support Programs & Portals", "Curated federal, provincial, and agency programs supporting cybersecurity, resilience, and modernization."],
        [String(polCount), "Policy Commitments", "Published statutory frameworks, regulatory envelopes, and national strategies linked to primary sources."],
        [String(oppCount), "Open / Monitored Pathways", "Verify intake windows, eligibility criteria, and advisor referrals directly at each official portal."],
        [String(srcCount), "Official Source Links", "No unverified or fabricated award dollar totals are published in program-directory mode."]
      ];
    } else {
      kpiItems = [
        [formatCadShort(s.verified_cad_total) + " CAD", "Verified Awards Total", s.verified_awards + " verified awards across " + s.unique_verified_recipients + " unique recipients (" + s.class_a_awards + " direct Class A, " + s.class_b_awards + " mixed Class B)."],
        [String(s.unresolved_records) + " / " + String(s.excluded_records), "Unresolved / Excluded", s.total_records + " total records tracked; " + s.screened_items + " additional items screened; " + s.sources_count + " official source links."],
        [String(s.health_it_relevant_awards), "Clinical IT / Data / Workflow Awards", "Verified awards matching clinical AI, health data infrastructure, imaging, triage, mental health, or workflow keywords."],
        [String(opportunities.length), "Active / Monitored Pathways", "Verify closing dates, eligibility, and advisor intake directly at each official federal or agency portal."]
      ];
    }
    kpiItems.forEach(function (k) {
      kpis.appendChild(el("article", { class: "kb-stat-card" }, [
        el("p", { class: "kb-stat-value" }, k[0]),
        el("p", { class: "kb-stat-label" }, k[1]),
        el("p", { class: "kb-stat-detail" }, k[2])
      ]));
    });
    headSec.appendChild(kpis);
    panel.appendChild(headSec);

    if (policies.length) {
      var polSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fp-h" });
      polSec.appendChild(el("h2", { id: "kb-fp-h" }, labels.funding_policies_heading));
      var pGrid = el("div", { class: "kb-modules-grid" });
      policies.forEach(function (p) {
        var kids = [
          el("div", { class: "kb-module-head" }, [
            el("h3", { class: "kb-module-title" }, p.name),
            p.date ? el("span", { class: "kb-module-auth" }, p.date) : null
          ]),
          el("p", { class: "kb-card-body" }, p.description)
        ];
        if (p.note) kids.push(el("p", { class: "kb-q-note" }, p.note));
        if (p.url && safeHttpsUrl(p.url)) {
          kids.push(el("a", { class: "btn btn-small btn-secondary", href: p.url, rel: "noopener noreferrer" }, "Official Source \u2197"));
        }
        pGrid.appendChild(el("article", { class: "kb-module-card" }, kids));
      });
      polSec.appendChild(pGrid);
      panel.appendChild(polSec);
    }

    if (opportunities.length) {
      var oppSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fo-h" });
      oppSec.appendChild(el("h2", { id: "kb-fo-h" }, labels.funding_opportunities_heading));
      var oWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-fo-h" });
      var oTbl = el("table", { class: "kb-table" });
      oTbl.appendChild(el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, "Program & Call"),
        el("th", { scope: "col" }, "Status"),
        el("th", { scope: "col" }, "Deadline"),
        el("th", { scope: "col" }, "Terms / Range"),
        el("th", { scope: "col" }, "Official Link")
      ])));
      var oBody = el("tbody");
      opportunities.forEach(function (o) {
        var oppUrl = (o.source && o.source.url) || o.url || "";
        var linkCell = oppUrl && safeHttpsUrl(oppUrl)
          ? el("a", { href: oppUrl, rel: "noopener noreferrer" }, "Guide \u2197")
          : "\u2014";
        oBody.appendChild(el("tr", null, [
          el("td", null, [el("strong", null, o.name || ""), o.program_name ? el("div", { class: "kb-q-note" }, o.program_name) : null]),
          el("td", null, o.status || "\u2014"),
          el("td", null, o.deadline || "\u2014"),
          el("td", null, (o.amount_range ? o.amount_range + " \u2014 " : "") + (o.terms || "\u2014")),
          el("td", null, linkCell)
        ]));
      });
      oTbl.appendChild(oBody);
      oWrap.appendChild(oTbl);
      oppSec.appendChild(oWrap);
      panel.appendChild(oppSec);
    }

    if (programsMode) {
      if (programs.length) {
        var prSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fprog-h" });
        prSec.appendChild(el("h2", { id: "kb-fprog-h" }, labels.funding_programs_heading + " (" + programs.length + ")"));
        var prSearch = el("input", { id: "kb-prog-search", type: "search", placeholder: "Filter programs, agencies, or focus areas...", value: state.programsQuery });
        prSec.appendChild(el("div", { class: "kb-search-wrap" }, [el("label", { for: "kb-prog-search", class: "visually-hidden" }, "Filter support programs"), prSearch]));
        var prWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-fprog-h" });
        prSec.appendChild(prWrap);
        panel.appendChild(prSec);

        function drawPrograms() {
          clearNode(prWrap);
          var rows = filterPrograms(programs, state.programsQuery);
          if (!rows.length) {
            prWrap.appendChild(el("p", { class: "section-note" }, "No support programs match your filter."));
            return;
          }
          var ptbl = el("table", { class: "kb-table" });
          ptbl.appendChild(el("thead", null, el("tr", null, [
            el("th", { scope: "col" }, "Program"),
            el("th", { scope: "col" }, "Agency"),
            el("th", { scope: "col" }, "Focus"),
            el("th", { scope: "col" }, "Terms / Eligibility"),
            el("th", { scope: "col" }, "Official Portal")
          ])));
          var ptb = el("tbody");
          rows.forEach(function (pr) {
            var pUrl = pr.url || (pr.source && pr.source.url) || "";
            var pLink = pUrl && safeHttpsUrl(pUrl)
              ? el("a", { href: pUrl, rel: "noopener noreferrer" }, "Portal \u2197")
              : "\u2014";
            ptb.appendChild(el("tr", null, [
              el("td", null, el("strong", null, pr.name || "")),
              el("td", null, pr.agency || "\u2014"),
              el("td", null, pr.focus || "\u2014"),
              el("td", null, pr.terms || "\u2014"),
              el("td", null, pLink)
            ]));
          });
          ptbl.appendChild(ptb);
          prWrap.appendChild(ptbl);
        }
        prSearch.addEventListener("input", function () { state.programsQuery = prSearch.value || ""; drawPrograms(); });
        drawPrograms();
      }
      return;
    }

    var ptSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fpt-h" });
    ptSec.appendChild(el("h2", { id: "kb-fpt-h" }, "Verified Funding by Province & Territory (10 + 3)"));
    var maxPt = f.provinces.reduce(function (m, p) { return Math.max(m, p.total_cad || 0); }, 1);
    var bList = el("div", { class: "kb-bar-list" });
    f.provinces.forEach(function (p) {
      bList.appendChild(el("div", { class: "kb-bar-row" }, [
        el("span", null, el("strong", null, p.name + " (" + p.code + ")")),
        el("meter", { class: "kb-bar-meter", min: "0", max: String(maxPt), value: String(p.total_cad), "aria-label": p.name + " verified funding" }),
        el("span", { class: "kb-num" }, p.total_cad > 0 ? formatCadShort(p.total_cad) + " (" + p.awards_count + ")" : "0 verified")
      ]));
    });
    ptSec.appendChild(bList);
    panel.appendChild(ptSec);

    var awSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-faw-h" });
    awSec.appendChild(el("h2", { id: "kb-faw-h" }, "Search Verified Awards (" + s.verified_awards + " Total)"));

    var controls = el("div", { class: "kb-inline-controls" });
    var qInput = el("input", { id: "kb-aw-search", type: "search", placeholder: "Recipient, city, project...", value: state.awardsQuery });
    var ptSel = el("select", { id: "kb-aw-pt" }, [el("option", { value: "all" }, "All provinces / territories")].concat(
      f.provinces.map(function (p) { return el("option", { value: p.code }, p.name + " (" + p.awards_count + ")"); })
    ));
    var prSel = el("select", { id: "kb-aw-prog" }, [el("option", { value: "all" }, "All programs")].concat(
      programs.map(function (p) { return el("option", { value: p.id }, p.name + " (" + p.awards_count + ")"); })
    ));
    var clsSel = el("select", { id: "kb-aw-cls" }, [
      el("option", { value: "all" }, "All classes (A & B)"),
      el("option", { value: "A" }, "Class A (AI-specific)"),
      el("option", { value: "B" }, "Class B (Mixed project)")
    ]);
    var itChk = el("input", { id: "kb-aw-it", type: "checkbox", checked: state.awardsItOnly });

    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "kb-aw-search" }, "Search"), qInput]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "kb-aw-pt" }, "Province / Territory"), ptSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "kb-aw-prog" }, "Program"), prSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "kb-aw-cls" }, "Classification"), clsSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, el("label", { class: "kb-check-label" }, [itChk, "Clinical IT / Data focus"])));
    awSec.appendChild(controls);

    var awMeta = el("p", { class: "results-count", "aria-live": "polite" });
    var awWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-faw-h" });
    var awPager = el("div", { class: "kb-pagination" });
    awSec.appendChild(awMeta);
    awSec.appendChild(awWrap);
    awSec.appendChild(awPager);
    panel.appendChild(awSec);

    function drawAwards() {
      var filtered = filterAwards(f.awards, {
        pt: state.awardsPt,
        program: state.awardsProg,
        cls: state.awardsCls,
        healthItOnly: state.awardsItOnly,
        query: state.awardsQuery
      });
      var sumCad = filtered.reduce(function (acc, r) { return acc + r.amount_cad; }, 0);
      var pages = Math.max(1, Math.ceil(filtered.length / AWARDS_PAGE_SIZE));
      if (state.awardsPage > pages) state.awardsPage = pages;
      var start = (state.awardsPage - 1) * AWARDS_PAGE_SIZE;
      var slice = filtered.slice(start, start + AWARDS_PAGE_SIZE);

      awMeta.textContent = filtered.length + " matching award(s) totaling " + formatCad(sumCad);
      clearNode(awWrap);
      if (!slice.length) {
        awWrap.appendChild(el("p", { class: "section-note" }, "No verified awards match the active filters."));
      } else {
        var t = el("table", { class: "kb-table" });
        t.appendChild(el("thead", null, el("tr", null, [
          el("th", { scope: "col" }, "Recipient"),
          el("th", { scope: "col" }, "PT"),
          el("th", { scope: "col" }, "Program & Agency"),
          el("th", { scope: "col" }, "Amount (CAD)"),
          el("th", { scope: "col" }, "Date"),
          el("th", { scope: "col" }, "Project Summary & Sources")
        ])));
        var tb = el("tbody");
        slice.forEach(function (a) {
          var srcLinks = el("div", { class: "kb-source-links" });
          (a.sources || []).forEach(function (src) {
            if (safeHttpsUrl(src.url)) {
              srcLinks.appendChild(el("a", { href: src.url, rel: "noopener noreferrer" }, src.label + " \u2197"));
            }
          });
          tb.appendChild(el("tr", null, [
            el("td", null, [el("strong", null, a.recipient), a.city ? el("div", { class: "kb-q-note" }, a.city) : null]),
            el("td", null, a.pt),
            el("td", null, [a.program_name, el("div", { class: "kb-q-note" }, a.agency + " \u00b7 Class " + a.cls)]),
            el("td", { class: "kb-num" }, formatCad(a.amount_cad)),
            el("td", null, a.date),
            el("td", null, [a.project, srcLinks])
          ]));
        });
        t.appendChild(tb);
        awWrap.appendChild(t);
      }

      clearNode(awPager);
      var prev = el("button", { type: "button", class: "btn btn-small btn-secondary", disabled: state.awardsPage <= 1 }, "Previous");
      var next = el("button", { type: "button", class: "btn btn-small btn-secondary", disabled: state.awardsPage >= pages }, "Next");
      prev.addEventListener("click", function () { state.awardsPage -= 1; drawAwards(); });
      next.addEventListener("click", function () { state.awardsPage += 1; drawAwards(); });
      awPager.appendChild(el("span", null, "Page " + state.awardsPage + " of " + pages));
      awPager.appendChild(el("div", { class: "kb-hero-actions" }, [prev, next]));
    }

    qInput.addEventListener("input", function () { state.awardsQuery = qInput.value || ""; state.awardsPage = 1; drawAwards(); });
    ptSel.addEventListener("change", function () { state.awardsPt = ptSel.value; state.awardsPage = 1; drawAwards(); });
    prSel.addEventListener("change", function () { state.awardsProg = prSel.value; state.awardsPage = 1; drawAwards(); });
    clsSel.addEventListener("change", function () { state.awardsCls = clsSel.value; state.awardsPage = 1; drawAwards(); });
    itChk.addEventListener("change", function () { state.awardsItOnly = itChk.checked; state.awardsPage = 1; drawAwards(); });

    drawAwards();
  }

  function renderLegal(panel, data, labels) {
    clearNode(panel);

    var mSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-lm-h" });
    mSec.appendChild(el("h2", { id: "kb-lm-h" }, labels.legal_matrix_heading));
    var search = el("input", { id: "kb-legal-search", type: "search", placeholder: labels.legal_search_placeholder });
    mSec.appendChild(el("div", { class: "kb-search-wrap" }, [el("label", { for: "kb-legal-search", class: "visually-hidden" }, "Filter legal cross-reference"), search]));
    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-lm-h" });
    mSec.appendChild(wrap);
    panel.appendChild(mSec);

    function drawMatrix() {
      clearNode(wrap);
      var q = state.legalQuery.trim().toLowerCase();
      var rows = data.legal_matrix.filter(function (r) {
        if (!q) return true;
        return (r.rule + " " + r.authorities + " " + r.status).toLowerCase().indexOf(q) !== -1;
      });
      var tbl = el("table", { class: "kb-table" });
      tbl.appendChild(el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, labels.legal_col_rule),
        el("th", { scope: "col" }, "Primary Legal Authorities"),
        el("th", { scope: "col" }, "Mandate / Standard")
      ])));
      var tb = el("tbody");
      rows.forEach(function (r) {
        tb.appendChild(el("tr", null, [
          el("td", null, r.rule),
          el("td", null, el("strong", null, r.authorities)),
          el("td", null, r.status)
        ]));
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
    }
    search.addEventListener("input", function () { state.legalQuery = search.value || ""; drawMatrix(); });
    drawMatrix();

    var dSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-dec-h" });
    dSec.appendChild(el("h2", { id: "kb-dec-h" }, labels.decisions_heading));
    var dGrid = el("div", { class: "kb-triage-grid" });
    data.decisions.forEach(function (d) {
      var kids = [
        el("div", { class: "kb-module-head" }, [
          el("h3", { class: "kb-card-title" }, d.name),
          el("span", { class: "kb-module-auth" }, d.date)
        ]),
        el("p", { class: "kb-card-jurisdiction" }, d.topic),
        el("p", { class: "kb-card-body" }, d.summary)
      ];
      if (d.url && safeHttpsUrl(d.url)) {
        kids.push(el("div", { class: "kb-card-actions" }, el("a", { class: "btn btn-small btn-secondary", href: d.url, rel: "noopener noreferrer" }, "Official Source \u2197")));
      }
      dGrid.appendChild(el("article", { class: "kb-card" }, kids));
    });
    dSec.appendChild(dGrid);
    panel.appendChild(dSec);

    var sSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-src-h" });
    sSec.appendChild(el("h2", { id: "kb-src-h" }, labels.sources_heading));
    var sGrid = el("div", { class: "kb-grid" });
    data.sources.forEach(function (s) {
      var kids = [
        el("span", { class: "kb-tag" }, s.category),
        el("h3", { class: "kb-card-title" }, s.title),
        el("p", { class: "kb-card-jurisdiction" }, s.authority),
        el("p", { class: "kb-card-body" }, s.note)
      ];
      if (safeHttpsUrl(s.url)) {
        kids.push(el("div", { class: "kb-card-actions" }, el("a", { class: "btn btn-small btn-secondary", href: s.url, rel: "noopener noreferrer" }, "Open Official Source \u2197")));
      }
      sGrid.appendChild(el("article", { class: "kb-card" }, kids));
    });
    sSec.appendChild(sGrid);
    panel.appendChild(sSec);
  }

  function initGuide(data) {
    var main = document.getElementById("main-content");
    var slug = (main && main.getAttribute("data-kb-slug")) || data.slug || "medical-it";
    var kbTitle = (main && main.getAttribute("data-kb-title")) || data.title_en || slug;
    var labels = resolveLabels(data);
    var storageKeys = getStorageKeys(slug);
    state.assessmentKey = storageKeys.assessment;
    state.vendorKey = storageKeys.vendor;
    state.assessmentAnswers = readStorageJson(state.assessmentKey, {});
    state.vendorChecks = readStorageJson(state.vendorKey, {});

    var updated = document.getElementById("kb-updated");
    if (updated && data.updated_at) updated.textContent = String(data.updated_at);
    var bcCurrent = document.getElementById("bc-kb-current");
    if (bcCurrent && kbTitle) bcCurrent.textContent = String(kbTitle);
    var tablist = document.getElementById("kb-tablist");
    if (tablist && kbTitle) tablist.setAttribute("aria-label", String(kbTitle) + " sections");

    var tabs = Array.prototype.slice.call(document.querySelectorAll(".kb-tab"));
    tabs.forEach(function (t) {
      var tabKey = "tab_" + t.getAttribute("data-tab");
      if (labels[tabKey]) t.textContent = labels[tabKey];
    });
    var panels = {
      overview: document.getElementById("panel-overview"),
      assessment: document.getElementById("panel-assessment"),
      vendor: document.getElementById("panel-vendor"),
      breach: document.getElementById("panel-breach"),
      funding: document.getElementById("panel-funding"),
      legal: document.getElementById("panel-legal")
    };

    renderOverview(panels.overview, data, labels);
    renderAssessment(panels.assessment, data, labels);
    renderVendorAudit(panels.vendor, data, labels);
    renderBreachAndTemplates(panels.breach, data, labels);
    renderFunding(panels.funding, data, labels);
    renderLegal(panels.legal, data, labels);

    function activateTab(slug, updateHash) {
      var chosen = VALID_TABS.indexOf(slug) !== -1 ? slug : "overview";
      state.activeTab = chosen;
      tabs.forEach(function (t) {
        var isSel = t.getAttribute("data-tab") === chosen;
        t.setAttribute("aria-selected", isSel ? "true" : "false");
        t.setAttribute("tabindex", isSel ? "0" : "-1");
      });
      VALID_TABS.forEach(function (key) {
        if (panels[key]) panels[key].hidden = key !== chosen;
      });
      if (updateHash) {
        try { window.history.replaceState(null, "", "#tab=" + chosen); } catch (_e) {}
      }
    }

    tabs.forEach(function (tab, idx) {
      tab.addEventListener("click", function () {
        activateTab(tab.getAttribute("data-tab"), true);
      });
      tab.addEventListener("keydown", function (ev) {
        var targetIdx = -1;
        if (ev.key === "ArrowRight") targetIdx = (idx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") targetIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") targetIdx = 0;
        else if (ev.key === "End") targetIdx = tabs.length - 1;
        if (targetIdx !== -1) {
          ev.preventDefault();
          tabs[targetIdx].focus();
          activateTab(tabs[targetIdx].getAttribute("data-tab"), true);
        }
      });
    });

    activateTab(parseTabHash(window.location.hash), false);
    window.addEventListener("hashchange", function () {
      activateTab(parseTabHash(window.location.hash), false);
    });
  }

  function boot() {
    initChrome();
    var main = document.getElementById("main-content");
    if (!main) return;
    var mode = main.getAttribute("data-kb-mode");
    var dataUrl = mode === "guide"
      ? (main.getAttribute("data-kb-data") || "/assets/data/kb-medical-it.json")
      : "/assets/data/knowledgebase.json";

    if (!dataUrl.startsWith("/") || dataUrl.startsWith("//") || dataUrl.indexOf("..") !== -1) {
      return;
    }

    fetch(dataUrl, { credentials: "omit" })
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (payload) {
        if (mode === "hub") renderHub(payload);
        else if (mode === "guide") initGuide(payload);
      })
      .catch(function () {
        var errBox = document.getElementById("kb-error");
        if (errBox) errBox.hidden = false;
      });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
