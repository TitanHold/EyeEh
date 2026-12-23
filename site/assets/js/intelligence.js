(function () {
  "use strict";

  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var ENTITIES_URL = "/assets/data/entities-index.json";
  var LITIGATION_URL = "/assets/data/litigation-feed.json";
  var PAGE_SIZE = 30;
  var VALID_TABS = ["entities", "litigation", "sources"];

  var ALLOWED_TAGS = {
    a: true, article: true, button: true, code: true, div: true, h2: true, h3: true,
    input: true, label: true, li: true, option: true, p: true, section: true,
    select: true, span: true, strong: true, table: true, tbody: true, td: true,
    th: true, thead: true, tr: true, ul: true
  };
  var FORBIDDEN_ATTR_RE = /^(on|style$|srcdoc$|formaction$)/i;
  var CSV_FORMULA_RE = /^[=+\-@\t\r]/;

  var SECTOR_LABELS = {
    "financial-services": "Financial Services & Banking",
    "healthcare": "Healthcare & Life Sciences",
    "retail-hospitality": "Retail, Hospitality & POS",
    "public-sector": "Public Sector & GovTech",
    "logistics-supply-chain": "Logistics, Aviation & Supply Chain",
    "professional-services": "Legal, Accounting & Professional Services",
    "telecom-msp": "Telecom, MSP & IT Infrastructure",
    "education-research": "Education & Research",
    "energy-utilities": "Energy, Resources & Utilities",
    "saas-digital-commerce": "SaaS, Cloud & Digital Commerce",
    "other": "Other / Multi-Sector"
  };

  var TOPIC_LABELS = {
    data_breach: ["Data Breach", "Fuite de données"],
    ransomware_extortion: ["Ransomware / Extortion", "Rançongiciel / Extorsion"],
    privacy_statute: ["Privacy Law / Tribunal", "Lois vie privée / Tribunal"],
    class_action: ["Class Action / Tort", "Action collective"],
    telecom_network_casl: ["Telecom / CASL", "Télécoms / LCAP"],
    financial_payments: ["Financial / Payments", "Finance / Paiements"],
    ai_automated_decision: ["AI / Biometrics", "IA / Biométrie"],
    legislation: ["Federal Legislation", "Projet de loi fédéral"],
    sec_cyber_disclosure: ["SEC Cyber Disclosure", "Divulgation cyber SEC"]
  };

  var SOURCE_LABELS = {
    osfi_frfi: "OSFI FRFI",
    boc_rpaa: "BoC RPAA",
    sec_edgar_ca: "SEC EDGAR (CA)",
    cra_charities: "CRA Charity",
    qc_rena: "Québec RENA",
    eyeeh_services: "EyeEh Monitored",
    eyeeh_networks: "CA ASN / ISP",
    kb_registries: "KB Approved Operator"
  };

  var I18N = {
    skip_to_main: ["Skip to main content", "Aller au contenu principal"],
    tagline: ["Entity Impact & Legal Intelligence", "Impacts d'entités et veille juridique"],
    nav_primary: ["Primary", "Navigation principale"],
    nav_menu: ["Menu", "Menu"],
    nav_status: ["Status", "État"],
    nav_sectors: ["Sectors", "Secteurs"],
    nav_network: ["Network (CA)", "Réseau (CA)"],
    nav_breaches: ["Breaches", "Fuites"],
    nav_knowledge: ["Knowledge", "Guides"],
    nav_intelligence: ["Intelligence", "Renseignements"],
    nav_builder: ["Custom Builder", "Concepteur"],
    lang_group: ["Language", "Langue"],
    theme_group: ["Color theme", "Thème de couleur"],
    theme_system: ["System", "Système"],
    theme_light: ["Light", "Clair"],
    theme_dark: ["Dark", "Sombre"],
    page_heading: ["Canadian Entity Impact & Legal Litigation Intelligence", "Base canadienne d'entités et veille juridique"],
    btn_registries: ["Corporate Registries", "Registres corporatifs"],
    btn_report_tip: ["Report a Breach", "Signaler une fuite"],
    page_tagline: [
      "Centralized directory of Canadian regulated entities, telecom ASNs, monitored vendors, and breach-impacted organizations paired with metadata-only monitoring of CanLII, Canadian courts, and privacy tribunals.",
      "Répertoire centralisé des entités canadiennes réglementées, ASN télécoms, fournisseurs surveillés et organisations touchées, jumelé au suivi par métadonnées de CanLII, des tribunaux et des commissaires à la vie privée."
    ],
    kb_disclaimer: [
      "Informational context only — not legal advice. Legal entries link to official court, privacy tribunal, and CanLII metadata only; EyeEh never mirrors full-text judgments. Verify entity standing and litigation status at official primary sources.",
      "À titre informatif seulement — ne constitue pas un avis juridique. Les entrées juridiques pointent uniquement vers les métadonnées officielles et CanLII; aucun texte intégral de jugement n'est copié."
    ],
    kpi_entities: ["Tracked Entities", "Entités suivies"],
    kpi_entities_note: ["OSFI FRFIs, BoC RPAA, SEC EDGAR CA, CRA charities, Québec RENA, ISPs & impacted entities", "IFRF BSIF, RPAA, SEC EDGAR CA, organismes ARC, RENA QC, FAI et entités touchées"],
    kpi_impacted: ["Impacted Entities", "Entités touchées"],
    kpi_impacted_note: ["Linked to breaches, advisories, regulator notices, or litigation", "Liées à des fuites, avis, notifications ou litiges"],
    kpi_cases: ["Legal Decisions & Notices", "Décisions et avis juridiques"],
    kpi_cases_note: ["Filtered cyber, privacy, breach, class action, telecom & AI matters", "Cyber, vie privée, fuites, recours collectifs, télécoms et IA"],
    kpi_sources: ["Active Sources", "Sources actives"],
    kpi_sources_note: ["Zero-key APIs (GLEIF, OrgBook, RENA, CRA, EDGAR, LEGISinfo, RDAP, EPSS) + RSS", "API sans clé (GLEIF, OrgBook, RENA, ARC, EDGAR, LEGISinfo, RDAP, EPSS) + RSS"],
    tab_entities: ["Entity Impact Directory", "Répertoire des entités"],
    tab_litigation: ["Legal & Litigation Monitor", "Veille juridique et litiges"],
    tab_sources: ["Sources & Attribution", "Sources et attribution"],
    err_load: [
      "Unable to load static intelligence snapshots right now. Try refreshing or inspect the direct JSON files linked below.",
      "Impossible de charger les instantanés de renseignements pour le moment. Réessayez ou consultez les fichiers JSON directs ci-dessous."
    ],
    footer_updated: ["Intelligence snapshot:", "Instantané renseignements :"],
    footer_privacy: [
      "Privacy: This dashboard uses cookieless Cloudflare Web Analytics. Zero full-text court judgments are mirrored; all legal links direct to official sources or CanLII.",
      "Confidentialité : Ce tableau utilise Cloudflare Web Analytics sans témoins. Aucun jugement intégral n'est reproduit."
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

  function safeHttpsUrl(raw) {
    if (typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed || trimmed.length > 512 || /[\u0000-\u001f\u007f\\]/.test(trimmed)) return null;
    var parsed;
    try { parsed = new URL(trimmed); } catch (_e) { return null; }
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.port && parsed.port !== "443") return null;
    if (isBlockedHost(parsed.hostname)) return null;
    return parsed.toString();
  }

  function csvCell(raw) {
    var s = String(raw === null || raw === undefined ? "" : raw);
    if (CSV_FORMULA_RE.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function el(tag, attrs, children) {
    var lower = String(tag || "").toLowerCase();
    if (!ALLOWED_TAGS[lower]) throw new Error("Disallowed tag: " + lower);
    var node = document.createElement(lower);
    if (attrs && typeof attrs === "object") {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (FORBIDDEN_ATTR_RE.test(k)) throw new Error("Disallowed attribute: " + k);
        if (k === "href") {
          if (String(v).startsWith("#") || (String(v).startsWith("/") && !String(v).startsWith("//"))) {
            node.setAttribute("href", String(v));
            return;
          }
          var checked = safeHttpsUrl(String(v));
          if (!checked) throw new Error("Unsafe href: " + String(v));
          node.setAttribute("href", checked);
          return;
        }
        if (k === "hidden" || k === "disabled" || k === "checked" || k === "selected") {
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
    if (children !== null && children !== undefined && children !== false) {
      var list = Array.isArray(children) ? children : [children];
      list.forEach(function (c) {
        if (c === null || c === undefined || c === false) return;
        if (typeof c === "string" || typeof c === "number") {
          node.appendChild(document.createTextNode(String(c)));
        } else {
          node.appendChild(c);
        }
      });
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function parseHash(hashStr) {
    var raw = String(hashStr || "").replace(/^#/, "");
    var params = new URLSearchParams(raw.indexOf("=") !== -1 ? raw : ("tab=" + raw));
    var tab = (params.get("tab") || "entities").toLowerCase();
    return {
      tab: VALID_TABS.indexOf(tab) !== -1 ? tab : "entities",
      sector: (params.get("sector") || "all").toLowerCase(),
      pt: (params.get("pt") || "all").toUpperCase(),
      topic: (params.get("topic") || "all").toLowerCase(),
      q: params.get("q") || ""
    };
  }

  function filterEntities(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts || {};
    var sector = o.sector || "all";
    var pt = o.pt || "all";
    var source = o.source || "all";
    var impactedOnly = Boolean(o.impactedOnly);
    var q = String(o.q || "").trim().toLowerCase();
    return arr.filter(function (ent) {
      if (sector !== "all" && ent.sector !== sector) return false;
      if (pt !== "all" && pt !== "ALL") {
        var jlist = Array.isArray(ent.jurisdictions) ? ent.jurisdictions : [ent.jurisdiction];
        if (jlist.indexOf(pt) === -1 && jlist.indexOf("CA") === -1) return false;
      }
      if (source !== "all" && ent.registry_source !== source) return false;
      if (impactedOnly && !(ent.impact_score > 0)) return false;
      if (!q) return true;
      var hay = [
        ent.name, ent.legal_name, ent.domain || "", ent.registry_id || "", ent.sector,
        ent.lei || "", ent.bc_orgbook_id || "", ent.sec_cik || "", ent.arin_handle || "",
        (ent.tickers || []).join(" "), (ent.asns || []).join(" ")
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterCases(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts || {};
    var topic = o.topic || "all";
    var pt = o.pt || "all";
    var matchedOnly = Boolean(o.matchedOnly);
    var q = String(o.q || "").trim().toLowerCase();
    return arr.filter(function (c) {
      if (topic !== "all" && (c.topic_tags || []).indexOf(topic) === -1) return false;
      if (pt !== "all" && pt !== "ALL" && c.jurisdiction !== pt) return false;
      if (matchedOnly && (!c.matched_entities || !c.matched_entities.length)) return false;
      if (!q) return true;
      var entNames = (c.matched_entities || []).map(function (m) { return m.name; }).join(" ");
      var hay = [c.title, c.summary, c.citation || "", c.court_name, entNames].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  globalThis.__EYEEH_INTEL_PURE__ = {
    safeHttpsUrl: safeHttpsUrl,
    csvCell: csvCell,
    el: el,
    parseHash: parseHash,
    filterEntities: filterEntities,
    filterCases: filterCases
  };

  if (typeof window === "undefined" || typeof document === "undefined" || typeof fetch !== "function") {
    return;
  }

  var state = {
    lang: "en",
    tab: "entities",
    entSector: "all",
    entPt: "all",
    entSource: "all",
    entImpactedOnly: false,
    entQuery: "",
    entPage: 1,
    litTopic: "all",
    litPt: "all",
    litMatchedOnly: false,
    litQuery: "",
    litPage: 1,
    entitiesData: null,
    litigationData: null
  };

  function tr(key) {
    var e = I18N[key];
    if (!e) return key;
    return state.lang === "fr" ? e[1] : e[0];
  }

  function applyTheme(choice) {
    var valid = choice === "light" || choice === "dark" ? choice : "system";
    if (valid === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", valid);
    document.querySelectorAll("[data-theme-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-theme-choice") === valid ? "true" : "false");
    });
    try { localStorage.setItem(THEME_STORAGE_KEY, valid); } catch (_e) {}
  }

  function applyLang(choice) {
    state.lang = choice === "fr" ? "fr" : "en";
    document.documentElement.setAttribute("lang", state.lang);
    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      var k = node.getAttribute("data-i18n");
      if (I18N[k]) node.textContent = tr(k);
    });
    document.querySelectorAll("[data-i18n-aria]").forEach(function (node) {
      var k = node.getAttribute("data-i18n-aria");
      if (I18N[k]) node.setAttribute("aria-label", tr(k));
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-lang-choice") === state.lang ? "true" : "false");
    });
    try { localStorage.setItem(LANG_STORAGE_KEY, state.lang); } catch (_e) {}
  }

  function updateHash() {
    try {
      var p = new URLSearchParams();
      p.set("tab", state.tab);
      if (state.tab === "entities") {
        if (state.entSector !== "all") p.set("sector", state.entSector);
        if (state.entPt !== "all") p.set("pt", state.entPt);
        if (state.entQuery.trim()) p.set("q", state.entQuery.trim());
      } else if (state.tab === "litigation") {
        if (state.litTopic !== "all") p.set("topic", state.litTopic);
        if (state.litPt !== "all") p.set("pt", state.litPt);
        if (state.litQuery.trim()) p.set("q", state.litQuery.trim());
      }
      window.history.replaceState(null, "", "#" + p.toString());
    } catch (_e) {}
  }

  function downloadCsv(filename, headers, rows) {
    var lines = [headers.map(csvCell).join(",")];
    rows.forEach(function (r) { lines.push(r.map(csvCell).join(",")); });
    var blob = new Blob([lines.join("\n") + "\n"], { type: "text/csv;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.setAttribute("href", url);
    a.setAttribute("download", filename);
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function ptSelectOptions() {
    return [
      ["all", "All jurisdictions"], ["CA", "Federal / Pan-Canadian (CA)"],
      ["BC", "BC"], ["AB", "AB"], ["SK", "SK"], ["MB", "MB"], ["ON", "ON"],
      ["QC", "QC"], ["NB", "NB"], ["NS", "NS"], ["PE", "PE"], ["NL", "NL"],
      ["YT", "YT"], ["NT", "NT"], ["NU", "NU"]
    ].map(function (pair) { return el("option", { value: pair[0] }, pair[1]); });
  }

  function renderEntitiesPanel(panel, data) {
    clearNode(panel);
    var sec = el("section", { class: "kb-section-block", "aria-labelledby": "ent-h" });
    sec.appendChild(el("h2", { id: "ent-h" }, "Centralized Canadian Entity Impact Directory"));

    var controls = el("div", { class: "kb-inline-controls" });
    var qIn = el("input", { id: "ent-q", type: "search", placeholder: "Name, domain, ASN, registry ID...", value: state.entQuery });
    var secSel = el("select", { id: "ent-sec" }, [el("option", { value: "all" }, "All sectors")].concat(
      Object.keys(SECTOR_LABELS).map(function (k) { return el("option", { value: k }, SECTOR_LABELS[k]); })
    ));
    secSel.value = state.entSector;
    var ptSel = el("select", { id: "ent-pt" }, ptSelectOptions());
    ptSel.value = state.entPt;
    var srcSel = el("select", { id: "ent-src" }, [
      el("option", { value: "all" }, "All sources"),
      el("option", { value: "osfi_frfi" }, "OSFI Regulated FIs"),
      el("option", { value: "boc_rpaa" }, "Bank of Canada RPAA PSPs"),
      el("option", { value: "sec_edgar_ca" }, "SEC EDGAR (Dual-Listed CA)"),
      el("option", { value: "cra_charities" }, "CRA Charities"),
      el("option", { value: "qc_rena" }, "Québec RENA (AMP)"),
      el("option", { value: "eyeeh_services" }, "EyeEh Monitored Services"),
      el("option", { value: "eyeeh_networks" }, "Canadian ISP / ASN"),
      el("option", { value: "kb_registries" }, "Approved Operators (KB)")
    ]);
    srcSel.value = state.entSource;
    var impChk = el("input", { id: "ent-imp", type: "checkbox", checked: state.entImpactedOnly });
    var exportBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, "Export CSV");

    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "ent-q" }, "Search"), qIn]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "ent-sec" }, "Sector"), secSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "ent-pt" }, "Jurisdiction"), ptSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "ent-src" }, "Source"), srcSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, el("label", { class: "kb-check-label" }, [impChk, "Impacted only"])));
    controls.appendChild(el("div", { class: "kb-control-field" }, exportBtn));
    sec.appendChild(controls);

    var meta = el("p", { class: "results-count", "aria-live": "polite" });
    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "ent-h" });
    var pager = el("div", { class: "kb-pagination" });
    sec.appendChild(meta);
    sec.appendChild(wrap);
    sec.appendChild(pager);
    panel.appendChild(sec);

    function draw() {
      var rows = filterEntities(data.entities, {
        sector: state.entSector, pt: state.entPt, source: state.entSource,
        impactedOnly: state.entImpactedOnly, q: state.entQuery
      });
      var pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
      if (state.entPage > pages) state.entPage = pages;
      var slice = rows.slice((state.entPage - 1) * PAGE_SIZE, state.entPage * PAGE_SIZE);
      meta.textContent = rows.length + " matching entity record(s) (of " + (data.summary.total_entities || 0) + " tracked)";
      clearNode(wrap);
      if (!slice.length) {
        wrap.appendChild(el("p", { class: "section-note" }, "No entities match the active filters."));
      } else {
        var tbl = el("table", { class: "kb-table" });
        tbl.appendChild(el("thead", null, el("tr", null, [
          el("th", { scope: "col" }, "Entity"),
          el("th", { scope: "col" }, "Sector & PT"),
          el("th", { scope: "col" }, "Source / Standing"),
          el("th", { scope: "col" }, "Impacts"),
          el("th", { scope: "col" }, "Verify")
        ])));
        var tb = el("tbody");
        slice.forEach(function (ent) {
          var impNodes = [el("span", { class: "kb-badge-level" }, "Score " + ent.impact_score)];
          var counts = [];
          if (ent.breach_count > 0) counts.push(ent.breach_count + " breach");
          if (ent.advisory_count > 0) counts.push(ent.advisory_count + " adv");
          if (ent.litigation_count > 0) counts.push(ent.litigation_count + " legal");
          if (counts.length) impNodes.push(el("div", { class: "kb-q-note" }, counts.join(" \u00b7 ")));
          var topImp = (ent.impacts || [])[0];
          if (topImp && topImp.title) {
            impNodes.push(el("div", { class: "kb-q-note" }, topImp.title));
          }
          var enrichBits = [];
          if (ent.lei) enrichBits.push("LEI: " + ent.lei);
          if (ent.bc_orgbook_id) enrichBits.push("BC: " + ent.bc_orgbook_id);
          if (ent.sec_cik) enrichBits.push("SEC: " + ent.sec_cik + ((ent.tickers && ent.tickers.length) ? " (" + ent.tickers.join("/") + ")" : ""));
          if (ent.arin_handle) enrichBits.push("ARIN: " + ent.arin_handle);
          if (ent.dnssec_signed === true) enrichBits.push("DNSSEC \u2713");
          else if (ent.dnssec_signed === false) enrichBits.push("DNSSEC unsigned");
          if (ent.federal_contracts_count > 0) enrichBits.push("Fed contracts: " + ent.federal_contracts_count);
          tb.appendChild(el("tr", null, [
            el("td", null, [
              el("strong", null, ent.name),
              ent.domain ? el("div", { class: "kb-q-note" }, ent.domain) : null,
              (ent.asns && ent.asns.length) ? el("div", { class: "kb-q-note" }, ent.asns.map(function (a) { return "AS" + a; }).join(", ")) : null,
              enrichBits.length ? el("div", { class: "kb-q-note" }, enrichBits.join(" \u00b7 ")) : null
            ]),
            el("td", null, [
              SECTOR_LABELS[ent.sector] || ent.sector,
              el("div", { class: "kb-q-note" }, (ent.jurisdictions || [ent.jurisdiction]).join(", "))
            ]),
            el("td", null, [
              SOURCE_LABELS[ent.registry_source] || ent.registry_source,
              el("div", { class: "kb-q-note" }, ent.standing + (ent.registry_id ? " \u00b7 " + ent.registry_id : ""))
            ]),
            el("td", null, impNodes),
            el("td", null, safeHttpsUrl(ent.verification_url) ? el("a", { href: ent.verification_url, rel: "noopener noreferrer" }, "Official \u2197") : "\u2014")
          ]));
        });
        tbl.appendChild(tb);
        wrap.appendChild(tbl);
      }

      clearNode(pager);
      var prev = el("button", { type: "button", class: "btn btn-small btn-secondary", disabled: state.entPage <= 1 }, "Previous");
      var next = el("button", { type: "button", class: "btn btn-small btn-secondary", disabled: state.entPage >= pages }, "Next");
      prev.addEventListener("click", function () { state.entPage -= 1; draw(); });
      next.addEventListener("click", function () { state.entPage += 1; draw(); });
      pager.appendChild(el("span", null, "Page " + state.entPage + " of " + pages));
      pager.appendChild(el("div", { class: "kb-hero-actions" }, [prev, next]));
    }

    exportBtn.addEventListener("click", function () {
      var rows = filterEntities(data.entities, {
        sector: state.entSector, pt: state.entPt, source: state.entSource,
        impactedOnly: state.entImpactedOnly, q: state.entQuery
      });
      downloadCsv(
        "eyeeh-entities.csv",
        ["name", "sector", "jurisdiction", "domain", "registry_source", "standing", "impact_score", "breach_count", "advisory_count", "litigation_count"],
        rows.map(function (r) {
          return [r.name, r.sector, r.jurisdiction, r.domain || "", r.registry_source, r.standing, r.impact_score, r.breach_count, r.advisory_count, r.litigation_count];
        })
      );
    });

    qIn.addEventListener("input", function () { state.entQuery = qIn.value || ""; state.entPage = 1; updateHash(); draw(); });
    secSel.addEventListener("change", function () { state.entSector = secSel.value; state.entPage = 1; updateHash(); draw(); });
    ptSel.addEventListener("change", function () { state.entPt = ptSel.value; state.entPage = 1; updateHash(); draw(); });
    srcSel.addEventListener("change", function () { state.entSource = srcSel.value; state.entPage = 1; draw(); });
    impChk.addEventListener("change", function () { state.entImpactedOnly = impChk.checked; state.entPage = 1; draw(); });
    draw();
  }

  function renderLitigationPanel(panel, data) {
    clearNode(panel);
    var sec = el("section", { class: "kb-section-block", "aria-labelledby": "lit-h" });
    sec.appendChild(el("h2", { id: "lit-h" }, "CanLII, Court & Privacy Tribunal Litigation Monitor"));
    sec.appendChild(el("p", { class: "section-note" }, data.compliance_note || ""));

    var controls = el("div", { class: "kb-inline-controls" });
    var qIn = el("input", { id: "lit-q", type: "search", placeholder: "Case name, citation, court, entity...", value: state.litQuery });
    var topicSel = el("select", { id: "lit-topic" }, [el("option", { value: "all" }, "All legal topics")].concat(
      Object.keys(TOPIC_LABELS).map(function (k) { return el("option", { value: k }, TOPIC_LABELS[k][0]); })
    ));
    topicSel.value = state.litTopic;
    var ptSel = el("select", { id: "lit-pt" }, ptSelectOptions());
    ptSel.value = state.litPt;
    var matchChk = el("input", { id: "lit-match", type: "checkbox", checked: state.litMatchedOnly });
    var exportBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, "Export CSV");

    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "lit-q" }, "Search"), qIn]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "lit-topic" }, "Topic"), topicSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "lit-pt" }, "Jurisdiction"), ptSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, el("label", { class: "kb-check-label" }, [matchChk, "Linked entities only"])));
    controls.appendChild(el("div", { class: "kb-control-field" }, exportBtn));
    sec.appendChild(controls);

    var meta = el("p", { class: "results-count", "aria-live": "polite" });
    var grid = el("div", { class: "kb-grid" });
    var pager = el("div", { class: "kb-pagination" });
    sec.appendChild(meta);
    sec.appendChild(grid);
    sec.appendChild(pager);
    panel.appendChild(sec);

    function draw() {
      var rows = filterCases(data.cases, {
        topic: state.litTopic, pt: state.litPt, matchedOnly: state.litMatchedOnly, q: state.litQuery
      });
      var pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
      if (state.litPage > pages) state.litPage = pages;
      var slice = rows.slice((state.litPage - 1) * PAGE_SIZE, state.litPage * PAGE_SIZE);
      meta.textContent = rows.length + " matching decision(s) / notice(s)";
      clearNode(grid);
      if (!slice.length) {
        grid.appendChild(el("p", { class: "section-note" }, "No legal decisions match the active filters."));
      } else {
        slice.forEach(function (c) {
          var tags = el("ul", { class: "kb-tag-list", role: "list" });
          (c.topic_tags || []).forEach(function (tg) {
            var lbl = TOPIC_LABELS[tg] ? TOPIC_LABELS[tg][0] : tg;
            tags.appendChild(el("li", { class: "kb-tag" }, lbl));
          });
          var actions = el("div", { class: "kb-card-actions" });
          if (safeHttpsUrl(c.source_url)) {
            actions.appendChild(el("a", { class: "btn btn-small btn-primary", href: c.source_url, rel: "noopener noreferrer" }, "Official Source \u2197"));
          }
          if (safeHttpsUrl(c.canlii_url) && c.canlii_url !== c.source_url) {
            actions.appendChild(el("a", { class: "btn btn-small btn-secondary", href: c.canlii_url, rel: "noopener noreferrer" }, "Find on CanLII \u2197"));
          }
          var kids = [
            el("div", { class: "kb-module-head" }, [
              el("span", { class: "kb-badge-level" }, c.jurisdiction),
              el("span", { class: "kb-q-note" }, c.published_at + (c.citation ? " \u00b7 " + c.citation : ""))
            ]),
            el("h3", { class: "kb-card-title" }, c.title),
            el("p", { class: "kb-card-jurisdiction" }, c.court_name),
            el("p", { class: "kb-card-body" }, c.summary),
            tags
          ];
          if (c.matched_entities && c.matched_entities.length) {
            kids.push(el("p", { class: "kb-q-note" }, [
              el("strong", null, "Linked entities: "),
              c.matched_entities.map(function (m) { return m.name; }).join(", ")
            ]));
          }
          kids.push(actions);
          grid.appendChild(el("article", { class: "kb-card" }, kids));
        });
      }

      clearNode(pager);
      var prev = el("button", { type: "button", class: "btn btn-small btn-secondary", disabled: state.litPage <= 1 }, "Previous");
      var next = el("button", { type: "button", class: "btn btn-small btn-secondary", disabled: state.litPage >= pages }, "Next");
      prev.addEventListener("click", function () { state.litPage -= 1; draw(); });
      next.addEventListener("click", function () { state.litPage += 1; draw(); });
      pager.appendChild(el("span", null, "Page " + state.litPage + " of " + pages));
      pager.appendChild(el("div", { class: "kb-hero-actions" }, [prev, next]));
    }

    exportBtn.addEventListener("click", function () {
      var rows = filterCases(data.cases, {
        topic: state.litTopic, pt: state.litPt, matchedOnly: state.litMatchedOnly, q: state.litQuery
      });
      downloadCsv(
        "eyeeh-litigation.csv",
        ["published_at", "citation", "court_name", "jurisdiction", "title", "topics", "source_url", "canlii_url"],
        rows.map(function (c) {
          return [c.published_at, c.citation || "", c.court_name, c.jurisdiction, c.title, (c.topic_tags || []).join("; "), c.source_url, c.canlii_url || ""];
        })
      );
    });

    qIn.addEventListener("input", function () { state.litQuery = qIn.value || ""; state.litPage = 1; updateHash(); draw(); });
    topicSel.addEventListener("change", function () { state.litTopic = topicSel.value; state.litPage = 1; updateHash(); draw(); });
    ptSel.addEventListener("change", function () { state.litPt = ptSel.value; state.litPage = 1; updateHash(); draw(); });
    matchChk.addEventListener("change", function () { state.litMatchedOnly = matchChk.checked; state.litPage = 1; draw(); });
    draw();
  }

  function renderSourcesPanel(panel, litData) {
    clearNode(panel);
    var sec = el("section", { class: "kb-section-block", "aria-labelledby": "src-h" });
    sec.appendChild(el("h2", { id: "src-h" }, "Source Health, Attribution & CanLII Compliance"));
    sec.appendChild(el("p", { class: "section-note" }, "CanLII REST API v1 adapter is " + (litData.canlii_api_enabled ? "ACTIVE (metadata-only)." : "standby (activates automatically when CANLII_API_KEY is configured). Zero full-text judgments are stored.")));

    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "src-h" });
    var tbl = el("table", { class: "kb-table" });
    tbl.appendChild(el("thead", null, el("tr", null, [
      el("th", { scope: "col" }, "Source"),
      el("th", { scope: "col" }, "Kind"),
      el("th", { scope: "col" }, "Status"),
      el("th", { scope: "col" }, "Items / Matched"),
      el("th", { scope: "col" }, "Attribution")
    ])));
    var tb = el("tbody");
    (litData.sources || []).forEach(function (s) {
      var stLbl = s.last_status === 200 ? "HTTP 200 OK" : (s.last_status === 0 ? "Standby / Skipped" : "HTTP " + s.last_status);
      tb.appendChild(el("tr", null, [
        el("td", null, el("strong", null, s.name)),
        el("td", null, s.kind),
        el("td", null, stLbl),
        el("td", null, s.item_count + " / " + s.matched_count),
        el("td", null, s.attribution)
      ]));
    });
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    sec.appendChild(wrap);
    panel.appendChild(sec);

    if (Array.isArray(litData.cve_epss) && litData.cve_epss.length > 0) {
      var epssSec = el("section", { class: "kb-section-block", "aria-labelledby": "epss-h" });
      epssSec.appendChild(el("h2", { id: "epss-h" }, "Active CVE Exploitation Risk (FIRST EPSS)"));
      epssSec.appendChild(el("p", { class: "section-note" }, "30-day exploitation probability scores from FIRST EPSS for CVEs currently referenced in EyeEh breach and advisory feeds."));
      var eWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "epss-h" });
      var eTbl = el("table", { class: "kb-table" });
      eTbl.appendChild(el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, "CVE"),
        el("th", { scope: "col" }, "EPSS 30-Day Prob."),
        el("th", { scope: "col" }, "Percentile"),
        el("th", { scope: "col" }, "Date"),
        el("th", { scope: "col" }, "Reference")
      ])));
      var eTb = el("tbody");
      litData.cve_epss.forEach(function (item) {
        var probPct = (Number(item.epss || 0) * 100).toFixed(2) + "%";
        var pctRank = (Number(item.percentile || 0) * 100).toFixed(1) + "%";
        eTb.appendChild(el("tr", null, [
          el("td", null, el("code", null, String(item.cve || ""))),
          el("td", null, probPct),
          el("td", null, pctRank),
          el("td", null, String(item.date || "")),
          el("td", null, safeHttpsUrl(item.nvd_url) ? el("a", { href: item.nvd_url, rel: "noopener noreferrer" }, "NVD \u2197") : "\u2014")
        ]));
      });
      eTbl.appendChild(eTb);
      eWrap.appendChild(eTbl);
      epssSec.appendChild(eWrap);
      panel.appendChild(epssSec);
    }
  }

  function boot() {
    var savedTheme = "system";
    var savedLang = "en";
    try {
      savedTheme = localStorage.getItem(THEME_STORAGE_KEY) || "system";
      savedLang = localStorage.getItem(LANG_STORAGE_KEY) || "en";
    } catch (_e) {}
    applyTheme(savedTheme);
    applyLang(savedLang);

    document.querySelectorAll("[data-theme-choice]").forEach(function (b) {
      b.addEventListener("click", function () { applyTheme(b.getAttribute("data-theme-choice")); });
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (b) {
      b.addEventListener("click", function () { applyLang(b.getAttribute("data-lang-choice")); });
    });

    var h = parseHash(window.location.hash);
    state.tab = h.tab;
    if (h.tab === "entities") {
      state.entSector = h.sector;
      state.entPt = h.pt === "ALL" ? "all" : h.pt;
      state.entQuery = h.q;
    } else if (h.tab === "litigation") {
      state.litTopic = h.topic;
      state.litPt = h.pt === "ALL" ? "all" : h.pt;
      state.litQuery = h.q;
    }

    var tabs = Array.prototype.slice.call(document.querySelectorAll(".kb-tab"));
    var panels = {
      entities: document.getElementById("panel-entities"),
      litigation: document.getElementById("panel-litigation"),
      sources: document.getElementById("panel-sources")
    };

    function activateTab(tab, push) {
      state.tab = VALID_TABS.indexOf(tab) !== -1 ? tab : "entities";
      tabs.forEach(function (t) {
        var sel = t.getAttribute("data-tab") === state.tab;
        t.setAttribute("aria-selected", sel ? "true" : "false");
        t.setAttribute("tabindex", sel ? "0" : "-1");
      });
      VALID_TABS.forEach(function (k) {
        if (panels[k]) panels[k].hidden = k !== state.tab;
      });
      if (push) updateHash();
    }

    tabs.forEach(function (tab, idx) {
      tab.addEventListener("click", function () { activateTab(tab.getAttribute("data-tab"), true); });
      tab.addEventListener("keydown", function (ev) {
        var target = -1;
        if (ev.key === "ArrowRight") target = (idx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") target = (idx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") target = 0;
        else if (ev.key === "End") target = tabs.length - 1;
        if (target !== -1) {
          ev.preventDefault();
          tabs[target].focus();
          activateTab(tabs[target].getAttribute("data-tab"), true);
        }
      });
    });

    activateTab(state.tab, false);

    Promise.all([
      fetch(ENTITIES_URL, { credentials: "omit" }).then(function (r) { if (!r.ok) throw new Error("ent"); return r.json(); }),
      fetch(LITIGATION_URL, { credentials: "omit" }).then(function (r) { if (!r.ok) throw new Error("lit"); return r.json(); })
    ]).then(function (results) {
      state.entitiesData = results[0];
      state.litigationData = results[1];
      var eSum = state.entitiesData.summary || {};
      var lSum = state.litigationData.summary || {};
      var kE = document.getElementById("intel-kpi-entities");
      var kI = document.getElementById("intel-kpi-impacted");
      var kC = document.getElementById("intel-kpi-cases");
      var kS = document.getElementById("intel-kpi-sources");
      var upd = document.getElementById("intel-updated");
      if (kE) kE.textContent = Number(eSum.total_entities || 0).toLocaleString("en-CA");
      if (kI) kI.textContent = Number(eSum.impacted_entities || 0).toLocaleString("en-CA");
      if (kC) kC.textContent = Number(lSum.total_cases || 0).toLocaleString("en-CA");
      if (kS) kS.textContent = String(lSum.sources_active || 0) + " / " + String(lSum.sources_total || 0);
      if (upd && state.entitiesData.snapshot_date) upd.textContent = state.entitiesData.snapshot_date;
      renderEntitiesPanel(panels.entities, state.entitiesData);
      renderLitigationPanel(panels.litigation, state.litigationData);
      renderSourcesPanel(panels.sources, state.litigationData);
    }).catch(function () {
      var err = document.getElementById("intel-error");
      if (err) err.hidden = false;
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
