(function () {
  "use strict";

  var INTAKE_ORIGIN = "https://intake.eyeeh.ca";
  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";

  var ALLOWED_TAGS = {
    a: true, code: true, div: true, p: true, span: true, strong: true, ul: true, li: true
  };
  var FORBIDDEN_ATTR_RE = /^(on|style$|srcdoc$|formaction$)/i;

  var I18N = {
    tagline: ["Public Breach Tip Intake", "Signalement public de fuite"],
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
    skip_to_main: ["Skip to main content", "Aller au contenu principal"],
    bc_report: ["Report a Potential Breach", "Signaler une fuite potentielle"],
    page_heading: ["Report a Potential Canadian Breach", "Signaler une fuite canadienne potentielle"],
    btn_back_breaches: ["\u2190 Back to Breaches Feed", "\u2190 Retour aux fuites"],
    page_tagline: [
      "Tips enter EyeEh's private staging queue (intake.eyeeh.ca) for human verification before anything is published. Submitting here does NOT replace mandatory statutory reporting to CCCS, OPC, IPC, OIPC, or CAI.",
      "Les signalements entrent dans la file privée d'EyeEh (intake.eyeeh.ca) pour vérification humaine. Ce formulaire ne remplace PAS la déclaration légale obligatoire au CCC, au CPVP, à la CIPVP ou à la CAI."
    ],
    safety_title: [
      "Do NOT submit personal, health, or secret data:",
      "N'envoyez AUCUNE donnée personnelle, médicale ou secrète :"
    ],
    safety_body: [
      "Never paste SINs, health card numbers (OHIP), patient charts, payment card numbers, passwords, private keys, API tokens, or stolen data dumps. Automated checks in your browser and on the server block sensitive identifiers immediately.",
      "Ne collez jamais de NAS, numéros de carte santé, dossiers médicaux, numéros de carte de paiement, mots de passe, clés privées ou jetons API."
    ],
    form_heading: ["Submit a Sanitized Breach Tip", "Soumettre un signalement épuré"],
    pow_note: [
      "To deter automated spam without CAPTCHAs or tracking cookies, your browser solves a brief SHA-256 Proof-of-Work challenge right before sending.",
      "Pour limiter les pourriels sans CAPTCHA ni témoin de suivi, votre navigateur résout un bref défi de preuve de travail SHA-256 juste avant l'envoi."
    ],
    lbl_entity: ["Entity / Organization Name *", "Nom de l'entité ou organisation *"],
    lbl_domain: ["Primary Domain (optional)", "Domaine principal (facultatif)"],
    lbl_sector: ["Sector *", "Secteur *"],
    lbl_pt: ["Primary Jurisdiction *", "Juridiction principale *"],
    lbl_category: ["Report Category *", "Catégorie de signalement *"],
    lbl_severity: ["Estimated Severity *", "Gravité estimée *"],
    lbl_date: ["Incident / Discovery Date (optional)", "Date de l'incident / découverte (facultatif)"],
    lbl_role: ["Your Role *", "Votre rôle *"],
    lbl_summary: ["Sanitized Summary * (20–2,000 characters)", "Résumé épuré * (20 à 2 000 caractères)"],
    lbl_data_types: ["Reportedly Affected Data Categories (optional)", "Catégories de données touchées (facultatif)"],
    lbl_urls: [
      "Public Evidence / Official Notice URLs (optional, up to 5 HTTPS links, one per line)",
      "URL publiques / avis officiels (facultatif, max 5 liens HTTPS, un par ligne)"
    ],
    lbl_contact: [
      "Optional Private Follow-Up Contact (email, Telegram, or Signal — never shown publicly)",
      "Contact privé de suivi (facultatif : courriel, Telegram ou Signal — jamais publié)"
    ],
    btn_submit: ["Screen & Submit Tip", "Vérifier et soumettre"],
    btn_copy_fallback: ["Copy Sanitized Summary", "Copier le résumé épuré"],
    btn_reset: ["Clear Form", "Effacer"],
    lookup_heading: ["Check Tip Receipt Status", "Vérifier le statut d'un signalement"],
    lookup_note: [
      "Enter your receipt ID (e.g. tip_0123456789abcdef) to check review status and corroboration count. No entity or summary text is ever returned publicly.",
      "Entrez votre identifiant de reçu (ex. tip_0123456789abcdef) pour vérifier l'état de révision et le nombre de corroborations. Aucun nom d'entité ni résumé n'est retourné."
    ],
    btn_lookup: ["Check Status", "Vérifier"],
    direct_heading: ["Direct & Official Statutory Reporting Channels", "Canaux directs et déclarations légales officielles"],
    chars_suffix: [" / 2,000 characters", " / 2 000 caractères"]
  };

  var currentLang = "en";
  function tr(key) {
    var entry = I18N[key];
    if (!entry) return key;
    return currentLang === "fr" ? entry[1] : entry[0];
  }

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
          var checked = safeHttpsUrl(String(v));
          if (!checked) throw new Error("Unsafe href: " + String(v));
          node.setAttribute("href", checked);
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

  function passesLuhn(digits) {
    if (!/^\d+$/.test(digits)) return false;
    var sum = 0;
    var alt = false;
    for (var i = digits.length - 1; i >= 0; i -= 1) {
      var n = Number(digits[i]);
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alt = !alt;
    }
    return sum > 0 && sum % 10 === 0;
  }

  var CRA_BN_RE = /\b\d{9}\s?(?:RC|RP|RT|RM|RZ)\d{4}\b/gi;
  var SIN_RE = /\b(\d{3})[-\s]?(\d{3})[-\s]?(\d{3})\b/g;
  var OHIP_RE = /\b\d{4}[-\s]?\d{3}[-\s]?\d{3}[-\s]?[A-Z]{2}\b|\b(?:ohip|health\s*card)\s*(?:#|no\.?|number)?\s*[:=]?\s*\d{4}[-\s]?\d{3}[-\s]?\d{3}\b/i;
  var RAMQ_RE = /\b(?:ramq|nam|assurance\s+maladie)\s*(?:#|no\.?|number|num[eé]ro)?\s*[:=]?\s*[A-Z]{4}[-\s]?\d{4}[-\s]?\d{4}\b|\b[A-Z]{4}\s\d{4}\s\d{4}\b/i;
  var PHN_RE = /\b(?:phn|care\s*card|personal\s+health\s+(?:number|id))\s*(?:#|no\.?|number)?\s*[:=]?\s*\d{3,4}[-\s]?\d{3}[-\s]?\d{3,4}\b/i;
  var CARD_RE = /\b(?:\d[-\s]?){13,19}\b/g;
  var PEM_RE = /-----BEGIN\s+(?:[A-Z0-9\s]+)?PRIVATE\s+KEY-----/i;
  var TOKEN_RE = /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{20,}|eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}|cf_[A-Za-z0-9_-]{30,}|sk_(?:live|test)_[A-Za-z0-9]{20,})\b/;
  var CRED_LINE_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*:\s*[^\s]{6,}$/gm;

  function detectClientPiiOrSecrets(draft) {
    var d = draft && typeof draft === "object" ? draft : {};
    var corpus = [
      d.entity_name || "",
      d.summary || "",
      d.reporter_contact || ""
    ].concat(Array.isArray(d.evidence_urls) ? d.evidence_urls : []).join("\n");

    var reasons = [];
    if (PEM_RE.test(corpus)) reasons.push("Private key block detected");
    if (TOKEN_RE.test(corpus)) reasons.push("API token or JWT secret detected");
    if (OHIP_RE.test(corpus) || RAMQ_RE.test(corpus) || PHN_RE.test(corpus)) {
      reasons.push("Health card / OHIP / RAMQ / PHN pattern detected");
    }
    var creds = corpus.match(CRED_LINE_RE);
    if (creds && creds.length >= 2) reasons.push("Multiple email:password credential lines detected");

    var sinCorpus = corpus.replace(CRA_BN_RE, " ");
    SIN_RE.lastIndex = 0;
    var m;
    while ((m = SIN_RE.exec(sinCorpus)) !== null) {
      var sin = m[1] + m[2] + m[3];
      if (sin[0] !== "0" && sin[0] !== "8" && passesLuhn(sin)) {
        reasons.push("Possible Canadian SIN detected");
        break;
      }
    }

    CARD_RE.lastIndex = 0;
    while ((m = CARD_RE.exec(corpus)) !== null) {
      var digits = m[0].replace(/[-\s]/g, "");
      if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
        reasons.push("Possible payment card number detected");
        break;
      }
    }
    return reasons;
  }

  function validateDraft(draft) {
    var errors = [];
    var d = draft && typeof draft === "object" ? draft : {};
    var entity = String(d.entity_name || "").trim();
    if (entity.length < 2 || entity.length > 160) errors.push("Entity name must be 2\u2013160 characters.");

    var domain = String(d.entity_domain || "").trim().toLowerCase();
    if (domain && (!/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain) || isBlockedHost(domain))) {
      errors.push("Primary domain must be a valid public domain name (e.g. example.ca).");
    }

    var summary = String(d.summary || "").trim();
    if (summary.length < 20 || summary.length > 2000) errors.push("Summary must be 20\u20132,000 characters.");

    var urls = Array.isArray(d.evidence_urls) ? d.evidence_urls : [];
    if (urls.length > 5) errors.push("Provide at most 5 public HTTPS evidence URLs.");
    urls.forEach(function (u) {
      if (!safeHttpsUrl(u)) errors.push("Invalid evidence URL (HTTPS port 443 public hosts only): " + u);
    });

    var piiReasons = detectClientPiiOrSecrets({
      entity_name: entity,
      summary: summary,
      reporter_contact: d.reporter_contact || "",
      evidence_urls: urls
    });
    return {
      ok: errors.length === 0 && piiReasons.length === 0,
      errors: errors,
      piiReasons: piiReasons
    };
  }

  function countLeadingZeroBits(bytes) {
    var count = 0;
    for (var i = 0; i < bytes.length; i += 1) {
      var byte = bytes[i];
      if (byte === 0) { count += 8; continue; }
      for (var bit = 7; bit >= 0; bit -= 1) {
        if ((byte & (1 << bit)) === 0) count += 1;
        else return count;
      }
    }
    return count;
  }

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  var SHA256_W = new Int32Array(64);

  function sha256DigestBytes(bytes) {
    var len = bytes.length;
    var bitLen = len * 8;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var padded = new Uint8Array(paddedLen);
    padded.set(bytes, 0);
    padded[len] = 0x80;
    var hi = Math.floor(bitLen / 0x100000000);
    var lo = bitLen >>> 0;
    padded[paddedLen - 8] = (hi >>> 24) & 0xff;
    padded[paddedLen - 7] = (hi >>> 16) & 0xff;
    padded[paddedLen - 6] = (hi >>> 8) & 0xff;
    padded[paddedLen - 5] = hi & 0xff;
    padded[paddedLen - 4] = (lo >>> 24) & 0xff;
    padded[paddedLen - 3] = (lo >>> 16) & 0xff;
    padded[paddedLen - 2] = (lo >>> 8) & 0xff;
    padded[paddedLen - 1] = lo & 0xff;

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = SHA256_W;

    for (var offset = 0; offset < paddedLen; offset += 64) {
      for (var i = 0; i < 16; i += 1) {
        var j = offset + i * 4;
        w[i] = (padded[j] << 24) | (padded[j + 1] << 16) | (padded[j + 2] << 8) | padded[j + 3];
      }
      for (var i2 = 16; i2 < 64; i2 += 1) {
        var x = w[i2 - 15];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var y = w[i2 - 2];
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[i2] = (w[i2 - 16] + s0 + w[i2 - 7] + s1) | 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var r = 0; r < 64; r += 1) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ ((~e) & g);
        var t1 = (h + S1 + ch + SHA256_K[r] + w[r]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }

    var out = new Uint8Array(32);
    var words = [h0, h1, h2, h3, h4, h5, h6, h7];
    for (var k = 0; k < 8; k += 1) {
      out[k * 4] = (words[k] >>> 24) & 0xff;
      out[k * 4 + 1] = (words[k] >>> 16) & 0xff;
      out[k * 4 + 2] = (words[k] >>> 8) & 0xff;
      out[k * 4 + 3] = words[k] & 0xff;
    }
    return out;
  }

  function solvePowChallenge(challengeToken, difficultyBits, onProgress) {
    var enc = new TextEncoder();
    var target = Math.max(8, Math.min(24, Number(difficultyBits) || 18));
    var prefixBytes = enc.encode(challengeToken + ":");
    var nonce = 0;
    var buf = new Uint8Array(prefixBytes.length + 12);
    buf.set(prefixBytes, 0);

    return new Promise(function (resolve, reject) {
      function step() {
        var batchEnd = Math.min(5000000, nonce + 4096);
        while (nonce < batchEnd) {
          var s = String(nonce);
          for (var i = 0; i < s.length; i += 1) {
            buf[prefixBytes.length + i] = s.charCodeAt(i);
          }
          var view = buf.subarray(0, prefixBytes.length + s.length);
          if (countLeadingZeroBits(sha256DigestBytes(view)) >= target) {
            resolve(s);
            return;
          }
          nonce += 1;
        }
        if (nonce >= 5000000) {
          reject(new Error("Proof-of-Work solver timed out."));
          return;
        }
        if (typeof onProgress === "function") onProgress(nonce);
        setTimeout(step, 0);
      }
      step();
    });
  }

  function buildFallbackReportText(draft) {
    var d = draft && typeof draft === "object" ? draft : {};
    var lines = [
      "EyeEh Sanitized Breach Tip (Fallback Submission)",
      "Entity: " + String(d.entity_name || ""),
      "Domain: " + String(d.entity_domain || "(none)"),
      "Sector: " + String(d.sector_slug || ""),
      "Jurisdiction: " + String(d.jurisdiction || ""),
      "Category: " + String(d.incident_category || ""),
      "Severity: " + String(d.severity || ""),
      "Incident Date: " + String(d.incident_date || "(unspecified)"),
      "Reporter Role: " + String(d.reporter_role || ""),
      "Affected Data Types: " + ((d.affected_data_types || []).join(", ") || "(unspecified)"),
      "Evidence URLs: " + ((d.evidence_urls || []).join(", ") || "(none)"),
      "",
      "Summary:",
      String(d.summary || "")
    ];
    return lines.join("\n");
  }

  globalThis.__EYEEH_BREACH_REPORT_PURE__ = {
    INTAKE_ORIGIN: INTAKE_ORIGIN,
    safeHttpsUrl: safeHttpsUrl,
    el: el,
    detectClientPiiOrSecrets: detectClientPiiOrSecrets,
    validateDraft: validateDraft,
    countLeadingZeroBits: countLeadingZeroBits,
    solvePowChallenge: solvePowChallenge,
    buildFallbackReportText: buildFallbackReportText
  };

  if (typeof window === "undefined" || typeof document === "undefined" || typeof fetch !== "function") {
    return;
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
    var valid = choice === "fr" ? "fr" : "en";
    currentLang = valid;
    var idx = valid === "fr" ? 1 : 0;
    document.documentElement.setAttribute("lang", valid);
    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      var k = node.getAttribute("data-i18n");
      if (I18N[k]) node.textContent = I18N[k][idx];
    });
    document.querySelectorAll("[data-i18n-aria]").forEach(function (node) {
      var k = node.getAttribute("data-i18n-aria");
      if (I18N[k]) node.setAttribute("aria-label", I18N[k][idx]);
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-lang-choice") === valid ? "true" : "false");
    });
    var summaryEl = document.getElementById("br-summary");
    var countEl = document.getElementById("br-summary-count");
    if (summaryEl && countEl) {
      countEl.textContent = summaryEl.value.length + tr("chars_suffix");
    }
    try { localStorage.setItem(LANG_STORAGE_KEY, valid); } catch (_e) {}
  }

  function showStatus(box, tone, nodes) {
    while (box.firstChild) box.removeChild(box.firstChild);
    box.setAttribute("data-tone", tone || "info");
    box.hidden = false;
    (Array.isArray(nodes) ? nodes : [nodes]).forEach(function (n) {
      if (typeof n === "string") box.appendChild(document.createTextNode(n));
      else if (n) box.appendChild(n);
    });
  }

  function readDraft() {
    var urlsRaw = (document.getElementById("br-urls").value || "")
      .split(/\r?\n/)
      .map(function (s) { return s.trim(); })
      .filter(Boolean);
    var dataTypes = Array.prototype.slice
      .call(document.querySelectorAll('input[name="data_type"]:checked'))
      .map(function (c) { return c.value; });
    var domainVal = (document.getElementById("br-domain").value || "").trim().toLowerCase();
    var dateVal = (document.getElementById("br-date").value || "").trim();
    var contactVal = (document.getElementById("br-contact").value || "").trim();

    return {
      entity_name: (document.getElementById("br-entity").value || "").trim(),
      entity_domain: domainVal || null,
      sector_slug: document.getElementById("br-sector").value,
      jurisdiction: document.getElementById("br-pt").value,
      incident_category: document.getElementById("br-category").value,
      severity: document.getElementById("br-severity").value,
      incident_date: dateVal || null,
      summary: (document.getElementById("br-summary").value || "").trim(),
      affected_data_types: dataTypes,
      evidence_urls: urlsRaw,
      reporter_role: document.getElementById("br-role").value,
      reporter_contact: contactVal || null
    };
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

    var summaryInput = document.getElementById("br-summary");
    var summaryCount = document.getElementById("br-summary-count");
    if (summaryInput && summaryCount) {
      summaryInput.addEventListener("input", function () {
        summaryCount.textContent = summaryInput.value.length + tr("chars_suffix");
      });
    }

    var form = document.getElementById("breach-report-form");
    var statusBox = document.getElementById("br-status");
    var submitBtn = document.getElementById("br-submit-btn");
    var exportBtn = document.getElementById("br-export-btn");

    if (form) {
      ["br-entity", "br-domain", "br-summary", "br-urls"].forEach(function (fieldId) {
        var inp = document.getElementById(fieldId);
        if (inp) {
          inp.addEventListener("input", function () { inp.removeAttribute("aria-invalid"); });
        }
      });
      form.addEventListener("reset", function () {
        window.setTimeout(function () {
          if (summaryCount) summaryCount.textContent = "0" + tr("chars_suffix");
          if (statusBox) statusBox.hidden = true;
          form.querySelectorAll("[aria-invalid]").forEach(function (n) { n.removeAttribute("aria-invalid"); });
        }, 0);
      });
    }

    if (exportBtn) {
      exportBtn.addEventListener("click", function () {
        var draft = readDraft();
        var check = validateDraft(draft);
        if (check.piiReasons.length) {
          showStatus(statusBox, "error", [
            el("strong", null, "Sensitive data blocked: "),
            check.piiReasons.join("; ") + ". Remove sensitive values before copying."
          ]);
          return;
        }
        var text = buildFallbackReportText(draft);
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(text).then(function () {
            showStatus(statusBox, "ok", "Sanitized summary copied. Send directly to security@titanhold.ca or +1 (437) 332-1211 (Telegram TitanHoldCA / Signal).");
          }).catch(function () {
            showStatus(statusBox, "error", "Clipboard unavailable. Select text manually.");
          });
        } else {
          showStatus(statusBox, "error", "Clipboard unavailable in this browser.");
        }
      });
    }

    if (form) {
      form.addEventListener("submit", async function (ev) {
        ev.preventDefault();
        var draft = readDraft();
        var check = validateDraft(draft);
        if (!check.ok) {
          var entityEl = document.getElementById("br-entity");
          var domainEl = document.getElementById("br-domain");
          var urlsEl = document.getElementById("br-urls");
          if (entityEl && draft.entity_name.length < 2) entityEl.setAttribute("aria-invalid", "true");
          if (domainEl && draft.entity_domain && !/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(draft.entity_domain)) {
            domainEl.setAttribute("aria-invalid", "true");
          }
          if (summaryInput && draft.summary.length < 20) summaryInput.setAttribute("aria-invalid", "true");
          if (urlsEl && check.errors.some(function (e) { return e.indexOf("URL") !== -1; })) {
            urlsEl.setAttribute("aria-invalid", "true");
          }
          var items = check.errors.concat(check.piiReasons.map(function (r) { return "BLOCKED: " + r; }));
          showStatus(statusBox, "error", [
            el("strong", null, "Please fix before submitting:"),
            el("ul", null, items.map(function (msg) { return el("li", null, msg); }))
          ]);
          if (statusBox && typeof statusBox.focus === "function") statusBox.focus();
          return;
        }

        submitBtn.disabled = true;
        try {
          showStatus(statusBox, "info", "Requesting Proof-of-Work challenge from intake.eyeeh.ca\u2026");
          var chRes = await fetch(INTAKE_ORIGIN + "/v1/challenge", { credentials: "omit" });
          if (!chRes.ok) throw new Error("Intake challenge endpoint returned HTTP " + chRes.status);
          var ch = await chRes.json();

          showStatus(statusBox, "info", "Solving anti-spam Proof-of-Work (" + ch.difficulty_bits + " bits) locally in your browser\u2026");
          var nonce = await solvePowChallenge(ch.challenge_token, ch.difficulty_bits, function (tries) {
            showStatus(statusBox, "info", "Solving anti-spam Proof-of-Work (" + tries.toLocaleString("en-CA") + " hashes checked)\u2026");
          });

          showStatus(statusBox, "info", "Submitting sanitized tip to private triage queue\u2026");
          var payload = Object.assign({}, draft, {
            pow: { challenge_token: ch.challenge_token, nonce: nonce }
          });
          var postRes = await fetch(INTAKE_ORIGIN + "/v1/tips", {
            method: "POST",
            credentials: "omit",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
          });
          var body = await postRes.json();
          if (!postRes.ok) {
            showStatus(statusBox, "error", [
              el("strong", null, "Submission rejected (" + (body.error || ("HTTP " + postRes.status)) + "): "),
              body.message || "Check fields and try again."
            ]);
            return;
          }
          document.getElementById("br-receipt-id").value = body.id || "";
          showStatus(statusBox, "ok", [
            el("p", null, [el("strong", null, "Tip received! Receipt ID: "), el("code", null, body.id || "")]),
            el("p", null, "Queue: " + body.channel + " \u00b7 Status: " + body.status + " \u00b7 Corroborations: " + body.corroborations),
            el("p", null, body.notice || "Save your receipt ID to check review status later.")
          ]);
        } catch (_err) {
          showStatus(statusBox, "error", [
            el("strong", null, "Intake service unreachable right now. "),
            "Click \"Copy Sanitized Summary\" above and send directly to security@titanhold.ca or +1 (437) 332-1211 (Telegram TitanHoldCA / Signal)."
          ]);
        } finally {
          submitBtn.disabled = false;
        }
      });
    }

    var lookupForm = document.getElementById("br-lookup-form");
    var lookupBox = document.getElementById("br-lookup-status");
    if (lookupForm) {
      lookupForm.addEventListener("submit", async function (ev) {
        ev.preventDefault();
        var id = (document.getElementById("br-receipt-id").value || "").trim();
        if (!/^tip_[0-9a-f]{16}$/.test(id)) {
          showStatus(lookupBox, "error", "Enter a valid receipt ID (tip_ followed by 16 hex characters).");
          return;
        }
        try {
          var res = await fetch(INTAKE_ORIGIN + "/v1/tips/" + encodeURIComponent(id), { credentials: "omit" });
          var data = await res.json();
          if (!res.ok) {
            showStatus(lookupBox, "error", data.message || "Receipt ID not found.");
            return;
          }
          showStatus(lookupBox, "ok", [
            el("strong", null, data.id + ": "),
            "Status=" + data.status + " \u00b7 Channel=" + data.channel + " \u00b7 Corroborations=" + data.corroborations + " \u00b7 Updated=" + data.updated_at
          ]);
        } catch (_e) {
          showStatus(lookupBox, "error", "Unable to reach intake.eyeeh.ca. Try again later.");
        }
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
