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
    btn_submit: ["Screen & Submit Tip", "Vérifier et soumettre"],
    btn_copy_fallback: ["Copy Sanitized Summary", "Copier le résumé épuré"],
    btn_reset: ["Clear Form", "Effacer"],
    lookup_heading: ["Check Tip Receipt Status", "Vérifier le statut d'un signalement"],
    btn_lookup: ["Check Status", "Vérifier"]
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

  var SIN_RE = /\b(\d{3})[-\s]?(\d{3})[-\s]?(\d{3})\b/g;
  var OHIP_RE = /\b\d{4}[-\s]?\d{3}[-\s]?\d{3}[-\s]?[A-Z]{2}\b|\b(?:ohip|health\s*card)\s*(?:#|no\.?|number)?\s*[:=]?\s*\d{4}[-\s]?\d{3}[-\s]?\d{3}\b/i;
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
    if (OHIP_RE.test(corpus)) reasons.push("Health card / OHIP number pattern detected");
    var creds = corpus.match(CRED_LINE_RE);
    if (creds && creds.length >= 2) reasons.push("Multiple email:password credential lines detected");

    SIN_RE.lastIndex = 0;
    var m;
    while ((m = SIN_RE.exec(corpus)) !== null) {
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

  async function solvePowChallenge(challengeToken, difficultyBits, onProgress) {
    var enc = new TextEncoder();
    var target = Math.max(8, Math.min(24, Number(difficultyBits) || 18));
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("Web Crypto API unavailable in this browser.");
    var nonce = 0;
    while (nonce < 5000000) {
      var candidate = String(nonce);
      var buf = await subtle.digest("SHA-256", enc.encode(challengeToken + ":" + candidate));
      if (countLeadingZeroBits(new Uint8Array(buf)) >= target) {
        return candidate;
      }
      nonce += 1;
      if (nonce % 500 === 0) {
        if (typeof onProgress === "function") onProgress(nonce);
        await new Promise(function (resolve) { setTimeout(resolve, 0); });
      }
    }
    throw new Error("Proof-of-Work solver timed out.");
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
        summaryCount.textContent = summaryInput.value.length + " / 2,000 characters";
      });
    }

    var form = document.getElementById("breach-report-form");
    var statusBox = document.getElementById("br-status");
    var submitBtn = document.getElementById("br-submit-btn");
    var exportBtn = document.getElementById("br-export-btn");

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
          var items = check.errors.concat(check.piiReasons.map(function (r) { return "BLOCKED: " + r; }));
          showStatus(statusBox, "error", [
            el("strong", null, "Please fix before submitting:"),
            el("ul", null, items.map(function (msg) { return el("li", null, msg); }))
          ]);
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
