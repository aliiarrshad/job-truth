(function () {
  "use strict";

  const HISTORY_KEY = "jobtruth_recent_checks_v1";

  const form = document.getElementById("investigate-form");
  const submitBtn = document.getElementById("submit-btn");
  const manualDetails = document.getElementById("manual-details");
  const errorBanner = document.getElementById("error-banner");
  const loadingBanner = document.getElementById("loading-banner");
  const resultsSection = document.getElementById("results-section");

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function badgeClassForRisk(riskLevel) {
    switch (riskLevel) {
      case "LOW RISK":
        return "badge badge-low";
      case "MODERATE RISK":
        return "badge badge-moderate";
      case "HIGH RISK":
        return "badge badge-high";
      case "CRITICAL RISK":
        return "badge badge-critical";
      default:
        return "badge badge-neutral";
    }
  }

  function badgeClassForSeverity(severity) {
    switch (severity) {
      case "CRITICAL":
        return "badge badge-critical";
      case "HIGH":
        return "badge badge-high";
      case "MEDIUM":
        return "badge badge-moderate";
      case "LOW":
        return "badge badge-low";
      default:
        return "badge badge-neutral";
    }
  }

  function renderFindings(containerId, items, emptyMessage) {
    const container = document.getElementById(containerId);
    clearEl(container);
    if (!items || items.length === 0) {
      container.appendChild(el("p", "hint", emptyMessage));
      return;
    }

    for (const item of items) {
      const card = el("div", "finding-item");
      const header = el("div", "finding-title");

      if (item.severity && item.severity !== "INFO") {
        header.appendChild(el("span", badgeClassForSeverity(item.severity), item.severity));
      }
      header.appendChild(document.createTextNode(item.title));
      card.appendChild(header);

      const meta = el(
        "div",
        "finding-meta",
        `Source: ${item.source} | Confidence: ${item.confidence} | Weight: +${item.weight}`
      );
      card.appendChild(meta);
      card.appendChild(el("div", null, item.why_it_matters));

      if (item.evidence) {
        card.appendChild(el("div", "evidence-quote", item.evidence));
      }
      container.appendChild(card);
    }
  }

  function renderDomainIntel(intelList) {
    const container = document.getElementById("domain-intel-list");
    clearEl(container);
    if (!intelList || intelList.length === 0) {
      container.appendChild(el("p", "hint", "No external domain checked."));
      return;
    }

    for (const intel of intelList) {
      const box = el("div", "finding-item");
      const titleRow = el("div", "finding-title", intel.domain);
      box.appendChild(titleRow);

      const ageText =
        intel.domain_age_days !== null && intel.domain_age_days !== undefined
          ? `${intel.domain_age_days} days (~${(intel.domain_age_days / 365.25).toFixed(1)} years old)`
          : "Registration date not disclosed in public RDAP";

      const mxText =
        intel.has_mx === null
          ? "Lookup unverified"
          : intel.has_mx
          ? "Active (Can receive emails)"
          : "No MX Records (Cannot receive email)";

      const spfText =
        intel.has_spf === null
          ? "Unknown"
          : intel.has_spf
          ? "Configured (Protects against spoofing)"
          : "Missing (Vulnerable to spoofing)";

      box.appendChild(el("div", null, `Domain Age: ${ageText}`));
      box.appendChild(el("div", "finding-meta", `Mail Exchange (MX): ${mxText}`));
      box.appendChild(el("div", "finding-meta", `SPF Policy: ${spfText}`));

      if (intel.registrar) {
        box.appendChild(el("div", "finding-meta", `Registrar: ${intel.registrar}`));
      }
      if (intel.registered_at) {
        box.appendChild(el("div", "finding-meta", `Registered On: ${intel.registered_at}`));
      }
      container.appendChild(box);
    }
  }

  function badgeClassForDossierStatus(status) {
    switch (status) {
      case "VERIFIED_ESTABLISHED":
        return "badge badge-low";
      case "REPUTABLE_DOMAIN":
        return "badge badge-neutral";
      case "UNVERIFIED_NEW_DOMAIN":
        return "badge badge-high";
      case "DOMAIN_MISMATCH":
        return "badge badge-crit";
      default:
        return "badge badge-neutral";
    }
  }

  function renderCompanyDossier(profile) {
    const card = document.getElementById("company-dossier-card");
    if (!profile) {
      if (card) card.classList.add("hidden");
      return;
    }
    if (card) card.classList.remove("hidden");

    const nameEl = document.getElementById("dossier-company-name");
    if (nameEl) {
      nameEl.textContent = profile.name || profile.canonical_domain || "Company Entity Details";
    }

    const statusBadge = document.getElementById("dossier-status-badge");
    if (statusBadge) {
      statusBadge.className = badgeClassForDossierStatus(profile.verification_status);
      const statusLabels = {
        VERIFIED_ESTABLISHED: "VERIFIED CORPORATE ENTITY",
        REPUTABLE_DOMAIN: "ACTIVE ONLINE PRESENCE",
        UNVERIFIED_NEW_DOMAIN: "NEW / UNVERIFIED DOMAIN",
        DOMAIN_MISMATCH: "RECRUITER DOMAIN MISMATCH",
        UNVERIFIED_NO_ONLINE_PRESENCE: "UNVERIFIED WEB PRESENCE",
        NOT_AVAILABLE: "LIMITED INTEL",
      };
      statusBadge.textContent = statusLabels[profile.verification_status] || profile.verification_status;
    }

    const summaryEl = document.getElementById("dossier-summary");
    if (summaryEl) {
      summaryEl.textContent = profile.verification_summary || "Automated intelligence gathered from public online sources.";
    }

    const linksContainer = document.getElementById("dossier-official-links");
    if (linksContainer) {
      clearEl(linksContainer);
      if (profile.website_url) {
        const webA = el("a", "dossier-btn-link", "Official Website ↗");
        webA.href = profile.website_url;
        webA.target = "_blank";
        webA.rel = "noopener noreferrer";
        linksContainer.appendChild(webA);
      }
      if (profile.career_page_url) {
        const carA = el("a", "dossier-btn-link", "Careers Portal ↗");
        carA.href = profile.career_page_url;
        carA.target = "_blank";
        carA.rel = "noopener noreferrer";
        linksContainer.appendChild(carA);
      }
    }

    const domainEl = document.getElementById("dossier-domain");
    if (domainEl) {
      if (profile.canonical_domain) {
        domainEl.textContent = `${profile.canonical_domain} (${profile.is_https ? "HTTPS Secure" : "HTTP Insecure"})`;
      } else {
        domainEl.textContent = "Not Detected";
      }
    }

    const ageEl = document.getElementById("dossier-age");
    if (ageEl) {
      if (profile.domain_age_days !== null && profile.domain_age_days !== undefined) {
        ageEl.textContent = `${profile.domain_age_days} days (~${(profile.domain_age_days / 365.25).toFixed(1)} years)`;
      } else {
        ageEl.textContent = "RDAP Unverified";
      }
    }

    const mxEl = document.getElementById("dossier-mx");
    if (mxEl) {
      if (profile.has_mx_records === true) {
        mxEl.textContent = "Active (Verified MX)";
      } else if (profile.has_mx_records === false) {
        mxEl.textContent = "No MX (Cannot receive email)";
      } else {
        mxEl.textContent = "DNS Unverified";
      }
    }

    const indEl = document.getElementById("dossier-industry");
    if (indEl) {
      const indParts = [];
      if (profile.industry) indParts.push(profile.industry);
      if (profile.headquarters) indParts.push(profile.headquarters);
      if (profile.founding_year) indParts.push(`Est. ${profile.founding_year}`);
      indEl.textContent = indParts.length > 0 ? indParts.join(" • ") : "Not publicly disclosed";
    }

    const descContainer = document.getElementById("dossier-desc-container");
    const descEl = document.getElementById("dossier-description");
    if (descContainer && descEl) {
      if (profile.description) {
        descEl.textContent = profile.description;
        descContainer.classList.remove("hidden");
      } else {
        descContainer.classList.add("hidden");
      }
    }

    const socialsContainer = document.getElementById("dossier-socials");
    if (socialsContainer) {
      clearEl(socialsContainer);
      if (profile.social_profiles && profile.social_profiles.length > 0) {
        for (const soc of profile.social_profiles) {
          let label = "Profile";
          const lsoc = soc.toLowerCase();
          if (lsoc.includes("linkedin.com")) label = "LinkedIn";
          else if (lsoc.includes("github.com")) label = "GitHub";
          else if (lsoc.includes("twitter.com") || lsoc.includes("x.com")) label = "X / Twitter";
          else if (lsoc.includes("facebook.com")) label = "Facebook";
          else if (lsoc.includes("youtube.com")) label = "YouTube";

          const tag = el("span", "channel-tag");
          const a = el("a", null, `${label} ↗`);
          a.href = soc;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          tag.appendChild(a);
          socialsContainer.appendChild(tag);
        }
      } else {
        socialsContainer.appendChild(el("span", "hint", "No public social links detected on homepage."));
      }
    }

    const contactContainer = document.getElementById("dossier-contact");
    if (contactContainer) {
      clearEl(contactContainer);
      if (profile.contact_emails && profile.contact_emails.length > 0) {
        for (const em of profile.contact_emails) {
          const tag = el("span", "channel-tag", `✉ ${em}`);
          contactContainer.appendChild(tag);
        }
      } else {
        contactContainer.appendChild(el("span", "hint", "No corporate contact email identified in public markup."));
      }
    }

    const regContainer = document.getElementById("dossier-registries-list");
    if (regContainer) {
      clearEl(regContainer);
      if (profile.registry_links && profile.registry_links.length > 0) {
        for (const reg of profile.registry_links) {
          const rCard = el("div", "registry-card");
          const head = el("div", "registry-header");
          head.appendChild(el("span", "registry-name", reg.name));
          head.appendChild(el("span", "registry-jur", reg.jurisdiction));
          rCard.appendChild(head);

          rCard.appendChild(el("p", "registry-inst", reg.instructions));

          const actA = el("a", "registry-action", "Search Registry ↗");
          actA.href = reg.search_url;
          actA.target = "_blank";
          actA.rel = "noopener noreferrer";
          rCard.appendChild(actA);

          regContainer.appendChild(rCard);
        }
      }
    }
  }

  function renderReport(data) {
    resultsSection.classList.remove("hidden");

    renderCompanyDossier(data.company_profile);

    const riskBadge = document.getElementById("risk-badge");
    riskBadge.className = badgeClassForRisk(data.verdict.risk_level);
    riskBadge.textContent = data.verdict.risk_level;

    document.getElementById("confidence-badge").textContent =
      `CONFIDENCE: ${data.verdict.confidence}`;
    document.getElementById("risk-score-value").textContent = String(data.verdict.risk_score);
    document.getElementById("verdict-summary").textContent = data.verdict.summary;

    const fetchNotice = document.getElementById("fetch-notice");
    const details = data.extracted_details || {};
    if (
      details.fetch_status &&
      details.fetch_status !== "NOT_REQUESTED" &&
      details.fetch_status !== "FETCHED"
    ) {
      fetchNotice.className = "banner warn-banner";
      fetchNotice.textContent = `${details.fetch_status}: ${details.fetch_note || ""}`;
      fetchNotice.classList.remove("hidden");
      if (
        details.fetch_status === "BLOCKED_BY_SITE" ||
        details.fetch_status === "DISALLOWED_BY_ROBOTS"
      ) {
        manualDetails.open = true;
      }
    } else if (details.fetch_status === "FETCHED") {
      fetchNotice.className = "banner info-banner";
      fetchNotice.textContent = `FETCH SUCCESS: Successfully extracted public page content from ${details.final_url || details.job_url}${details.word_count ? ` (~${details.word_count} words analyzed)` : ""}.`;
      fetchNotice.classList.remove("hidden");
    } else {
      fetchNotice.classList.add("hidden");
    }

    const kvList = document.getElementById("extracted-list");
    clearEl(kvList);
    const rows = [
      ["Submitted Link", details.job_url || "None"],
      [
        "Final Resolved URL",
        details.final_url && details.final_url !== details.job_url
          ? `${details.final_url} (Redirected)`
          : details.final_url || details.job_url || "None",
      ],
      [
        "Protocol Security",
        details.is_https === true
          ? "HTTPS Encrypted"
          : details.is_https === false
          ? "HTTP Insecure (Unencrypted)"
          : "None",
      ],
      ["Platform Identified", details.platform || "Direct / Standalone Site"],
      [
        "Crawl / HTTP Status",
        `${details.fetch_status}${details.http_status ? ` (HTTP ${details.http_status})` : ""}`,
      ],
      [
        "Structured Data (JSON-LD)",
        details.has_json_ld ? "Yes (Schema.org JobPosting detected)" : "None detected",
      ],
      ["Content Volume", details.word_count ? `~${details.word_count} words analyzed` : "None"],
      ["Job Title", details.title || "Not detected in page"],
      ["Company Name", details.company_name || "Not detected in page"],
      ["Location", details.location || "Not listed"],
      ["Salary", details.salary_text || "Not listed"],
      ["Company Domain", details.company_domain || "None"],
      ["Recruiter Domain", details.recruiter_domain || "None"],
      ["Emails Found", (details.extracted_emails || []).join(", ") || "None"],
      [
        "External Links Found",
        details.external_links && details.external_links.length > 0
          ? details.external_links.join(", ")
          : "None",
      ],
    ];
    for (const [label, val] of rows) {
      kvList.appendChild(el("dt", null, label));
      kvList.appendChild(el("dd", null, val));
    }

    renderDomainIntel(data.domain_intelligence);
    renderFindings(
      "suspicious-list",
      data.suspicious_indicators,
      "No suspicious indicators detected."
    );
    renderFindings("verified-list", data.verified_facts, "No verified technical facts recorded.");
    renderFindings(
      "unverified-list",
      data.unverified_claims,
      "No unverified claims flagged."
    );

    const missingList = document.getElementById("missing-list");
    clearEl(missingList);
    for (const m of data.missing_information || []) {
      missingList.appendChild(el("li", null, `Missing: ${m}`));
    }

    const recList = document.getElementById("recommendations-list");
    clearEl(recList);
    for (const rec of data.recommendations || []) {
      recList.appendChild(el("li", null, rec));
    }
  }

  function loadHistory() {
    const container = document.getElementById("history-list");
    clearEl(container);
    let items = [];
    try {
      items = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    } catch (_err) {
      items = [];
    }
    if (!Array.isArray(items) || items.length === 0) {
      container.appendChild(el("p", "hint", "No investigations saved in this browser yet."));
      return;
    }

    for (const item of items) {
      const row = el("div", "history-row");
      const label = item.title || item.job_url || "Manual text investigation";
      row.appendChild(el("span", null, label));
      const badge = el("span", badgeClassForRisk(item.risk_level), `${item.risk_level} (${item.risk_score})`);
      row.appendChild(badge);
      container.appendChild(row);
    }
  }

  function saveToHistory(report) {
    let items = [];
    try {
      items = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    } catch (_err) {
      items = [];
    }
    if (!Array.isArray(items)) items = [];

    items.unshift({
      id: report.investigation_id,
      title: report.extracted_details?.title,
      job_url: report.extracted_details?.job_url,
      risk_level: report.verdict.risk_level,
      risk_score: report.verdict.risk_score,
    });
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 10)));
    loadHistory();
  }

  document.getElementById("clear-history-btn").addEventListener("click", function () {
    localStorage.removeItem(HISTORY_KEY);
    loadHistory();
  });

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    errorBanner.classList.add("hidden");
    loadingBanner.classList.remove("hidden");
    submitBtn.disabled = true;

    let rawUrl = (document.getElementById("job_url").value || "").trim();
    if (rawUrl && !/^https?:\/\//i.test(rawUrl)) {
      rawUrl = "https://" + rawUrl;
    }
    let rawCompanyUrl = (document.getElementById("company_url").value || "").trim();
    if (rawCompanyUrl && !/^https?:\/\//i.test(rawCompanyUrl)) {
      rawCompanyUrl = "https://" + rawCompanyUrl;
    }

    const payload = {
      job_url: rawUrl || null,
      title: document.getElementById("title").value.trim() || null,
      company_name: document.getElementById("company_name").value.trim() || null,
      company_url: rawCompanyUrl || null,
      recruiter_email: document.getElementById("recruiter_email").value.trim() || null,
      salary_text: document.getElementById("salary_text").value.trim() || null,
      platform: document.getElementById("platform").value.trim() || null,
      description: document.getElementById("description").value.trim() || null,
      enable_network_checks: document.getElementById("enable_network_checks").checked,
    };

    try {
      const resp = await fetch("/api/v1/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await resp.json();
      if (!resp.ok) {
        const msg = body?.error?.message || "Please check your inputs and try again.";
        errorBanner.textContent = msg;
        errorBanner.classList.remove("hidden");
      } else {
        renderReport(body);
        saveToHistory(body);
      }
    } catch (_err) {
      errorBanner.textContent = "Network error communicating with JobTruth API.";
      errorBanner.classList.remove("hidden");
    } finally {
      loadingBanner.classList.add("hidden");
      submitBtn.disabled = false;
    }
  });

  loadHistory();
})();
