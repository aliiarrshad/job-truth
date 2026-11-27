(function () {
  "use strict";

  const API_STORAGE_KEY = "jobtruth_api_base";
  const apiInput = document.getElementById("api-base");
  const scanBtn = document.getElementById("scan-btn");
  const statusEl = document.getElementById("status");
  const outputEl = document.getElementById("output");

  const savedApi = localStorage.getItem(API_STORAGE_KEY);
  if (savedApi) {
    apiInput.value = savedApi;
  }

  function extractVisibleJobFromPage() {
    const url = window.location.href;
    const host = window.location.hostname.toLowerCase();
    let platform = host;
    if (host.includes("linkedin.com")) platform = "LinkedIn";
    else if (host.includes("indeed.com")) platform = "Indeed";
    else if (host.includes("glassdoor.com")) platform = "Glassdoor";
    else if (host.includes("rozee.pk")) platform = "Rozee.pk";

    const h1 = document.querySelector("h1");
    const title = (h1 && h1.innerText ? h1.innerText.trim() : document.title).slice(0, 300);
    const bodyText = (document.body && document.body.innerText ? document.body.innerText : "").slice(0, 20000);

    const emailMatch = bodyText.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
    return {
      job_url: url,
      title: title || null,
      platform: platform,
      recruiter_email: emailMatch ? emailMatch[0].toLowerCase() : null,
      description: bodyText || null,
      enable_network_checks: true
    };
  }

  function badgeClass(level) {
    if (level === "LOW RISK") return "badge badge-low";
    if (level === "MODERATE RISK") return "badge badge-moderate";
    if (level === "HIGH RISK") return "badge badge-high";
    if (level === "CRITICAL RISK") return "badge badge-critical";
    return "badge";
  }

  function renderList(listId, items, formatter) {
    const ul = document.getElementById(listId);
    while (ul.firstChild) ul.removeChild(ul.firstChild);
    if (!items || items.length === 0) {
      const li = document.createElement("li");
      li.textContent = "None";
      ul.appendChild(li);
      return;
    }
    for (const item of items) {
      const li = document.createElement("li");
      li.textContent = formatter(item);
      ul.appendChild(li);
    }
  }

  scanBtn.addEventListener("click", async function () {
    statusEl.classList.add("hidden");
    outputEl.classList.add("hidden");
    scanBtn.disabled = true;

    const apiBase = apiInput.value.trim().replace(/\/+$/, "");
    if (!apiBase.startsWith("http://") && !apiBase.startsWith("https://")) {
      statusEl.textContent = "Enter a valid http:// or https:// JobTruth API URL.";
      statusEl.classList.remove("hidden");
      scanBtn.disabled = false;
      return;
    }
    localStorage.setItem(API_STORAGE_KEY, apiBase);

    try {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const activeTab = tabs[0];
      if (!activeTab || !activeTab.id) {
        throw new Error("No active browser tab found.");
      }

      const results = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        func: extractVisibleJobFromPage,
      });

      const payload = results && results[0] ? results[0].result : null;
      if (!payload) {
        throw new Error("Could not read visible text from this tab.");
      }

      const resp = await fetch(`${apiBase}/api/v1/investigate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error?.message || "JobTruth API returned an error.");
      }

      const badge = document.getElementById("ext-badge");
      badge.className = badgeClass(data.verdict.risk_level);
      badge.textContent = data.verdict.risk_level;
      document.getElementById("ext-score").textContent = `${data.verdict.risk_score}/100`;
      document.getElementById("ext-summary").textContent = data.verdict.summary;

      renderList("ext-indicators", data.suspicious_indicators, (i) => `${i.severity}: ${i.title}`);
      renderList("ext-recs", data.recommendations, (r) => r);
      outputEl.classList.remove("hidden");
    } catch (err) {
      statusEl.textContent = err && err.message ? err.message : "Investigation failed.";
      statusEl.classList.remove("hidden");
    } finally {
      scanBtn.disabled = false;
    }
  });
})();
