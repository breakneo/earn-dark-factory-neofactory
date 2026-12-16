(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const el = {
    body: document.body,
    form: document.getElementById("auth-form"),
    tokenInput: document.getElementById("token-input"),
    refreshBtn: document.getElementById("refresh-btn"),
    errorBanner: document.getElementById("error-banner"),
    signinNote: document.getElementById("signin-note"),
    workspace: document.getElementById("fleet-workspace"),
    summaryDay: document.querySelector('[data-testid="summary-day"]'),
    summaryOpen: document.querySelector('[data-testid="summary-open-exposures"]'),
    summaryOverdue: document.querySelector('[data-testid="summary-overdue"]'),
    summaryExploited: document.querySelector('[data-testid="summary-exploited-open"]'),
    summaryRisk: document.querySelector('[data-testid="summary-risk"]'),
    ecoSelect: document.querySelector('[data-testid="exposures-ecosystem"]'),
    asOfInput: document.getElementById("as-of-input"),
    knownInput: document.getElementById("known-input"),
    asOfNotice: document.getElementById("as-of-notice"),
    exposuresBody: document.querySelector('[data-testid="exposures"]'),
    emptyState: document.getElementById("empty-state"),
    scopeNotice: document.getElementById("scope-notice"),
    stateFilter: document.getElementById("state-filter"),
    searchInput: document.getElementById("search-input"),
    stateChartSvg: document.getElementById("state-chart-svg"),
    stateLegend: document.getElementById("state-legend"),
    stateMeta: document.getElementById("state-breakdown-meta"),
    ecoChartSvg: document.getElementById("eco-chart-svg"),
    ecoLegend: document.getElementById("eco-legend"),
    ecoMeta: document.getElementById("eco-breakdown-meta"),
  };

  let activeToken = "";
  let requestSeq = 0;
  let lastSummary = null;
  let loadedExposures = [];
  let loadedHasMore = false;

  function exposureState(exp) {
    if (exp.exploited) return "exploited";
    if (exp.overdue) return "overdue";
    return "open";
  }

  function showError(message) {
    activeToken = "";
    el.workspace.hidden = true;
    el.exposuresBody.replaceChildren();
    el.emptyState.hidden = true;
    el.scopeNotice.hidden = true;
    el.asOfNotice.hidden = true;
    el.errorBanner.textContent = message;
    el.errorBanner.hidden = false;
    el.body.classList.add("state-locked");
    el.signinNote.hidden = false;
  }

  function clearError() {
    el.errorBanner.textContent = "";
    el.errorBanner.hidden = true;
  }

  function renderStackedBar(svgEl, legendEl, segments, total) {
    svgEl.replaceChildren();
    legendEl.replaceChildren();

    const width = 400;
    const height = 18;

    if (total <= 0) {
      const bg = document.createElementNS(SVG_NS, "rect");
      bg.setAttribute("x", "0");
      bg.setAttribute("y", "0");
      bg.setAttribute("width", String(width));
      bg.setAttribute("height", String(height));
      bg.setAttribute("fill", "#e2e8f0");
      svgEl.appendChild(bg);
    } else {
      let x = 0;
      for (const seg of segments) {
        if (seg.count <= 0) continue;
        const w = (seg.count / total) * width;
        const rect = document.createElementNS(SVG_NS, "rect");
        rect.setAttribute("x", String(x));
        rect.setAttribute("y", "0");
        rect.setAttribute("width", String(Math.max(w, 2)));
        rect.setAttribute("height", String(height));
        rect.setAttribute("fill", seg.color);
        svgEl.appendChild(rect);
        x += w;
      }
    }

    for (const seg of segments) {
      const item = document.createElement("span");
      item.className = "legend-item";

      const swatch = document.createElement("span");
      swatch.className = "legend-swatch";
      swatch.style.backgroundColor = seg.color;

      const label = document.createElement("span");
      label.textContent = `${seg.label}: ${seg.count}`;

      item.appendChild(swatch);
      item.appendChild(label);
      legendEl.appendChild(item);
    }
  }

  function renderCharts(exposures) {
    const stateCounts = { exploited: 0, overdue: 0, open: 0 };
    const ecoCounts = { plain: 0, wren: 0, heron: 0, crane: 0 };

    for (const exp of exposures) {
      stateCounts[exposureState(exp)] += 1;
      if (Object.prototype.hasOwnProperty.call(ecoCounts, exp.ecosystem)) {
        ecoCounts[exp.ecosystem] += 1;
      }
    }

    const total = exposures.length;
    el.stateMeta.textContent = `${total} in view`;
    el.ecoMeta.textContent = el.ecoSelect.value ? el.ecoSelect.value : "all ecosystems";

    renderStackedBar(
      el.stateChartSvg,
      el.stateLegend,
      [
        { label: "exploited", count: stateCounts.exploited, color: "#b91c1c" },
        { label: "overdue", count: stateCounts.overdue, color: "#b45309" },
        { label: "open", count: stateCounts.open, color: "#0f766e" },
      ],
      total
    );

    renderStackedBar(
      el.ecoChartSvg,
      el.ecoLegend,
      [
        { label: "plain", count: ecoCounts.plain, color: "#334155" },
        { label: "wren", count: ecoCounts.wren, color: "#2563eb" },
        { label: "heron", count: ecoCounts.heron, color: "#0d9488" },
        { label: "crane", count: ecoCounts.crane, color: "#7c3aed" },
      ],
      total
    );
  }

  function currentStateFilter() {
    const checked = el.stateFilter.querySelector('input[name="stateFilter"]:checked');
    return checked ? checked.value : "all";
  }

  function renderExposuresTable() {
    const stateChoice = currentStateFilter();
    const q = el.searchInput.value.trim().toLowerCase();

    const filtered = loadedExposures.filter((exp) => {
      if (stateChoice !== "all" && exposureState(exp) !== stateChoice) {
        return false;
      }
      if (q) {
        const viaJoined = Array.isArray(exp.via) ? exp.via.join(" ") : "";
        const hay = `${exp.deployment_id} ${exp.advisory_id} ${exp.ecosystem} ${exp.package} ${exp.version} ${viaJoined}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const frag = document.createDocumentFragment();
    for (const exp of filtered) {
      const idKey = `${exp.deployment_id}/${exp.advisory_id}`;
      const stateText = exposureState(exp);

      const tr = document.createElement("tr");
      tr.setAttribute("data-testid", `exposure-${idKey}`);

      const tdDep = document.createElement("td");
      tdDep.className = "cell-id";
      tdDep.textContent = exp.deployment_id;

      const tdAdv = document.createElement("td");
      tdAdv.textContent = exp.advisory_id;

      const tdPkg = document.createElement("td");
      tdPkg.className = "cell-pkg";
      tdPkg.setAttribute("data-testid", `exposure-${idKey}-package`);
      tdPkg.textContent = `${exp.ecosystem} ${exp.package}`;

      const tdVer = document.createElement("td");
      tdVer.setAttribute("data-testid", `exposure-${idKey}-version`);
      tdVer.textContent = exp.version;

      const tdVia = document.createElement("td");
      const viaArr = Array.isArray(exp.via) ? exp.via : [];
      if (viaArr.length === 0) {
        const emptyVia = document.createElement("span");
        emptyVia.className = "via-empty";
        emptyVia.textContent = "none";
        tdVia.appendChild(emptyVia);
      } else {
        const list = document.createElement("span");
        list.className = "via-list";
        for (const rootPkg of viaArr) {
          const item = document.createElement("span");
          item.className = "via-item";
          item.textContent = rootPkg;
          list.appendChild(item);
        }
        tdVia.appendChild(list);
      }

      const tdDue = document.createElement("td");
      tdDue.className = "num-col";
      tdDue.setAttribute("data-testid", `exposure-${idKey}-due`);
      tdDue.textContent = String(exp.fix_by);

      const tdState = document.createElement("td");
      const wrap = document.createElement("span");
      wrap.className = "state-cell-wrap";

      const badge = document.createElement("span");
      badge.className = `state-badge state-${stateText}`;
      badge.setAttribute("data-testid", `exposure-${idKey}-state`);
      badge.textContent = stateText;
      wrap.appendChild(badge);

      if (exp.accepted_until !== null && exp.accepted_until !== undefined) {
        const accBadge = document.createElement("span");
        accBadge.className = "accepted-pill";
        accBadge.textContent = `Accepted until d${exp.accepted_until}`;
        wrap.appendChild(accBadge);
      }

      tdState.appendChild(wrap);

      tr.appendChild(tdDep);
      tr.appendChild(tdAdv);
      tr.appendChild(tdPkg);
      tr.appendChild(tdVer);
      tr.appendChild(tdVia);
      tr.appendChild(tdDue);
      tr.appendChild(tdState);
      frag.appendChild(tr);
    }

    el.exposuresBody.replaceChildren(frag);
    el.emptyState.hidden = filtered.length > 0;

    if (loadedHasMore) {
      const scopeTotal = lastSummary ? lastSummary.open_exposures : loadedExposures.length;
      const ecoLabel = el.ecoSelect.value ? ` in ${el.ecoSelect.value}` : "";
      el.scopeNotice.textContent = `Showing first ${loadedExposures.length} open exposures${ecoLabel} (fleet total: ${scopeTotal}). Narrow by ecosystem to inspect another slice.`;
      el.scopeNotice.hidden = false;
    } else {
      el.scopeNotice.hidden = true;
    }

    renderCharts(loadedExposures);
  }

  async function fetchFleet(token, ecosystem, asOfRaw, knownRaw) {
    const seq = ++requestSeq;
    const trimmed = token.trim();
    if (!trimmed) {
      showError("Enter a valid operations token to open the dashboard.");
      return;
    }

    const asOfVal = (asOfRaw || "").trim();
    const knownVal = (knownRaw || "").trim();
    const headers = { Authorization: `Bearer ${trimmed}` };
    const sumParams = new URLSearchParams();
    const expParams = new URLSearchParams({ limit: "50" });
    if (ecosystem) {
      expParams.set("ecosystem", ecosystem);
    }
    if (asOfVal) {
      sumParams.set("as_of", asOfVal);
      expParams.set("as_of", asOfVal);
      if (knownVal) {
        sumParams.set("known", knownVal);
        expParams.set("known", knownVal);
      }
    } else if (knownVal) {
      sumParams.set("known", knownVal);
      expParams.set("known", knownVal);
    }
    const sumUrl = sumParams.toString() ? `/summary?${sumParams.toString()}` : "/summary";
    const expUrl = `/exposures?${expParams.toString()}`;

    try {
      const [sumResp, expResp] = await Promise.all([
        fetch(sumUrl, { headers, cache: "no-store" }),
        fetch(expUrl, { headers, cache: "no-store" }),
      ]);

      if (seq !== requestSeq) return;

      if (!sumResp.ok || !expResp.ok) {
        const failed = !sumResp.ok ? sumResp : expResp;
        let msg = "Access denied. Only an active operations token can open this dashboard.";
        try {
          const errData = await failed.json();
          if (errData && errData.error && errData.error.message) {
            msg = `${errData.error.code}: ${errData.error.message}`;
          }
        } catch (_) {
          // Keep default message
        }
        if (failed.status === 422 && activeToken) {
          el.asOfNotice.textContent = `Invalid historical day: ${msg}`;
          el.asOfNotice.hidden = false;
          return;
        }
        showError(msg);
        return;
      }

      const [summary, expData] = await Promise.all([sumResp.json(), expResp.json()]);
      if (seq !== requestSeq) return;

      activeToken = trimmed;
      lastSummary = summary;
      loadedExposures = Array.isArray(expData.exposures) ? expData.exposures : [];
      loadedHasMore = Boolean(expData.has_more);

      clearError();
      el.asOfNotice.hidden = true;
      el.summaryDay.textContent = String(summary.day);
      el.summaryOpen.textContent = String(summary.open_exposures);
      el.summaryOverdue.textContent = String(summary.overdue);
      el.summaryExploited.textContent = String(summary.exploited_open);
      el.summaryRisk.textContent = String(summary.risk);

      el.body.classList.remove("state-locked");
      el.signinNote.hidden = true;
      el.refreshBtn.hidden = false;
      el.workspace.hidden = false;

      renderExposuresTable();
    } catch (_) {
      if (seq !== requestSeq) return;
      showError("Could not reach the Exposure service. Check connectivity and try again.");
    }
  }

  function resetClientFilters() {
    const allRadio = el.stateFilter.querySelector('input[value="all"]');
    if (allRadio) allRadio.checked = true;
    el.searchInput.value = "";
    el.asOfInput.value = "";
    el.knownInput.value = "";
    el.asOfNotice.hidden = true;
  }

  el.form.addEventListener("submit", (event) => {
    event.preventDefault();
    resetClientFilters();
    fetchFleet(el.tokenInput.value, el.ecoSelect.value, "", "");
  });

  el.refreshBtn.addEventListener("click", () => {
    const token = activeToken || el.tokenInput.value;
    fetchFleet(token, el.ecoSelect.value, el.asOfInput.value, el.knownInput.value);
  });

  el.ecoSelect.addEventListener("change", () => {
    if (!activeToken) return;
    fetchFleet(activeToken, el.ecoSelect.value, el.asOfInput.value, el.knownInput.value);
  });

  el.asOfInput.addEventListener("change", () => {
    if (!activeToken) return;
    fetchFleet(activeToken, el.ecoSelect.value, el.asOfInput.value, el.knownInput.value);
  });

  el.knownInput.addEventListener("change", () => {
    if (!activeToken) return;
    fetchFleet(activeToken, el.ecoSelect.value, el.asOfInput.value, el.knownInput.value);
  });

  el.stateFilter.addEventListener("change", () => {
    if (!el.workspace.hidden) renderExposuresTable();
  });

  el.searchInput.addEventListener("input", () => {
    if (!el.workspace.hidden) renderExposuresTable();
  });
})();
