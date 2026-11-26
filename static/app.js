let currentData = null;
let currentReport = "";
let activeFilter = "ALL";
let selectedDomain = null;
let activeMapTab = "geo";
let activeOsintDomain = null;
let currentScanId = null;
let pollInterval = null;

document.addEventListener("DOMContentLoaded", () => {
    const scanBtn = document.getElementById("scan-btn");
    if (!scanBtn) {
        console.error("PROTEUS: #scan-btn not found — index.html is stale.");
        return;
    }
    scanBtn.onclick = runScan;

    document.querySelectorAll(".nav-links a").forEach(a => {
        a.onclick = (e) => {
            e.preventDefault();
            document.querySelectorAll(".nav-links a").forEach(x => x.classList.remove("active"));
            document.querySelectorAll(".view").forEach(x => x.classList.remove("active"));
            e.target.classList.add("active");
            const view = document.getElementById(e.target.dataset.view);
            if (view) view.classList.add("active");
            if (e.target.dataset.view === "view-constellation") renderMap();
            if (e.target.dataset.view === "view-osint") renderOsintMatrixView();
        };
    });

    document.querySelectorAll(".pill").forEach(p => {
        p.onclick = () => {
            document.querySelectorAll(".pill").forEach(x => x.classList.remove("active"));
            p.classList.add("active");
            activeFilter = p.dataset.filter;
            renderTriageList();
        };
    });
});

async function runScan() {
    const brandInput = document.getElementById("brand-input");
    const passInput = document.getElementById("scan-pass");
    const onlineInput = document.getElementById("online-toggle");
    const inspectInput = document.getElementById("inspect-toggle");
    const btn = document.getElementById("scan-btn");
    const drawer = document.getElementById("investigation-drawer");
    const progressContainer = document.getElementById("scan-progress");

    if (!brandInput || !btn) {
        console.error("PROTEUS: required DOM nodes missing.");
        return;
    }

    const brand = brandInput.value.trim() || "acmecorp.com";
    const scanPass = parseInt((passInput && passInput.value) || "1", 10);
    const online = !!(onlineInput && onlineInput.checked);
    const inspect = !!(inspectInput && inspectInput.checked);

    const searchInput = document.getElementById("search-input");
    if (searchInput) searchInput.value = "";
    if (drawer) drawer.innerHTML = `<div class="empty-state">Initializing scan…</div>`;
    if (progressContainer) progressContainer.classList.remove("hidden");

    btn.textContent = "Starting...";
    btn.disabled = true;

    clearInterval(pollInterval);
    pollInterval = null;

    try {
        const res = await fetch("/api/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ brand, scan_pass: scanPass, online_enrich: online, inspect_websites: inspect }),
        });

        if (!res.ok) {
            const text = await res.text();
            throw new Error(`HTTP ${res.status} — ${text.slice(0, 200)}`);
        }

        const startData = await res.json();
        currentScanId = startData.scan_id;
        console.log("PROTEUS scan started:", currentScanId);

        await pollScanProgress(currentScanId);

        const resultsRes = await fetch(`/api/scan/${currentScanId}/results`);
        if (!resultsRes.ok) {
            const text = await resultsRes.text();
            throw new Error(`HTTP ${resultsRes.status} — ${text.slice(0, 200)}`);
        }

        currentData = await resultsRes.json();
        normalizeFindings(currentData);
        console.log("PROTEUS scan complete:", currentData);

        if (progressContainer) progressContainer.classList.add("hidden");

        if (!currentData.findings || currentData.findings.length === 0) {
            if (drawer) drawer.innerHTML = `<div class="empty-state">Scan returned zero findings. Brand has no matching fixture entries.</div>`;
            renderKPIs();
            renderTriageList();
            return;
        }

        renderKPIs();
        renderTriageList();
        renderHistory();
        renderMap();
        renderOsintMatrixView();

        const firstRow = document.querySelector(".finding-row");
        if (firstRow) firstRow.click();
    } catch (err) {
        console.error("PROTEUS scan failed:", err);
        if (progressContainer) progressContainer.classList.add("hidden");
        if (drawer) {
            drawer.innerHTML = `
                <div class="empty-state" style="color:var(--crit);">
                    <strong>Scan failed:</strong> ${err.message}<br>
                    <span style="color:var(--text-mute);font-size:12px;">Check the browser console and the uvicorn terminal.</span>
                </div>`;
        }
        const list = document.getElementById("findings-list");
        if (list) {
            list.innerHTML = `<div class="empty-state" style="color:var(--crit);">Error: ${err.message}</div>`;
        }
    } finally {
        btn.textContent = "Execute";
        btn.disabled = false;
        clearInterval(pollInterval);
        pollInterval = null;
    }
}

async function pollScanProgress(scanId) {
    const progressContainer = document.getElementById("scan-progress");
    const progressBar = document.getElementById("progress-bar");
    const progressText = document.getElementById("progress-text");
    const progressStep = document.getElementById("progress-step");
    const progressCounts = document.getElementById("progress-counts");

    return new Promise((resolve, reject) => {
        pollInterval = setInterval(async () => {
            try {
                const res = await fetch(`/api/scan/${scanId}/status`);
                if (!res.ok) {
                    const text = await res.text();
                    throw new Error(`HTTP ${res.status} — ${text.slice(0, 200)}`);
                }
                const status = await res.json();

                if (progressBar) progressBar.style.width = `${status.progress_pct}%`;
                if (progressText) progressText.textContent = `${status.progress_pct}%`;
                if (progressStep) progressStep.textContent = status.current_step;
                if (progressCounts) {
                    progressCounts.textContent = `${status.domains_processed}/${status.domains_total} domains • ${status.findings_so_far} findings`;
                }

                if (status.status === "complete") {
                    clearInterval(pollInterval);
                    pollInterval = null;
                    resolve();
                } else if (status.status === "failed") {
                    clearInterval(pollInterval);
                    pollInterval = null;
                    reject(new Error(status.error || "Scan failed"));
                }
            } catch (err) {
                clearInterval(pollInterval);
                pollInterval = null;
                reject(err);
            }
        }, 1000);
    });
}

function highlightConfusables(domain) {
    return domain.replace(/[^\x00-\x7F]/g, m => `<span class="confusable">${m}</span>`);
}

function importanceClass(imp) {
    if (imp === "Very High") return "imp-vhigh";
    if (imp === "High") return "imp-high";
    if (imp === "Medium") return "imp-med";
    return "imp-low";
}

// CP9.1F: primary analyst-facing tier with legacy fallback. Legacy static UI
// keeps its layout, but no longer promotes a legacy heuristic over a modern
// evidence-aware assessment.
function primaryTierOf(f) {
    return f.primary_threat_tier || (f.threat_assessment && f.threat_assessment.threat_risk_tier) || f.tier;
}

function geoThreatSeverityOf(g) {
    if (g.evidence_aware_highest_severity) return g.evidence_aware_highest_severity;
    return g.threats > 3 ? "CRITICAL" : g.threats > 0 ? "HIGH" : "LOW";
}

function titleCase(value) {
    return String(value ?? "")
        .toLowerCase()
        .replace(/(^|\s)\S/g, ch => ch.toUpperCase());
}

function renderKPIs() {
    const bar = document.getElementById("kpi-bar");
    if (!bar || !currentData) return;
    const imp = currentData.impact || {};
    const liveCount = (currentData.findings || []).filter(
        f => f.status === "LIVE INFRA" || f.status === "DRIFT DETECTED"
    ).length;
    const driftCount = (currentData.findings || []).filter(f => f.drift).length;
    const clusterCount = (currentData.clusters || []).length;

    bar.innerHTML = `
        <div class="kpi-box"><span class="kpi-label">Total Candidates</span><span class="kpi-value">${currentData.generated || 0}</span></div>
        <div class="kpi-box"><span class="kpi-label">Live Domains</span><span class="kpi-value" style="color:var(--crit)">${liveCount}</span></div>
        <div class="kpi-box"><span class="kpi-label">Campaign Clusters</span><span class="kpi-value">${clusterCount}</span></div>
        <div class="kpi-box"><span class="kpi-label">Observed Drift</span><span class="kpi-value" style="color:var(--watch)">${driftCount}</span></div>
        <div class="kpi-box"><span class="kpi-label">Est. Triage Saved</span><span class="kpi-value">${imp.triage_hours || 0} hrs</span></div>
    `;
}

function renderTriageList() {
    const list = document.getElementById("findings-list");
    if (!list || !currentData) return;
    list.innerHTML = "";
    let filtered = currentData.findings || [];

    if (activeFilter !== "ALL") {
        if (activeFilter === "LIVE") filtered = filtered.filter(f => f.status === "LIVE INFRA");
        else if (activeFilter === "DRIFT") filtered = filtered.filter(f => f.status === "DRIFT DETECTED");
        else if (activeFilter === "FIXTURE") filtered = filtered.filter(f => f.status === "FIXTURE");
        else filtered = filtered.filter(f => primaryTierOf(f) === activeFilter);
    }

    const searchInput = document.getElementById("search-input");
    const q = (searchInput && searchInput.value ? searchInput.value : "").toLowerCase();
    if (q) {
        filtered = filtered.filter(f =>
            f.domain.toLowerCase().includes(q) ||
            (f.candidate && f.candidate.technique || "").toLowerCase().includes(q) ||
            (f.candidate && titleCase(f.candidate.technique.replace("_", " ")) || "").toLowerCase().includes(q)
        );
    }

    if (filtered.length === 0) {
        list.innerHTML = `<div class="empty-state">No findings match this filter.</div>`;
        return;
    }

    filtered.forEach(f => {
        const el = document.createElement("div");
        el.className = `finding-row tier-${primaryTierOf(f)}`;
        if (selectedDomain === f.domain) el.classList.add("active");

        const badgeClass = f.status === "DRIFT DETECTED" ? "badge drift"
            : f.status === "LIVE INFRA" ? "badge live"
            : f.status === "UNRESOLVED" ? "badge mute"
            : "badge";

        const techniqueLabel = f.candidate ? titleCase(f.candidate.technique.replace("_", " ")) : f.technique_label;
        const initialImportance = f.candidate ? f.candidate.importance : f.initial_importance;
        const initialWeight = f.candidate ? f.candidate.weight : f.initial_weight;

        el.innerHTML = `
            <div class="f-row-left">
                <span class="f-domain">${highlightConfusables(f.domain)}</span>
                <div class="f-tags">
                    <span class="badge">${primaryTierOf(f)}</span>
                    <span class="${badgeClass}">${f.status}</span>
                    <span class="technique-tag ${importanceClass(initialImportance)}">${techniqueLabel} · ${initialImportance} (${initialWeight}/100)</span>
                </div>
                <div class="f-subrow">
                    <span class="sub-label">Sim ${f.similarity_pct}%</span>
                    <span class="sub-label">${f.mutation_type}</span>
                </div>
            </div>
            <span class="f-score">${f.score}</span>
        `;
        el.onclick = () => {
            selectedDomain = f.domain;
            activeOsintDomain = f.domain;
            document.querySelectorAll(".finding-row").forEach(r => r.classList.remove("active"));
            el.classList.add("active");
            renderDossier(f);
            renderOsintMatrixView();
        };
        list.appendChild(el);
    });
}

function switchDossierTab(tabId) {
    document.querySelectorAll(".dossier-tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".tab-pane").forEach(t => t.classList.remove("active"));
    const tab = document.querySelector(`[data-tab="${tabId}"]`);
    const pane = document.getElementById(tabId);
    if (tab) tab.classList.add("active");
    if (pane) pane.classList.add("active");
}

function normalizeFindings(data) {
    (data.findings || []).forEach(f => {
        if (!f.domain && f.candidate) f.domain = f.candidate.domain;
    });
}

function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, char => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[char]);
}

function lookupRows(label, result, fields = []) {
    const status = {
        found: "Found", no_records: "No records found", lookup_failed: "Lookup failed",
        source_unavailable: "Source unavailable", not_collected: "Data not collected"
    }[result.status];
    const retry = result.retry_after_seconds == null
        ? null : "Retry after " + result.retry_after_seconds + "s";
    const provenance = [status, result.source, result.checked_at, result.detail, retry].filter(Boolean);
    const rows = [[label, provenance.join(" · ")], ...fields].filter(([, value]) =>
        value != null && value !== "" && (!Array.isArray(value) || value.length)
    );
    return '<div class="data-block">' + rows.map(([key, value]) =>
        '<div class="data-row"><span class="data-label">' + escapeHtml(key)
        + '</span><span style="overflow-wrap:anywhere">' + escapeHtml(
            Array.isArray(value) ? value.join(", ") : value
        ) + '</span></div>'
    ).join("") + '</div>';
}

function liveDnsRows(enrichment) {
    const registration = enrichment.rdap.data || {};
    const fields = [
        ["Registrar", registration.registrar], ["Registered", registration.registration_date],
        ["Expires", registration.expiration_date], ["Domain status", registration.domain_statuses],
        ["Registry nameservers", registration.nameservers]
    ];
    const dns = Object.entries(enrichment.dns).map(([type, result]) =>
        lookupRows(type.toUpperCase(), result, [["Records", result.data]])
    ).join("");
    const certificates = enrichment.certificates.data || [];
    const certFields = certificates.length ? [["Entries", certificates.length]] : [];
    certificates.slice(0, 5).forEach(cert => {
        certFields.push(["Names", cert.names], ["Issuer", cert.issuer],
            ["Logged", cert.logged_at], ["Valid from", cert.not_before], ["Valid until", cert.not_after]);
    });
    if (certificates.length > 5) certFields.push(["Full list", "Available in the JSON export"]);
    const note = enrichment.collection_note ? '<p>' + escapeHtml(enrichment.collection_note) + '</p>' : "";
    return note + lookupRows("RDAP", enrichment.rdap, fields) + dns
        + lookupRows("Certificate Transparency", enrichment.certificates, certFields);
}

function liveIpRows(infrastructure) {
    if (!infrastructure.length) return '<p>No addresses available for infrastructure lookup.</p>';
    return infrastructure.map(ip => {
        const network = ip.registration.data || {};
        return lookupRows(ip.address + " registration", ip.registration, [
            ["Allocation name", network.name], ["Registry handle", network.handle],
            ["Range start", network.start_address], ["Range end", network.end_address],
            ["Registration country", network.country_code]
        ]) + lookupRows(ip.address + " PTR", ip.ptr, [["Names", ip.ptr.data]]);
    }).join("");
}

function reputationRows(result) {
    const data = result.data || {};
    return lookupRows("Reputation", result, [
        ["Malicious", data.malicious], ["Suspicious", data.suspicious], ["Harmless", data.harmless],
        ["Undetected", data.undetected], ["Matched URLs", data.matched_url_count],
        ["Last analysis", data.last_analysis_at]
    ]);
}

function renderDossier(f) {
    const drawer = document.getElementById("investigation-drawer");
    if (!drawer || !currentData) return;
    const impact = f.business_impact || null;
    const live = currentData.online_enrich ? f.enrichment : null;

    const signalsHtml = (f.signals || []).map(s => `
        <div class="signal-item">
            <span style="color:var(--text-dim)">${escapeHtml(s.label)}${s.provenance ? ` <span class="evidence">[${escapeHtml(s.provenance)}]</span>` : ""}${s.evidence ? ` <span class="evidence">- ${escapeHtml(s.evidence)}</span>` : ""}</span>
            <span class="signal-pts">+${s.points}</span>
        </div>
    `).join("");

    const newsHtml = ((f.osint && f.osint.intel) || []).map(n => `
        <div class="news-card">
            <div class="news-header">
                <div>
                    <div class="news-source">${n.source}</div>
                    <div class="news-type">${n.type} · ${n.sentiment}</div>
                </div>
                <span class="news-badge ${n.kind}">${n.kind === "live" ? "LIVE PUBLIC" : "OFFLINE FIXTURE"}</span>
            </div>
            <div class="news-title">${n.title}</div>
            <div class="news-summary">${n.summary}</div>
            <div class="news-meta" style="display:flex; justify-content:space-between; align-items:center; margin-top:12px;">
                <span>${n.date.slice(0,19).replace("T"," ")} UTC</span>
                ${n.link && n.link !== "#" ? `<a href="${n.link}" target="_blank" rel="noopener noreferrer" class="intel-link">View Source ↗</a>` : ""}
            </div>
        </div>
    `).join("") || `<p style="color:var(--text-mute);">No external news or advisories observed.</p>`;

    const osintLinksHtml = Object.entries((f.osint && f.osint.links) || {}).map(([category, links]) => `
        <div class="osint-category">
            <div class="osint-cat-title">${category.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase())}</div>
            ${links.map(l => `
                <div class="osint-link-item">
                    <div style="display:flex; justify-content:space-between; align-items:center; width:100%;">
                        <span class="osint-source">${l.source}</span>
                        <a href="${l.url}" target="_blank" rel="noopener noreferrer" class="intel-link">Open ↗</a>
                    </div>
                    <span class="osint-desc">${l.desc}</span>
                </div>
            `).join("")}
        </div>
    `).join("");

    const timelineHtml = (f.timeline || []).map(t => `
        <div class="timeline-item">
            <span class="timeline-date" title="${escapeHtml(t.time)}">${escapeHtml(t.time.slice(0, 16).replace("T", " "))}</span>
            <span class="timeline-event"><span class="timeline-kind">${escapeHtml(t.kind)}</span>${escapeHtml(t.event)}${t.source ? ` · ${escapeHtml(t.source)}` : ""}</span>
        </div>
    `).join("");

    const driftHtml = f.drift ? `
        <div class="drift-box">
            <div style="color:var(--text-mute); margin-bottom:6px; font-size:11px; text-transform:uppercase;">Previous observed record</div>
            <div>${f.drift_data.before}</div>
            <div style="color:var(--text-mute); margin-top:14px; margin-bottom:6px; font-size:11px; text-transform:uppercase;">Current observation</div>
            <div style="color:var(--crit)">${f.drift_data.after}</div>
        </div>
    ` : `<p style="color:var(--text-mute);">No drift between scan passes.</p>`;

    const isEligible = f.status === "LIVE INFRA" || f.status === "DRIFT DETECTED";
    const mispHref = currentScanId ? `/api/export/misp/${encodeURIComponent(f.domain)}?scan_id=${currentScanId}` : `/api/export/misp/${encodeURIComponent(f.domain)}`;
    const actionHtml = isEligible
        ? `<div style="display:flex; gap:8px; flex-wrap:wrap;">
              <button onclick="openTakedown('${f.domain}')">Generate Takedown Report</button>
              <a class="btn-outline" style="text-decoration:none; padding:8px 12px;" href="${mispHref}" download>Download MISP JSON</a>
           </div>`
        : `<div style="font-family:var(--font-data); font-size:13px; color:var(--text-mute); padding:16px; border:1px dashed var(--border); text-align:center; border-radius:2px;">No active hosting observed. Takedown not applicable.</div>`;

    const dns = f.facts || {};
    const rdap = f.facts ? {
        registrar: f.facts.registrar,
        created_days_ago: f.facts.created_days_ago
    } : {};
    const tls = f.facts ? {
        issuer: f.facts.tls_issuer,
        subject: f.facts.tls_subject,
        fingerprint: f.facts.tls_fingerprint,
        observed_at: f.facts.tls_observed_at,
        not_before: f.facts.tls_not_before,
        not_after: f.facts.tls_not_after,
        sans: f.facts.tls_sans
    } : {};
    const pastIpsHtml = (f.facts && f.facts.past_ips && f.facts.past_ips.length > 0)
        ? f.facts.past_ips.map(p => `<div class="data-row"><span class="data-label">Past IP</span><span>${p.ip} · ${(p.seen || "").slice(0,10)}</span></div>`).join("")
        : `<div class="data-row"><span class="data-label">Past IPs</span><span>None recorded</span></div>`;

    const dataSource = f.facts ? f.facts.source : "NO DATA";
    const dnsStatus = f.facts ? (f.facts.dns_status || "unknown") : "not_collected";
    const hasDnsEvidence = Boolean(f.facts && (
        (f.facts.a_records && f.facts.a_records.length) ||
        (f.facts.aaaa_records && f.facts.aaaa_records.length) ||
        (f.facts.mx_records && f.facts.mx_records.length) ||
        (f.facts.ns_records && f.facts.ns_records.length)
    ));
    const inconclusiveLabels = {
        timeout: "LIVE DNS INCONCLUSIVE (TIMEOUT)",
        servfail: "LIVE DNS INCONCLUSIVE (SERVFAIL)",
        refused: "LIVE DNS INCONCLUSIVE (REFUSED)",
        lookup_failed: "LIVE DNS FAILED",
        source_unavailable: "LIVE LOOKUP UNAVAILABLE",
        not_collected: "NO DNS COLLECTION",
        unknown: "LIVE DNS UNKNOWN"
    };
    let provenanceLabel;
    if (dataSource === "OFFLINE FIXTURE") {
        provenanceLabel = f.inspection ? "FIXTURE DNS + LIVE INSPECTION" : "FIXTURE MODEL";
    } else if (dataSource === "LIVE PUBLIC") {
        if (hasDnsEvidence && dnsStatus === "resolved") {
            provenanceLabel = f.inspection ? "LIVE DNS + LIVE INSPECTION" : "LIVE DNS (NO INSPECTION)";
        } else if (dnsStatus === "nxdomain") {
            provenanceLabel = f.inspection ? "LIVE DNS: NXDOMAIN + LIVE INSPECTION" : "LIVE DNS: NXDOMAIN";
        } else if (dnsStatus === "nodata") {
            provenanceLabel = f.inspection ? "LIVE DNS: NO RECORD + LIVE INSPECTION" : "LIVE DNS: NO RECORD";
        } else {
            const base = inconclusiveLabels[dnsStatus] || "LIVE DNS UNAVAILABLE";
            provenanceLabel = f.inspection ? `${base} + LIVE INSPECTION` : base;
        }
    } else {
        provenanceLabel = f.inspection ? "LIVE INSPECTION (NO DNS EVIDENCE)" : "NO ENRICHMENT";
    }
    const hasLiveObservation = dataSource === "LIVE PUBLIC" && (
        hasDnsEvidence || dnsStatus === "nxdomain" || dnsStatus === "nodata"
    );
    const inspectionBadge = `<span class="badge ${hasLiveObservation ? "" : "mute"}" ${hasLiveObservation ? 'style="background:var(--low);color:var(--bg);"' : ""}>${provenanceLabel}</span>`;

    drawer.innerHTML = `
        <div class="dossier-header">
            <div class="dossier-domain">${highlightConfusables(f.domain)}</div>
            <div class="dossier-meta">
                <span>${f.candidate ? f.candidate.ascii_form : f.punycode}</span><span>·</span><span>${f.status}</span><span>·</span><span>${f.candidate ? f.candidate.registrable : f.registrable}</span>
                ${inspectionBadge}
            </div>
            <div style="font-family:var(--font-data); font-size:12px; color:var(--accent); margin-top:4px;">
                Primary classification: ${primaryTierOf(f)} ${f.assessment_basis === "legacy" || !f.threat_assessment ? "(legacy compatibility)" : "(evidence-aware)"}
            </div>
            <div class="dossier-score" title="Legacy heuristic score">${f.score}<span style="font-size:16px; color:var(--text-mute)"> / 100</span></div>
            <div style="font-family:var(--font-data); font-size:12px; color:var(--text-dim); margin-top:4px;">
                Confidence: ${f.confidence_score != null ? `${f.confidence_score}/100 (${f.confidence_level || "UNKNOWN"})` : "not available"}
                <span title="Confidence measures how well the available observations support the assessment; it is not the likelihood of abuse.">ⓘ</span>
                · Evidence corroboration, not likelihood of abuse
            </div>
            ${(f.confidence_factors || []).length ? `
                <div style="font-family:var(--font-data); font-size:11px; color:var(--text-mute); margin-top:2px;">
                    Factors: ${f.confidence_factors.map(escapeHtml).join(" · ")}
                </div>` : ""}
            ${(f.confidence_missing || []).length ? `
                <div style="font-family:var(--font-data); font-size:11px; color:var(--text-mute); margin-top:2px;">
                    Missing: ${f.confidence_missing.map(escapeHtml).join(" · ")}
                </div>` : ""}
            ${f.initial_score != null && f.initial_score !== f.score ? `
                <div style="font-family:var(--font-data); font-size:12px; color:var(--text-mute); margin-top:2px;">
                    Initial assessment: ${f.initial_score}/100 (${f.initial_tier}) → final ${f.score}/100 (${f.tier})
                </div>` : ""}
            ${f.score_capped ? `
                <div style="font-family:var(--font-data); font-size:11px; color:var(--text-mute); margin-top:2px;">
                    Signal contributions total ${f.signal_total}; score capped at 100.
                </div>` : ""}
            <div style="font-family:var(--font-data); font-size:13px; color:var(--accent); margin-top:6px;">
                Name Similarity ${f.similarity_pct}% · ${f.mutation_type}
            </div>
            <div class="technique-banner ${importanceClass(f.candidate ? f.candidate.importance : f.initial_importance)}">
                <span class="technique-name">${f.candidate ? titleCase(f.candidate.technique.replace("_", " ")) : f.technique_label}</span>
                <span class="technique-meta">Initial importance: <strong>${f.candidate ? f.candidate.importance : f.initial_importance}</strong> · Initial heuristic weight: <strong>${f.candidate ? f.candidate.weight : f.initial_weight}/100</strong> · <em>Adjusted by context & observed evidence</em></span>
            </div>
        </div>

        <div class="dossier-tabs">
            <div class="dossier-tab active" data-tab="tab-overview" onclick="switchDossierTab('tab-overview')">Overview & Impact</div>
            <div class="dossier-tab" data-tab="tab-dns" onclick="switchDossierTab('tab-dns')">DNS, Mail & TLS</div>
            <div class="dossier-tab" data-tab="tab-network" onclick="switchDossierTab('tab-network')">IP, ASN & Geo</div>
            <div class="dossier-tab" data-tab="tab-dna" onclick="switchDossierTab('tab-dna')">Brand DNA & Drift</div>
            <div class="dossier-tab" data-tab="tab-osint" onclick="switchDossierTab('tab-osint')">OSINT & Threat Intel</div>
            <div class="dossier-tab" data-tab="tab-actions" onclick="switchDossierTab('tab-actions')">Takedown & MISP</div>
        </div>

        <div class="dossier-content">
            <div id="tab-overview" class="tab-pane active">
                <div class="section-title">Risk Signals</div>
                ${signalsHtml}
                <div class="section-title">Business Impact (this finding — potential, modeled)</div>
                <div style="font-family:var(--font-data); font-size:11px; color:var(--text-mute); margin-bottom:8px;">
                    Potential consequences modeled from this finding's observed indicators; not a verified financial loss.
                </div>
                ${impact ? `
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Impact Level</span><span>${impact.impact_level || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Financial Exposure</span><span>${impact.financial_exposure_level || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Reputation Damage</span><span>${impact.reputation_damage_potential || "N/A"}</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Harm Categories</span><span>${(impact.harm_categories || []).join(", ") || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Stakeholders</span><span>${(impact.affected_stakeholders || []).join(", ") || "N/A"}</span></div>
                    </div>
                </div>
                <div class="data-block" style="margin-top:8px;">
                    <div class="data-row"><span class="data-label">Summary</span><span>${impact.summary || "N/A"}</span></div>
                    <div class="data-row"><span class="data-label">Recommended</span><span>${(impact.recommended_remediation || []).join("; ") || "N/A"}</span></div>
                </div>
                ` : `<p style="color:var(--text-mute);">Impact assessment not calculated for this finding.</p>`}
                ${timelineHtml ? `
                    <div class="section-title">Observed Timeline (timestamped)</div>
                    <div class="timeline">${timelineHtml}</div>
                ` : `<div class="section-title">Observed Timeline</div><p style="color:var(--text-mute);">No genuine timestamped historical observations recorded.</p>`}
            </div>

            <div id="tab-dns" class="tab-pane">
                ${live ? liveDnsRows(live) : `
                <div class="section-title">DNS & Mail Posture</div>
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">A Records</span><span>${(dns.a_records || []).join(", ") || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">AAAA Records</span><span>${(dns.aaaa_records || []).join(", ") || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">MX Records</span><span>${(dns.mx_records || []).join(", ") || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">NS Records</span><span>${(dns.ns_records || []).join(", ") || "N/A"}</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">SPF</span><span>${dns.spf ? "✅ Present" : "❌ Missing"}</span></div>
                        <div class="data-row"><span class="data-label">DMARC</span><span>${dns.dmarc ? "✅ Present" : "❌ Missing"}</span></div>
                        <div class="data-row"><span class="data-label">Registrar</span><span>${rdap.registrar || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Created</span><span>${rdap.created_days_ago !== null && rdap.created_days_ago !== undefined ? rdap.created_days_ago + " days ago" : "N/A"}</span></div>
                    </div>
                </div>
                <div class="section-title">TLS / SSL Certificate</div>
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Issuer</span><span>${tls.issuer || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Subject CN</span><span>${tls.subject || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Fingerprint</span><span style="word-break:break-all;">${tls.fingerprint || "N/A"}</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Observed At</span><span>${tls.observed_at ? escapeHtml(tls.observed_at.slice(0, 19).replace("T", " ")) : "Not recorded"}</span></div>
                        <div class="data-row"><span class="data-label">Valid From</span><span>${tls.not_before && tls.not_before !== "N/A" ? tls.not_before.slice(0,10) : "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Valid Until</span><span>${tls.not_after && tls.not_after !== "N/A" ? tls.not_after.slice(0,10) : "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">SANs</span><span>${(tls.sans || []).join(", ") || "N/A"}</span></div>
                    </div>
                </div>
                <div class="section-title">Data Source</div>
                <div class="data-block">
                    <div class="data-row"><span class="data-label">Source</span><span>${dataSource}</span></div>
                </div>
                `}
            </div>

            <div id="tab-network" class="tab-pane">
                ${live ? liveIpRows(live.infrastructure) : `
                <div class="section-title">IP & ASN Ownership</div>
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">ASN</span><span>${dns.asn || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">ASN Org</span><span>${dns.asn_org || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Country</span><span>${dns.country || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Role</span><span>${dns.infra_role || "N/A"}</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Netblock</span><span>${dns.netblock || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">rDNS / PTR</span><span>${dns.rdns || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Abuse Contact</span><span>${dns.abuse_contact || "N/A"}</span></div>
                    </div>
                </div>
                <div class="section-title">Historical IPs</div>
                <div class="data-block">${pastIpsHtml}</div>
                `}
            </div>

            <div id="tab-dna" class="tab-pane">
                ${live ? '<p>Brand DNA and drift were not collected.</p>' : f.dna ? `
                <div class="section-title">Brand DNA Match (heuristic — display only)</div>
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Impersonation Similarity</span><strong>${f.dna.similarity_pct}%</strong></div>
                        <div class="data-row"><span class="data-label">Logo Match</span><span>${f.dna.logo_match ? "✅ YES" : "❌ NO"}</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Login Form</span><span>${f.dna.login_form ? "✅ YES" : "❌ NO"}</span></div>
                        <div class="data-row"><span class="data-label">Visual Match</span><span>${f.dna.visual_match ? "✅ YES" : "❌ NO"}</span></div>
                    </div>
                </div>
                <div class="data-row" style="margin-top:8px;"><span class="data-label">Basis</span><span>${f.dna.basis || "deterministic heuristic (not observed)"}</span></div>
                <div style="font-family:var(--font-data); font-size:12px; color:var(--text-dim); margin-top:12px; padding:12px; background:var(--bg); border:1px solid var(--border); border-radius:2px;">
                    Matched phrases: ${(f.dna.matched_phrases || []).join(", ")}
                </div>
                <div class="section-title">Identity Drift</div>
                ${driftHtml}
                ` : `<p style="color:var(--text-mute);">Not observed — domain is inactive.</p>`}
            </div>

            <div id="tab-osint" class="tab-pane">
                ${live ? reputationRows(live.reputation) : `<div class="section-title">News & Advisories</div>${newsHtml}`}
                <div class="section-title">External OSINT Sources</div>
                <div class="osint-grid">${osintLinksHtml}</div>
            </div>

            <div id="tab-actions" class="tab-pane">
                <div class="section-title">Takedown & Threat Intel</div>
                ${actionHtml}
            </div>
        </div>
    `;
}

function renderHistory() {
    const grid = document.getElementById("drift-matrix");
    if (!grid || !currentData) return;
    grid.innerHTML = "";

    const drift = (currentData.findings || []).filter(f => f.drift);

    if (drift.length === 0) {
        grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1">No genuine observed drift in this scan. Try Scan #2 (Drift Check) against live data.</div>`;
        return;
    }

    drift.forEach(f => {
        const card = document.createElement("div");
        card.className = "matrix-card";
        card.innerHTML = `
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
                <div class="f-domain" style="font-size:15px;">${highlightConfusables(f.domain)}</div>
                <span class="badge drift">DRIFT DETECTED</span>
            </div>
            <div class="technique-tag ${importanceClass(f.candidate ? f.candidate.importance : f.initial_importance)}" style="margin-bottom:12px;">
                ${f.candidate ? titleCase(f.candidate.technique.replace("_", " ")) : f.technique_label} · ${f.candidate ? f.candidate.importance : f.initial_importance} (${f.candidate ? f.candidate.weight : f.initial_weight}/100)
            </div>
            <div style="font-family:var(--font-data); font-size:11px; color:var(--text-mute); margin-bottom:6px; text-transform:uppercase;">Previous observed record</div>
            <div style="font-family:var(--font-data); font-size:13px; color:var(--text-dim); margin-bottom:12px;">
                ${(f.drift_data && f.drift_data.before) || "N/A"}
            </div>
            <div style="font-family:var(--font-data); font-size:11px; color:var(--text-mute); margin-bottom:6px; text-transform:uppercase;">Current observation</div>
            <div style="font-family:var(--font-data); font-size:13px; color:var(--crit);">
                ${(f.drift_data && f.drift_data.after) || "N/A"}
            </div>
        `;
        card.onclick = () => {
            selectedDomain = f.domain;
            activeOsintDomain = f.domain;
            document.querySelectorAll(".finding-row").forEach(r => r.classList.remove("active"));
            const row = [...document.querySelectorAll(".finding-row")].find(r =>
                r.querySelector(".f-domain") && r.querySelector(".f-domain").textContent.includes(f.domain)
            );
            if (row) row.classList.add("active");
            renderDossier(f);
            renderOsintMatrixView();
        };
        grid.appendChild(card);
    });
}

function switchMapTab(tab) {
    activeMapTab = tab;
    document.querySelectorAll(".map-tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".map-pane").forEach(t => t.classList.remove("active"));
    const tabEl = document.querySelector(`[data-map="${tab}"]`);
    const pane = document.getElementById(`map-${tab}`);
    if (tabEl) tabEl.classList.add("active");
    if (pane) pane.classList.add("active");
    if (tab === "geo") renderGeoMap();
}

function renderMap() {
    renderGeoMap();
    renderClusters();
    renderIPMatrix();
}

function renderGeoMap() {
    if (!currentData || !currentData.geo) return;
    const pinsGroup = document.getElementById("country-pins");
    const svgEl = document.getElementById("world-svg");
    const stageEl = document.getElementById("world-map-stage");
    const tooltipEl = document.getElementById("geo-tooltip");
    if (!pinsGroup) return;
    pinsGroup.innerHTML = "";
    if (tooltipEl) {
        tooltipEl.classList.remove("visible");
        tooltipEl.setAttribute("aria-hidden", "true");
    }

    const legend = document.getElementById("geo-legend");
    if (legend) {
        legend.innerHTML = `
            <div class="legend-item"><div class="legend-dot" style="background:var(--crit)"></div>Critical threat cluster</div>
            <div class="legend-item"><div class="legend-dot" style="background:var(--watch)"></div>Watch/High</div>
            <div class="legend-item"><div class="legend-dot" style="background:var(--low)"></div>Low/Baseline</div>
            <div class="legend-item" style="margin-left:auto;">${currentData.geo.length} countries · ${currentData.geo.reduce((s,g)=>s+g.count,0)} domains</div>
        `;
    }

    const W = 1000, H = 500;

    const hideGeoTooltip = () => {
        if (!tooltipEl) return;
        tooltipEl.classList.remove("visible");
        tooltipEl.setAttribute("aria-hidden", "true");
    };

    const positionGeoTooltip = (clientX, clientY, svgX, svgY) => {
        if (!tooltipEl || !stageEl || !svgEl) return;
        const stageRect = stageEl.getBoundingClientRect();
        const svgRect = svgEl.getBoundingClientRect();
        if (!stageRect.width || !stageRect.height) return;

        let anchorX;
        let anchorY;
        if (typeof clientX === "number" && typeof clientY === "number") {
            anchorX = clientX - stageRect.left;
            anchorY = clientY - stageRect.top;
        } else {
            anchorX = (svgRect.left - stageRect.left) + (svgX / W) * svgRect.width;
            anchorY = (svgRect.top - stageRect.top) + (svgY / H) * svgRect.height;
        }

        const tipW = tooltipEl.offsetWidth || 240;
        const tipH = tooltipEl.offsetHeight || 110;
        const pad = 10;
        const offset = 14;

        let left = anchorX + offset;
        if (left + tipW + pad > stageRect.width) {
            left = anchorX - tipW - offset;
        }
        left = Math.max(pad, Math.min(stageRect.width - tipW - pad, left));

        let top = anchorY - tipH - offset;
        if (top < pad) {
            top = anchorY + offset;
        }
        top = Math.max(pad, Math.min(stageRect.height - tipH - pad, top));

        tooltipEl.style.left = `${Math.round(left)}px`;
        tooltipEl.style.top = `${Math.round(top)}px`;
    };

    const showGeoTooltip = (g, svgX, svgY, event) => {
        if (!tooltipEl) return;
        const geoSeverity = geoThreatSeverityOf(g);
        const threatMeta = geoSeverity === "CRITICAL"
            ? { label: "Critical Cluster", cls: "is-crit" }
            : geoSeverity === "HIGH" || geoSeverity === "WATCH"
                ? { label: "Watch / High", cls: "is-watch" }
                : { label: "Low / Baseline", cls: "is-low" };

        const asnList = (g.asns || []).slice(0, 2).map(escapeHtml).join(", ");
        const sampleDomains = (g.domains || []).slice(0, 2).map(escapeHtml).join(", ");
        const extraDomains = (g.domains || []).length > 2 ? ` +${g.domains.length - 2} more` : "";
        const siteLabel = g.count === 1 ? "site" : "sites";
        const threatWord = g.threats === 1 ? "active threat" : "active threats";

        tooltipEl.innerHTML = `
            <div class="geo-tooltip-head">
                <span class="geo-tooltip-country">${escapeHtml(g.name)} (${escapeHtml(g.code)})</span>
                <span class="geo-tooltip-tier ${threatMeta.cls}">${threatMeta.label}</span>
            </div>
            <div class="geo-tooltip-stats">
                <span class="geo-tooltip-stat"><strong>${g.count}</strong> ${siteLabel}</span>
                <span class="geo-tooltip-stat"><strong>${g.threats}</strong> ${threatWord}</span>
            </div>
            ${asnList ? `<div class="geo-tooltip-meta">ASN: ${asnList}</div>` : ""}
            ${sampleDomains ? `<div class="geo-tooltip-meta">Hosts: ${sampleDomains}${extraDomains}</div>` : ""}
            <div class="geo-tooltip-hint">Click pin for full dossier</div>
        `;
        tooltipEl.classList.add("visible");
        tooltipEl.setAttribute("aria-hidden", "false");

        const hasCoords = event && typeof event.clientX === "number" && typeof event.clientY === "number";
        positionGeoTooltip(hasCoords ? event.clientX : null, hasCoords ? event.clientY : null, svgX, svgY);
    };

    if (svgEl) {
        svgEl.onmouseleave = hideGeoTooltip;
    }

    currentData.geo.forEach(g => {
        const x = g.coords[0] * W;
        const y = g.coords[1] * H;
        const r = Math.max(6, Math.min(28, 6 + g.count * 1.5));
        const geoSeverity = geoThreatSeverityOf(g);
        const color = geoSeverity === "CRITICAL" ? "pin-crit" : geoSeverity === "HIGH" || geoSeverity === "WATCH" ? "pin-watch" : "pin-low";
        const threatLabel = geoSeverity === "CRITICAL" ? "Critical threat cluster" : (geoSeverity === "HIGH" || geoSeverity === "WATCH" ? "Watch or high threat" : "Low baseline");

        const gEl = document.createElementNS("http://www.w3.org/2000/svg", "g");
        gEl.setAttribute("class", "pin");
        gEl.setAttribute("tabindex", "0");
        gEl.setAttribute("role", "button");
        gEl.setAttribute("aria-label", `${g.name} (${g.code}): ${g.count} sites, ${g.threats} threats, ${threatLabel}`);
        gEl.innerHTML = `
            <circle cx="${x}" cy="${y}" r="${r}" class="${color}" opacity="0.85"/>
            <text x="${x}" y="${y - r - 6}" text-anchor="middle" class="pin-label">${escapeHtml(g.code)} · ${g.count}</text>
        `;

        const inspectCountry = () => {
            const box = document.getElementById("geo-inspector");
            if (!box) return;
            box.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                    <strong style="font-family:var(--font-display); font-size:16px;">${escapeHtml(g.name)} (${escapeHtml(g.code)})</strong>
                    <span class="badge">${g.count} domains · ${g.threats} threats</span>
                </div>
                <div style="font-family:var(--font-data); font-size:12px; color:var(--text-mute); margin-bottom:8px;">
                    ASNs: ${(g.asns || []).map(escapeHtml).join(", ") || "N/A"}
                </div>
                <div style="font-family:var(--font-data); font-size:12px; line-height:1.7;">
                    ${(g.domains || []).map(d => `<div>${highlightConfusables(escapeHtml(d))}</div>`).join("")}
                </div>
            `;
            box.classList.add("visible");
        };

        gEl.addEventListener("mouseenter", (e) => showGeoTooltip(g, x, y, e));
        gEl.addEventListener("mousemove", (e) => positionGeoTooltip(e.clientX, e.clientY, x, y));
        gEl.addEventListener("mouseleave", hideGeoTooltip);
        gEl.addEventListener("focus", () => showGeoTooltip(g, x, y, null));
        gEl.addEventListener("blur", hideGeoTooltip);
        gEl.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                inspectCountry();
            }
        });
        gEl.onclick = inspectCountry;
        pinsGroup.appendChild(gEl);
    });
}

function renderClusters() {
    const container = document.getElementById("clusters-container");
    if (!container || !currentData) return;
    if (!currentData.clusters || currentData.clusters.length === 0) {
        container.innerHTML = `<div class="empty-state" style="grid-column:1/-1">No shared infrastructure detected.</div>`;
        return;
    }
    container.innerHTML = "";
    currentData.clusters.forEach(c => {
        const card = document.createElement("div");
        card.className = "cluster-card";
        const members = c.members.map(m => {
            const cls = m.membership_class || "unlinked";
            const clsLabel = cls === "core" ? "CORE"
                : cls === "connected" ? "CONNECTED"
                : cls === "peripheral" ? "PERIPHERAL" : "UNLINKED";
            const clsColor = cls === "core" ? "var(--low)"
                : cls === "connected" ? "var(--high)" : "var(--text-mute)";
            const membershipConf = m.membership_confidence != null ? ` ${m.membership_confidence}%` : "";
            const via = (m.connected_to && m.connected_to.length)
                ? ` · via ${m.connected_to.map(escapeHtml).join(", ")}` : "";
            return `
            <div class="cluster-member">
                <span>${highlightConfusables(m.domain)}<span style="color:var(--text-mute); font-size:10px;">${via}</span></span>
                <span style="display:flex; gap:8px; align-items:center;">
                    <span style="color:${clsColor}; font-size:10px; letter-spacing:0.4px;">${clsLabel}${membershipConf}</span>
                    <span style="color:${m.tier === "CRITICAL" ? "var(--crit)" : m.tier === "HIGH" ? "var(--high)" : "var(--text-mute)"}">${m.score}</span>
                </span>
            </div>
        `;
        }).join("");
        const membershipClasses = new Set(
            c.members.map(m => m.membership_class || "unlinked"));
        const hasWeakerMember = membershipClasses.size > 1 ||
            membershipClasses.has("peripheral") ||
            membershipClasses.has("unlinked");
        const multiCore = (c.cores || []).length > 1 && Boolean(c.cohesion);
        const confidenceLabel = multiCore ? "cross-core coherence"
            : (hasWeakerMember ? "weakest member" : "evidence confidence");
        const coreSourceLabel = core => core && core.source === "fixture" ? "FIXTURE"
            : core && core.source === "live" ? "LIVE" : "UNKNOWN";
        const firstCoreSource = c.cores && c.cores.length
            ? coreSourceLabel(c.cores[0]) : "";
        const coreLine = multiCore
            ? `<div class="cluster-meta">Strongest core: ${c.core_confidence}%</div>`
            : ((c.core_confidence != null && hasWeakerMember)
                ? `<div class="cluster-meta">Core confidence: ${c.core_confidence}%${firstCoreSource ? ` · ${firstCoreSource}` : ""}</div>`
                : "");
        const coresHtml = multiCore ? `
            <div class="cluster-caveat">Cores: ${c.cores.map(core =>
                `Core ${core.id + 1} [${core.members.map(escapeHtml).join(", ")}] ${core.confidence}% (${coreSourceLabel(core)})`
            ).join(" · ")}</div>` : "";
        const ipsLine = (c.ips || []).length > 1
            ? `<div class="cluster-meta">IPs: ${c.ips.map(escapeHtml).join(" · ")}</div>`
            : "";
        const bridgesHtml = multiCore ? (c.bridges || []).map((bridge, index) => {
            const edgeText = (bridge.edges || []).map(edge =>
                `${escapeHtml(edge.indicator)}=${escapeHtml(String(edge.value))} (+${edge.weight})`
            ).join(" + ") || "not recorded";
            const coreText = (bridge.from_core != null && bridge.to_core != null)
                ? `Core ${bridge.from_core + 1} ↔ Core ${bridge.to_core + 1}`
                : "Bridge path";
            return `<div class="cluster-caveat">Bridge ${index + 1}: ${coreText} · ${escapeHtml(bridge.from)} → ${escapeHtml(bridge.to)} · ${edgeText} = ${bridge.strength} (${escapeHtml(String(bridge.level || ""))})</div>`;
        }).join("") : "";
        const evidenceText = (c.evidence || []).map(evidence => {
            const values = (evidence.values && evidence.values.length)
                ? evidence.values : [evidence.value];
            return `${escapeHtml(evidence.indicator)}=${values.map(value => escapeHtml(String(value))).join(" | ")}`;
        }).join(" · ") || "not recorded";
        const edgeLines = (c.edges || []).map(e => `
            <div class="cluster-caveat">Edge: ${escapeHtml(e.from)} → ${escapeHtml(e.to)} · ${escapeHtml(e.indicator)}=${escapeHtml(String(e.value))} (+${e.weight}, ${escapeHtml(String(e.strength || ""))}${e.provenance ? `, ${escapeHtml(String(e.provenance))}` : ""})</div>
        `).join("");
        const dataLabel = c.data_source === "fixture" ? "FIXTURE DATA · "
            : (c.data_source === "mixed" ? "MIXED DATA · " : "LIVE DATA · ");
        card.innerHTML = `
            <div class="cluster-header">
                <div>
                    <div class="cluster-ip">${c.ip}</div>
                    ${ipsLine}
                    <div class="cluster-meta">${c.asn} · ${c.org}</div>
                    <div class="cluster-meta">${c.country} · ${c.role}</div>
                    ${coreLine}
                </div>
                <div class="cluster-conf">${c.confidence}%<br>${confidenceLabel}</div>
            </div>
            <div style="font-family:var(--font-data); font-size:11px; color:var(--text-mute); text-transform:uppercase; margin-bottom:8px;">${dataLabel}${c.relationship_level || "infrastructure co-occurrence"} · ${c.members.length} domains · ${c.threats} threats</div>
            ${members}
            ${coresHtml}
            ${bridgesHtml}
            <div class="cluster-caveat">${multiCore ? "Aggregate indicators" : "Evidence"}: ${evidenceText}</div>
            ${edgeLines}
            <div class="cluster-caveat">⚠ ${c.caveat}</div>
        `;
        container.appendChild(card);
    });
}

function renderIPMatrix() {
    const tbody = document.querySelector("#ip-table tbody");
    if (!tbody || !currentData) return;
    if (!currentData.clusters || currentData.clusters.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:var(--text-mute); padding:32px;">No shared infrastructure detected.</td></tr>`;
        return;
    }
    tbody.innerHTML = "";
    currentData.clusters.forEach(c => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td style="color:var(--accent)">${c.ip}</td>
            <td>${c.asn}</td>
            <td>${c.org}</td>
            <td>${c.country}</td>
            <td>${c.role}</td>
            <td>${c.members.map(m => m.domain).join(", ")}</td>
        `;
        tbody.appendChild(tr);
    });
}

function renderOsintMatrixView() {
    const container = document.getElementById("osint-matrix-container");
    if (!container || !currentData) return;
    if (!currentData.findings || currentData.findings.length === 0) {
        container.innerHTML = `<div class="empty-state">Run a scan first to populate the OSINT matrix.</div>`;
        return;
    }

    let target = currentData.findings.find(f => f.domain === activeOsintDomain);
    if (!target) target = currentData.findings[0];
    const matrix = target.osint_matrix || { sections: [], conclusions: {} };

    const selectorOptions = currentData.findings.slice(0, 40).map(f =>
        `<option value="${f.domain}" ${f.domain === target.domain ? "selected" : ""}>${f.domain} · ${f.tier} (${f.score})</option>`
    ).join("");

    const conclusionsHtml = Object.entries(matrix.conclusions || {}).map(([k, v]) => `
        <div class="conclusion-item">
            <span class="conclusion-key">${k.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase())}</span>
            <span class="conclusion-val">${v}</span>
        </div>
    `).join("");

    const sectionsHtml = (matrix.sections || []).map(sec => `
        <div class="osint-section">
            <div class="osint-section-head">
                <div class="osint-section-title">${sec.category}</div>
                <span class="relevance rel-${sec.relevance.toLowerCase().replace(/[^a-z]/g,"")}">Relevance: ${sec.relevance}</span>
            </div>
            <div class="osint-sources">
                ${sec.sources.map(s => `
                    <div class="osint-source-row">
                        <div class="osint-source-name">
                            ${s.name}
                            <span class="news-badge offline">${s.tag}</span>
                        </div>
                        <div class="osint-source-conclusion">${s.conclusion}</div>
                        <a class="intel-link" href="${s.link}" target="_blank" rel="noopener noreferrer">Open ↗</a>
                    </div>
                `).join("")}
            </div>
        </div>
    `).join("");

    container.innerHTML = `
        <div class="osint-selector-row">
            <label for="osint-domain-select" style="color:var(--text-dim);">Selected domain:</label>
            <select id="osint-domain-select" onchange="activeOsintDomain = this.value; renderOsintMatrixView();">
                ${selectorOptions}
            </select>
            <span class="badge">${target.tier} · ${target.score}/100 · ${target.candidate ? titleCase(target.candidate.technique.replace("_", " ")) : target.technique_label}</span>
        </div>
        ${currentData.online_enrich && target.enrichment ? reputationRows(target.enrichment.reputation)
            + liveDnsRows(target.enrichment) + liveIpRows(target.enrichment.infrastructure) : `
        <div class="osint-conclusions">
            <div class="osint-section-title" style="margin-bottom:12px;">Discovery Matrix Conclusions</div>
            ${conclusionsHtml}
        </div>
        ${sectionsHtml}
        `}
    `;
}

async function openTakedown(domain) {
    selectedDomain = domain;
    await refreshTakedown();
    const modal = document.getElementById("takedown-modal");
    if (modal) modal.classList.remove("hidden");
}

async function refreshTakedown() {
    if (!selectedDomain || !currentScanId) return;
    const channelEl = document.getElementById("takedown-channel");
    const channel = channelEl ? channelEl.value : "Domain Registrar";
    const reportEl = document.getElementById("modal-report-text");
    if (!reportEl) return;
    try {
        const res = await fetch(`/api/takedown/${encodeURIComponent(selectedDomain)}?channel=${encodeURIComponent(channel)}&scan_id=${currentScanId}`);
        const data = await res.json();
        if (data.error) {
            reportEl.textContent = data.error;
            return;
        }
        currentReport = data.report;
        reportEl.textContent = data.report;
    } catch (err) {
        reportEl.textContent = "Failed to fetch report: " + err.message;
    }
}

function closeModal() {
    const modal = document.getElementById("takedown-modal");
    if (modal) modal.classList.add("hidden");
}

function copyReport() {
    if (!currentReport) return;
    navigator.clipboard.writeText(currentReport).then(() => {
        const reportEl = document.getElementById("modal-report-text");
        if (!reportEl) return;
        const note = document.createElement("div");
        note.textContent = "Copied to clipboard.";
        note.style.cssText = "color:var(--low);font-size:11px;margin-top:6px;";
        reportEl.parentElement.appendChild(note);
        setTimeout(() => note.remove(), 1800);
    });
}

function downloadReport() {
    if (!currentReport) return;
    const blob = new Blob([currentReport], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `proteus_takedown_${selectedDomain || "report"}.txt`;
    a.click();
}

function downloadCSV() {
    if (!currentScanId) return;
    window.location.href = `/api/export/csv?scan_id=${currentScanId}`;
}

function downloadJSON() {
    if (!currentScanId) return;
    window.location.href = `/api/export/json?scan_id=${currentScanId}`;
}

function downloadMISPSelected() {
    const domain = selectedDomain || (currentData && currentData.findings[0] && currentData.findings[0].domain);
    if (!domain || !currentScanId) return;
    window.location.href = `/api/export/misp/${encodeURIComponent(domain)}?scan_id=${currentScanId}`;
}
