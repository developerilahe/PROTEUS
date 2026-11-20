let currentData = null;
let currentReport = "";
let activeFilter = "ALL";
let selectedDomain = null;
let activeMapTab = "geo";

document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".nav-links a").forEach(a => {
        a.onclick = (e) => {
            e.preventDefault();
            document.querySelectorAll(".nav-links a").forEach(x => x.classList.remove("active"));
            document.querySelectorAll(".view").forEach(x => x.classList.remove("active"));
            e.target.classList.add("active");
            document.getElementById(e.target.dataset.view).classList.add("active");
            if (e.target.dataset.view === "view-constellation") renderMap();
        };
    });
    document.getElementById("scan-btn").onclick = runScan;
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
    const brand = document.getElementById("brand-input").value;
    const scanPass = parseInt(document.getElementById("scan-pass").value);
    const online = document.getElementById("online-toggle").checked;
    const btn = document.getElementById("scan-btn");
    
    document.getElementById("search-input").value = "";
    document.getElementById("investigation-drawer").innerHTML = `<div class="empty-state">Select a finding to view the dossier.</div>`;
    
    btn.textContent = "Scanning..."; btn.disabled = true;
    
    try {
        const res = await fetch("/api/scan", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ brand, scan_pass: scanPass, online_enrich: online })
        });
        currentData = await res.json();
        renderKPIs();
        renderTriageList();
        renderHistory();
        renderMap();
        const firstRow = document.querySelector(".finding-row");
        if (firstRow) firstRow.click();
    } catch (err) {
        console.error(err); alert("Scan failed.");
    } finally {
        btn.textContent = "Execute"; btn.disabled = false;
    }
}

function highlightConfusables(domain) {
    return domain.replace(/[^\x00-\x7F]/g, m => `<span class="confusable">${m}</span>`);
}

function renderKPIs() {
    const t = currentData.tiers;
    const imp = currentData.impact;
    const liveCount = currentData.findings.filter(f => f.status === "LIVE INFRA" || f.status === "DRIFT DETECTED").length;
    const driftCount = currentData.findings.filter(f => f.drift || f.precrime).length;
    const clusterCount = currentData.clusters.length;
    
    document.getElementById("kpi-bar").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">Total Candidates</span><span class="kpi-value">${currentData.generated}</span></div>
        <div class="kpi-box"><span class="kpi-label">Live Threats</span><span class="kpi-value" style="color:var(--crit)">${liveCount}</span></div>
        <div class="kpi-box"><span class="kpi-label">Campaign Clusters</span><span class="kpi-value">${clusterCount}</span></div>
        <div class="kpi-box"><span class="kpi-label">Drift / PreCrime</span><span class="kpi-value" style="color:var(--watch)">${driftCount}</span></div>
        <div class="kpi-box"><span class="kpi-label">Est. Triage Saved</span><span class="kpi-value">${imp.triage_hours} hrs</span></div>
    `;
}

function renderTriageList() {
    const list = document.getElementById("findings-list");
    list.innerHTML = "";
    let filtered = currentData.findings;
    if (activeFilter !== "ALL") {
        if (activeFilter === "LIVE") filtered = filtered.filter(f => f.status === "LIVE INFRA");
        else if (activeFilter === "DRIFT") filtered = filtered.filter(f => f.status === "DRIFT DETECTED");
        else if (activeFilter === "PRECRIME") filtered = filtered.filter(f => f.status === "PRECRIME");
        else filtered = filtered.filter(f => f.tier === activeFilter);
    }
    const q = document.getElementById("search-input").value.toLowerCase();
    if (q) filtered = filtered.filter(f => f.domain.toLowerCase().includes(q));
    
    filtered.forEach(f => {
        const el = document.createElement("div");
        el.className = `finding-row tier-${f.tier}`;
        if (selectedDomain === f.domain) el.classList.add("active");
        
        let badgeClass = f.status === "DRIFT DETECTED" ? "badge drift" :
                          f.status === "LIVE INFRA" ? "badge live" :
                          f.status === "UNRESOLVED" ? "badge mute" : "badge";
        
        el.innerHTML = `
            <div class="f-row-left">
                <span class="f-domain">${highlightConfusables(f.domain)}</span>
                <div class="f-tags">
                    <span class="badge">${f.tier}</span>
                    <span class="${badgeClass}">${f.status}</span>
                    <span style="color:var(--text-mute); font-size:11px; margin-left:8px">Sim ${f.similarity_pct}%</span>
                </div>
            </div>
            <span class="f-score">${f.score}</span>
        `;
        el.onclick = () => {
            selectedDomain = f.domain;
            document.querySelectorAll(".finding-row").forEach(r => r.classList.remove("active"));
            el.classList.add("active");
            renderDossier(f);
        };
        list.appendChild(el);
    });
}

function switchDossierTab(tabId) {
    document.querySelectorAll(".dossier-tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".tab-pane").forEach(t => t.classList.remove("active"));
    document.querySelector(`[data-tab="${tabId}"]`).classList.add("active");
    document.getElementById(tabId).classList.add("active");
}

function renderDossier(f) {
    const drawer = document.getElementById("investigation-drawer");
    
    const signalsHtml = f.signals.map(s => `
        <div class="signal-item">
            <span style="color:var(--text-dim)">${s.label}</span>
            <span class="signal-pts">+${s.points}</span>
        </div>
    `).join("");

    const newsHtml = f.osint.intel.map(n => `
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

    const osintLinksHtml = Object.entries(f.osint.links).map(([category, links]) => `
        <div class="osint-category">
            <div class="osint-cat-title">${category.charAt(0).toUpperCase() + category.slice(1)}</div>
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

    const timelineHtml = f.timeline.map(t => `
        <div class="timeline-item">
            <span class="timeline-date">${t.time.slice(0,10)}</span>
            <span class="timeline-event"><span class="timeline-kind">${t.kind}</span>${t.event}</span>
        </div>
    `).join("");

    const driftHtml = f.drift ? `
        <div class="drift-box">
            <div style="color:var(--text-mute); margin-bottom:6px; font-size:11px; text-transform:uppercase;">Scan #1</div>
            <div>${f.drift_data.before}</div>
            <div style="color:var(--text-mute); margin-top:14px; margin-bottom:6px; font-size:11px; text-transform:uppercase;">Scan #2</div>
            <div style="color:var(--crit)">${f.drift_data.after}</div>
        </div>
    ` : `<p style="color:var(--text-mute);">No drift between scan passes.</p>`;

    const isEligible = f.status === "LIVE INFRA" || f.status === "DRIFT DETECTED";
    const actionHtml = isEligible
        ? `<button onclick="openTakedown('${f.domain}')">Generate Takedown Report</button>`
        : `<div style="font-family:var(--font-data); font-size:13px; color:var(--text-mute); padding:16px; border:1px dashed var(--border); text-align:center; border-radius:2px;">No active hosting observed. Takedown not applicable.</div>`;

    drawer.innerHTML = `
        <div class="dossier-header">
            <div class="dossier-domain">${highlightConfusables(f.domain)}</div>
            <div class="dossier-meta">
                <span>${f.punycode}</span>
                <span>·</span>
                <span>${f.status}</span>
                <span>·</span>
                <span>${f.registrable}</span>
            </div>
            <div class="dossier-score">${f.score}<span style="font-size:16px; color:var(--text-mute)"> / 100</span></div>
            <div style="font-family:var(--font-data); font-size:13px; color:var(--accent); margin-top:6px;">
                Name Similarity ${f.similarity_pct}% · ${f.mutation_type}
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
                <div class="section-title">Business Impact</div>
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Harm Category</span><span>${currentData.impact.harm_category}</span></div>
                        <div class="data-row"><span class="data-label">Triage Hours Saved</span><span>${currentData.impact.triage_hours} hrs</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Fraud Exposure (Modeled)</span><span>${currentData.impact.exposure_low} - ${currentData.impact.exposure_high}</span></div>
                        <div class="data-row"><span class="data-label">Defensive Cost</span><span>${currentData.impact.defensive_cost}</span></div>
                    </div>
                </div>
                <div class="section-title">Historical Timeline</div>
                <div class="timeline">${timelineHtml}</div>
            </div>

            <div id="tab-dns" class="tab-pane">
                <div class="section-title">DNS & Mail Posture</div>
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">A Records</span><span>${f.dns.a.join(", ") || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">AAAA Records</span><span>${f.dns.aaaa.join(", ") || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">MX Records</span><span>${f.dns.mx.join(", ") || "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">NS Records</span><span>${f.dns.ns.join(", ") || "N/A"}</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">SPF</span><span>${f.dns.spf ? "✅ Present" : "❌ Missing"}</span></div>
                        <div class="data-row"><span class="data-label">DMARC</span><span>${f.dns.dmarc ? "✅ Present" : "❌ Missing"}</span></div>
                        <div class="data-row"><span class="data-label">Registrar</span><span>${f.rdap.registrar}</span></div>
                        <div class="data-row"><span class="data-label">Created</span><span>${f.rdap.created_days_ago !== null ? f.rdap.created_days_ago + " days ago" : "N/A"}</span></div>
                    </div>
                </div>
                <div class="section-title">TLS / SSL Certificate</div>
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Issuer</span><span>${f.tls.issuer}</span></div>
                        <div class="data-row"><span class="data-label">Subject CN</span><span>${f.tls.subject}</span></div>
                        <div class="data-row"><span class="data-label">Fingerprint (SHA-256)</span><span>${f.tls.fingerprint}</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Not Before</span><span>${f.tls.not_before !== "N/A" ? f.tls.not_before.slice(0,10) : "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">Not After</span><span>${f.tls.not_after !== "N/A" ? f.tls.not_after.slice(0,10) : "N/A"}</span></div>
                        <div class="data-row"><span class="data-label">SANs</span><span>${f.tls.sans.join(", ") || "N/A"}</span></div>
                    </div>
                </div>
            </div>

            <div id="tab-network" class="tab-pane">
                <div class="section-title">IP & ASN Ownership</div>
                <div class="data-grid">
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">ASN</span><span>${f.dns.asn}</span></div>
                        <div class="data-row"><span class="data-label">ASN Org</span><span>${f.dns.asn_org}</span></div>
                        <div class="data-row"><span class="data-label">Country</span><span>${f.dns.country}</span></div>
                        <div class="data-row"><span class="data-label">Role</span><span>${f.dns.infra_role}</span></div>
                    </div>
                    <div class="data-block">
                        <div class="data-row"><span class="data-label">Netblock</span><span>${f.dns.netblock}</span></div>
                        <div class="data-row"><span class="data-label">rDNS / PTR</span><span>${f.dns.rdns}</span></div>
                        <div class="data-row"><span class="data-label">Abuse Contact</span><span>${f.dns.abuse_contact}</span></div>
                        <div class="data-row"><span class="data-label">Registrable (eTLD+1)</span><span>${f.registrable}</span></div>
                    </div>
                </div>
            </div>

            <div id="tab-dna" class="tab-pane">
                ${f.dna ? `
                <div class="section-title">Brand DNA Match</div>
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
                <div style="font-family:var(--font-data); font-size:12px; color:var(--text-dim); margin-top:12px; padding:12px; background:var(--bg); border:1px solid var(--border); border-radius:2px;">
                    Matched phrases: ${f.dna.matched_phrases.join(", ")}
                </div>
                <div class="section-title">Identity Drift</div>
                ${driftHtml}
                ` : `<p style="color:var(--text-mute);">Not observed — domain is inactive.</p>`}
            </div>

            <div id="tab-osint" class="tab-pane">
                <div class="section-title">News & Advisories</div>
                ${newsHtml}
                
                <div class="section-title">External OSINT Sources</div>
                <div class="osint-grid">
                    ${osintLinksHtml}
                </div>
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
    grid.innerHTML = "";
    const drift = currentData.findings.filter(f => f.drift);
    const precrime = currentData.findings.filter(f => f.precrime && !f.drift);
    const timelineCandidates = currentData.findings.filter(f => f.timeline && f.timeline.length > 0 && !f.drift).slice(0, 6);
    
    if (drift.length === 0 && precrime.length === 0 && timelineCandidates.length === 0) {
        grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1">No history or PreCrime data available in this scan.</div>`;
        return;
    }

    if (drift.length > 0) {
        drift.forEach(f => {
            const card = document.createElement("div");
            card.className = "matrix-card";
            card.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
                    <div class="f-domain" style="font-size:15px;">${highlightConfusables(f.domain)}</div>
                    <span class="badge drift">DRIFT DETECTED</span>
                </div>
                <div style="font-family:var(--font-data); font-size:12px; color:var(--text-mute); margin-bottom:12px;">Score: ${f.score}</div>
                <div style="font-size:13px; border-left:2px solid var(--crit); padding-left:10px;">Before: ${f.drift_data.before}<br>After: <strong style="color:var(--crit)">${f.drift_data.after}</strong></div>
            `;
            grid.appendChild(card);
        });
    }

    if (precrime.length > 0) {
        precrime.slice(0, 6).forEach(f => {
            const card = document.createElement("div");
            card.className = "matrix-card";
            card.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
                    <div class="f-domain" style="font-size:15px;">${highlightConfusables(f.domain)}</div>
                    <span class="badge" style="color:var(--watch); border-color:var(--watch);">PRECRIME</span>
                </div>
                <div style="font-family:var(--font-data); font-size:12px; color:var(--text-mute); margin-bottom:12px;">Score: ${f.score} · Early Risk: ${f.precrime}/100</div>
                <div style="font-size:13px; border-left:2px solid var(--watch); padding-left:10px;">Phishing status: <strong>Not confirmed</strong>. Monitor for weaponization.</div>
            `;
            grid.appendChild(card);
        });
    }

    if (drift.length === 0 && precrime.length === 0 && timelineCandidates.length > 0) {
        timelineCandidates.forEach(f => {
            const events = f.timeline.slice(0, 3).map(t => `<div style="display:flex; gap:12px; font-family:var(--font-data); font-size:11px; padding:4px 0;"><span style="color:var(--text-mute); width:80px;">${t.time.slice(0,10)}</span><span>${t.event}</span></div>`).join("");
            const card = document.createElement("div");
            card.className = "matrix-card";
            card.innerHTML = `
                <div class="f-domain" style="font-size:15px; margin-bottom:8px;">${highlightConfusables(f.domain)}</div>
                <div style="font-family:var(--font-data); font-size:12px; color:var(--text-mute); margin-bottom:12px;">Baseline events (Scan #1)</div>
                ${events}
            `;
            grid.appendChild(card);
        });
    }
}

function switchMapTab(tab) {
    activeMapTab = tab;
    document.querySelectorAll(".map-tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".map-pane").forEach(t => t.classList.remove("active"));
    document.querySelector(`[data-map="${tab}"]`).classList.add("active");
    document.getElementById(`map-${tab}`).classList.add("active");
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
    pinsGroup.innerHTML = "";
    
    const legend = document.getElementById("geo-legend");
    legend.innerHTML = `
        <div class="legend-item"><div class="legend-dot" style="background:var(--crit)"></div>Critical threat cluster</div>
        <div class="legend-item"><div class="legend-dot" style="background:var(--watch)"></div>Watch/High</div>
        <div class="legend-item"><div class="legend-dot" style="background:var(--low)"></div>Low/Baseline</div>
        <div class="legend-item" style="margin-left:auto;">${currentData.geo.length} countries · ${currentData.geo.reduce((s,g)=>s+g.count,0)} domains</div>
    `;
    
    const W = 1000, H = 500;
    currentData.geo.forEach(g => {
        const x = g.coords[0] * W;
        const y = g.coords[1] * H;
        const r = Math.max(6, Math.min(28, 6 + g.count * 1.5));
        const color = g.threats > 0 ? (g.threats > 3 ? "pin-crit" : "pin-watch") : "pin-low";
        
        const gEl = document.createElementNS("http://www.w3.org/2000/svg", "g");
        gEl.setAttribute("class", "pin");
        gEl.innerHTML = `
            <circle cx="${x}" cy="${y}" r="${r}" class="${color}" opacity="0.85"/>
            <text x="${x}" y="${y - r - 6}" text-anchor="middle" class="pin-label">${g.code} · ${g.count}</text>
            <title>${g.name} · ${g.count} domains · ${g.threats} threats · ${g.asns.join(", ")}</title>
        `;
        gEl.onclick = () => {
            alert(`${g.name} (${g.code})\n${g.count} domains\n${g.threats} active threats\nASNs: ${g.asns.join(", ")}\n\nDomains:\n${g.domains.join("\n")}`);
        };
        pinsGroup.appendChild(gEl);
    });
}

function renderClusters() {
    const container = document.getElementById("clusters-container");
    if (!currentData || !currentData.clusters || currentData.clusters.length === 0) {
        container.innerHTML = `<div class="empty-state" style="grid-column:1/-1">No shared infrastructure detected.</div>`;
        return;
    }
    container.innerHTML = "";
    currentData.clusters.forEach(c => {
        const card = document.createElement("div");
        card.className = "cluster-card";
        const members = c.members.map(m => `
            <div class="cluster-member">
                <span>${highlightConfusables(m.domain)}</span>
                <span style="color:${m.tier === "CRITICAL" ? "var(--crit)" : m.tier === "HIGH" ? "var(--high)" : "var(--text-mute)"}">${m.score}</span>
            </div>
        `).join("");
        card.innerHTML = `
            <div class="cluster-header">
                <div>
                    <div class="cluster-ip">${c.ip}</div>
                    <div class="cluster-meta">${c.asn} · ${c.org}</div>
                    <div class="cluster-meta">${c.country} · ${c.role}</div>
                </div>
                <div class="cluster-conf">${c.confidence}%<br>confidence</div>
            </div>
            <div style="font-family:var(--font-data); font-size:11px; color:var(--text-mute); text-transform:uppercase; margin-bottom:8px;">${c.members.length} domains · ${c.threats} threats</div>
            ${members}
            <div class="cluster-caveat">⚠ ${c.caveat}</div>
        `;
        container.appendChild(card);
    });
}

function renderIPMatrix() {
    const tbody = document.querySelector("#ip-table tbody");
    if (!currentData || !currentData.clusters || currentData.clusters.length === 0) {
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

async function openTakedown(domain) {
    selectedDomain = domain;
    await refreshTakedown();
    document.getElementById("takedown-modal").classList.remove("hidden");
}

async function refreshTakedown() {
    if (!selectedDomain) return;
    const channel = document.getElementById("takedown-channel").value;
    const res = await fetch(`/api/takedown/${selectedDomain}?channel=${encodeURIComponent(channel)}`);
    const data = await res.json();
    if (data.error) return alert(data.error);
    currentReport = data.report;
    document.getElementById("modal-report-text").textContent = data.report;
}

function closeModal() { document.getElementById("takedown-modal").classList.add("hidden"); }
function copyReport() { navigator.clipboard.writeText(currentReport).then(() => alert("Report copied!")); }
function downloadReport() {
    const blob = new Blob([currentReport], {type: "text/plain"});
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
    a.download = `proteus_takedown_${selectedDomain || "report"}.txt`; a.click();
}