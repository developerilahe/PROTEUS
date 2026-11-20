let currentData = null;

document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".nav-links a").forEach(a => {
        a.onclick = (e) => {
            e.preventDefault();
            document.querySelectorAll(".nav-links a").forEach(x => x.classList.remove("active"));
            document.querySelectorAll(".view").forEach(x => x.classList.remove("active"));
            e.target.classList.add("active");
            document.getElementById(e.target.dataset.view).classList.add("active");
            
            if (e.target.dataset.view === "view-constellation") drawGraph();
            if (e.target.dataset.view === "view-summary") renderSummary();
        };
    });
    document.getElementById("scan-btn").onclick = runScan;
});

async function runScan() {
    const brand = document.getElementById("brand-input").value;
    const scanPass = parseInt(document.getElementById("scan-pass").value);
    const btn = document.getElementById("scan-btn");
    
    btn.textContent = "Scanning..."; btn.disabled = true;
    
    try {
        const res = await fetch("/api/scan", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ brand, scan_pass: scanPass })
        });
        currentData = await res.json();
        renderMetrics();
        renderList();
        renderDriftMatrix();
        // Auto-select first finding
        if (currentData.findings.length > 0) {
            document.querySelectorAll(".finding-row")[0].click();
        }
    } catch (err) {
        console.error(err); alert("Scan failed.");
    } finally {
        btn.textContent = "Execute"; btn.disabled = false;
    }
}

function highlightConfusables(domain) {
    return domain.replace(/[^\x00-\x7F]/g, match => `<span class="confusable">${match}</span>`);
}

function renderMetrics() {
    const t = currentData.tiers;
    document.getElementById("top-metrics").innerHTML = `
        <div class="metric-item"><span>CRIT:</span>${t.CRITICAL}</div>
        <div class="metric-item"><span>HIGH:</span>${t.HIGH}</div>
        <div class="metric-item"><span>WATCH:</span>${t.WATCH}</div>
    `;
}

function renderList() {
    const list = document.getElementById("findings-list");
    list.innerHTML = "";
    currentData.findings.forEach(f => {
        const el = document.createElement("div");
        el.className = `finding-row tier-${f.tier}`;
        let tags = `<span class="badge">${f.tier}</span>`;
        if (f.drift) tags += `<span class="badge drift">DRIFT DETECTED</span>`;
        
        el.innerHTML = `
            <div class="f-row-left">
                <span class="f-domain">${highlightConfusables(f.domain)}</span>
                <div class="f-tags">${tags}</div>
            </div>
            <span class="f-score">${f.score}</span>
        `;
        el.onclick = () => {
            document.querySelectorAll(".finding-row").forEach(r => r.classList.remove("active"));
            el.classList.add("active");
            renderDrawer(f);
        };
        list.appendChild(el);
    });
}

function renderDrawer(f) {
    const drawer = document.getElementById("investigation-drawer");
    const signalsHtml = f.signals.map(s => `
        <div class="signal-item">
            <span style="color:var(--text-dim)">${s.label}</span>
            <span style="color:var(--accent); font-family:var(--font-data)">+${s.points}</span>
        </div>
    `).join("");

    let dnaHtml = f.dna ? `
        <div class="dna-card">
            <div class="dna-row"><span>Impersonation Similarity</span><strong>${f.dna.similarity_pct}%</strong></div>
            <div class="dna-row"><span>Logo / Visual Match</span><span>✅ CONFIRMED</span></div>
            <div class="dna-row"><span>Login Form Detected</span><span>✅ CONFIRMED</span></div>
            <div class="dna-row" style="margin-top:8px; font-size:11px; color:var(--text-dim)">Matched phrases: ${f.dna.matched_phrases.join(", ")}</div>
        </div>
    ` : "";

    let driftHtml = f.drift ? `
        <div class="drift-box">
            <div style="color:var(--text-mute); margin-bottom:4px">BEFORE (Scan #1)</div>
            <div>${f.drift_data.before}</div>
            <div style="color:var(--text-mute); margin-top:8px; margin-bottom:4px">AFTER (Scan #2)</div>
            <div style="color:var(--crit)">${f.drift_data.after}</div>
        </div>
    ` : "";

    drawer.innerHTML = `
        <div class="drawer-content">
            <div class="drawer-header">
                <div class="drawer-domain">${highlightConfusables(f.domain)}</div>
                <div style="font-family:var(--font-data); font-size:12px; color:var(--text-dim)">${f.punycode}</div>
                <div style="margin-top:12px; font-family:var(--font-data); font-size:24px; color:var(--accent)">${f.score} / 100</div>
            </div>
            
            <div><div class="section-title">Intelligence Signals</div>${signalsHtml}</div>
            ${f.dna ? `<div><div class="section-title">Brand DNA Match</div>${dnaHtml}</div>` : ''}
            ${f.drift ? `<div><div class="section-title">Identity Drift</div>${driftHtml}</div>` : ''}
            
            <div class="actions">
                <button onclick="generateTakedown('${f.domain}')">Generate Formal Takedown Report</button>
            </div>
        </div>
    `;
}

function renderSummary() {
    if (!currentData) return;
    const t = currentData.tiers;
    const container = document.getElementById("summary-container");
    
    container.innerHTML = `
        <div class="summary-card">
            <h2>Risk Breakdown</h2>
            <div class="kpi-row"><span>Total Generated Vectors</span><span>${currentData.generated}</span></div>
            <div class="kpi-row"><span>Critical (Active Threats)</span><span style="color:var(--crit)">${t.CRITICAL}</span></div>
            <div class="kpi-row"><span>High Risk (Mail-Ready)</span><span style="color:var(--high)">${t.HIGH}</span></div>
            <div class="kpi-row"><span>Watchlist (Monitor)</span><span style="color:var(--watch)">${t.WATCH}</span></div>
            <div class="kpi-row"><span>Low Risk</span><span>${t.LOW}</span></div>
        </div>
        <div class="summary-card">
            <h2>Analyst Recommendations</h2>
            <ul class="recommend-list">
                <li><strong>Immediate Action:</strong> Issue takedown requests for all CRITICAL domains using the generated templates.</li>
                <li><strong>Perimeter Defense:</strong> Add HIGH and WATCH domains to DNS blocklists and secure web gateways.</li>
                <li><strong>Proactive Monitoring:</strong> Enable PreCrime alerts for staging domains identified in the Drift matrix.</li>
                <li><strong>Executive Note:</strong> The brand is currently facing <strong>${t.CRITICAL + t.HIGH} active or weaponized threats</strong>.</li>
            </ul>
        </div>
    `;
}

function renderDriftMatrix() {
    const grid = document.getElementById("drift-matrix");
    grid.innerHTML = "";
    
    const driftFindings = currentData.findings.filter(f => f.drift || f.precrime);
    if (driftFindings.length === 0) {
        grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1">No Drift or PreCrime domains detected.</div>`;
        return;
    }

    driftFindings.forEach(f => {
        const card = document.createElement("div");
        card.className = "matrix-card";
        let badge = f.drift ? `<span class="badge drift">IDENTITY DRIFT</span>` : `<span class="badge" style="color:var(--accent); border-color:var(--accent)">PRECRIME</span>`;
        
        card.innerHTML = `
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
                <div class="f-domain" style="font-size:16px;">${highlightConfusables(f.domain)}</div>
                ${badge}
            </div>
            <div style="font-family:var(--font-data); font-size:12px; color:var(--text-dim); margin-bottom:12px;">Score: ${f.score}</div>
            ${f.drift ? `<div style="font-size:13px; border-left:2px solid var(--crit); padding-left:8px;">Changed to <em>${f.drift_data.after}</em></div>` : ""}
            ${f.precrime ? `<div style="font-size:13px; border-left:2px solid var(--accent); padding-left:8px;">Early Risk: ${f.precrime}/100</div>` : ""}
        `;
        grid.appendChild(card);
    });
}

function drawGraph() {
    const container = document.getElementById("svg-container");
    container.innerHTML = "";
    if (!currentData || !currentData.graph) return;

    const width = container.clientWidth;
    const height = container.clientHeight;
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    
    const nodes = currentData.graph.nodes;
    const links = currentData.graph.links;
    
    // Radial Layout
    const clusters = nodes.filter(n => n.type === "cluster");
    const cX = width / 2; const cY = height / 2;
    const radius = Math.min(width, height) / 3;
    
    const pos = {};
    clusters.forEach((c, i) => {
        const angle = (i / clusters.length) * Math.PI * 2;
        pos[c.id] = { x: cX + Math.cos(angle) * radius, y: cY + Math.sin(angle) * radius };
    });
    
    links.forEach((l, i) => {
        const angle = (i / links.length) * Math.PI * 2;
        pos[l.target] = { x: pos[l.source].x + Math.cos(angle) * 80, y: pos[l.source].y + Math.sin(angle) * 80 };
    });

    links.forEach(l => {
        const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
        line.setAttribute("x1", pos[l.source].x); line.setAttribute("y1", pos[l.source].y);
        line.setAttribute("x2", pos[l.target].x); line.setAttribute("y2", pos[l.target].y);
        line.setAttribute("class", "link");
        svg.appendChild(line);
    });

    nodes.forEach(n => {
        const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
        const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        circle.setAttribute("cx", pos[n.id].x); circle.setAttribute("cy", pos[n.id].y);
        circle.setAttribute("r", n.size);
        circle.setAttribute("class", n.type === "cluster" ? "node-cluster" : "node-domain");
        
        const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
        text.setAttribute("x", pos[n.id].x + n.size + 4); text.setAttribute("y", pos[n.id].y + 4);
        text.setAttribute("class", "node-text");
        text.textContent = n.label;
        
        g.appendChild(circle); g.appendChild(text);
        svg.appendChild(g);
    });

    container.appendChild(svg);
}

async function generateTakedown(domain) {
    const res = await fetch(`/api/takedown/${domain}`);
    const data = await res.json();
    if (data.error) return alert(data.error);
    
    const blob = new Blob([data.report], {type: "text/plain"});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `takedown_${domain}.txt`;
    a.click();
}