let currentData = null;

document.addEventListener("DOMContentLoaded", () => {
    // Nav switching
    document.getElementById("nav-scanner").onclick = (e) => switchView(e, "scanner");
    document.getElementById("nav-findings").onclick = (e) => switchView(e, "findings");
    
    // Scan action
    document.getElementById("scan-btn").onclick = runScan;
});

function switchView(e, view) {
    e.preventDefault();
    document.querySelectorAll(".nav-links a").forEach(a => a.classList.remove("active"));
    e.target.classList.add("active");
    
    document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
    document.getElementById(`view-${view}`).classList.add("active");
    
    if (view === "findings" && currentData) {
        renderFindingsView();
    }
}

async function runScan() {
    const brand = document.getElementById("brand-input").value;
    const btn = document.getElementById("scan-btn");
    const progress = document.getElementById("scan-progress");
    const results = document.getElementById("scanner-results");
    
    btn.disabled = true;
    btn.textContent = "Scanning...";
    progress.classList.remove("hidden");
    results.innerHTML = "";
    
    // Fake progress ticker for UX
    let ticks = 0;
    const interval = setInterval(() => {
        ticks++;
        progress.textContent = `[RUNNING] Generating permutations... (${ticks * 127} generated)`;
    }, 150);

    try {
        const res = await fetch("/api/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ brand })
        });
        const data = await res.json();
        currentData = data;
        
        clearInterval(interval);
        progress.textContent = `[DONE] ${data.generated} candidates generated. ${data.total_findings} scored.`;
        
        // Render top findings in scanner view
        data.findings.slice(0, 20).forEach(f => {
            results.appendChild(createFindingRow(f));
        });
        
    } catch (err) {
        clearInterval(interval);
        progress.textContent = "[ERROR] Failed to run scan.";
    } finally {
        btn.disabled = false;
        btn.textContent = "Run Scan";
    }
}

function createFindingRow(f) {
    const wrapper = document.createElement("div");
    
    const row = document.createElement("div");
    row.className = `finding-row tier-${f.tier}`;
    row.innerHTML = `
        <span class="domain">${f.domain}</span>
        <span class="score">${f.score}</span>
    `;
    
    const ledger = document.createElement("div");
    ledger.className = "ledger";
    
    let signalsHtml = f.signals.map(s => `
        <div class="ledger-item">
            <span class="ledger-label">${s.label} ${s.evidence ? `(${s.evidence})` : ''}</span>
            <span class="ledger-pts">+${s.points}</span>
        </div>
    `).join("");
    
    ledger.innerHTML = `
        ${signalsHtml}
        <div class="ledger-total">
            <span>Total Score</span>
            <span>${f.score} / 100</span>
        </div>
    `;
    
    row.onclick = () => {
        ledger.classList.toggle("open");
    };
    
    wrapper.appendChild(row);
    wrapper.appendChild(ledger);
    return wrapper;
}

function renderFindingsView() {
    const container = document.getElementById("findings-container");
    container.innerHTML = "";
    
    if (!currentData || currentData.findings.length === 0) {
        container.innerHTML = `<p style="color: var(--text-dim)">No findings to display. Run a scan first.</p>`;
        return;
    }
    
    // Group by tier
    const grouped = { CRITICAL: [], HIGH: [], WATCH: [], LOW: [] };
    currentData.findings.forEach(f => grouped[f.tier].push(f));
    
    Object.keys(grouped).forEach(tier => {
        if (grouped[tier].length === 0) return;
        
        const groupEl = document.createElement("div");
        groupEl.className = "tier-group";
        
        const header = document.createElement("h2");
        header.className = "tier-header";
        header.innerHTML = `${tier} <span class="tier-count">(${grouped[tier].length})</span>`;
        
        groupEl.appendChild(header);
        
        grouped[tier].forEach(f => {
            groupEl.appendChild(createFindingRow(f));
        });
        
        container.appendChild(groupEl);
    });
}

function exportData(format) {
    if (!currentData) return;
    
    // In a real app, you'd fetch the CSV from the backend. 
    // For this demo, we just download the JSON we already have.
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(currentData, null, 2));
    const downloadAnchorNode = document.createElement('a');
    downloadAnchorNode.setAttribute("href", dataStr);
    downloadAnchorNode.setAttribute("download", `findings_${currentData.brand}.json`);
    document.body.appendChild(downloadAnchorNode);
    downloadAnchorNode.click();
    downloadAnchorNode.remove();
}