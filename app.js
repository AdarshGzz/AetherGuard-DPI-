// Active Security Rules List
let rules = [
    { type: 'app', value: 'YouTube' },
    { type: 'app', value: 'Facebook' },
    { type: 'domain', value: 'tiktok.com' },
    { type: 'ip', value: '192.168.1.50' }
];

// Currently loaded pcap statistics
let currentStats = null;

document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initRules();
    initUpload();
    initDownload();
    renderRules();
});

// 1. Navigation Controller
function initNavigation() {
    const navButtons = document.querySelectorAll('.nav-btn');
    const panels = document.querySelectorAll('.view-panel');
    
    navButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            navButtons.forEach(b => b.classList.remove('active'));
            panels.forEach(p => p.classList.remove('active'));
            
            btn.classList.add('active');
            const targetId = btn.dataset.target;
            document.getElementById(targetId).classList.add('active');
            
            // Update Page Titles
            const titleMap = {
                'dashboard-view': ['System Dashboard', 'Monitor deep packet inspection statistics and analytics.'],
                'rules-view': ['Filtering Rules Console', 'Deploy rules to block specific IPs, domains, or applications.'],
                'flows-view': ['Connection Tracker Table', 'Search and inspect raw network flows parsed by the engine.']
            };
            
            document.getElementById('current-view-title').innerText = titleMap[targetId][0];
            document.getElementById('current-view-desc').innerText = titleMap[targetId][1];
        });
    });
}

// 2. Rules Manager
function initRules() {
    const form = document.getElementById('rule-form');
    form.addEventListener('submit', (e) => {
        e.preventDefault();
        const type = document.getElementById('rule-type').value;
        const value = document.getElementById('rule-value').value.trim();
        
        if (value) {
            // Check if rule already exists
            const exists = rules.some(r => r.type === type && r.value.toLowerCase() === value.toLowerCase());
            if (!exists) {
                rules.push({ type, value });
                renderRules();
                // If a PCAP is already analyzed, we submit rules and ask server to re-evaluate (upload logic)
                if (currentStats) {
                    processPcap(currentPcapBytes);
                }
            }
            form.reset();
        }
    });
}

function deleteRule(index) {
    rules.splice(index, 1);
    renderRules();
    if (currentStats) {
        processPcap(currentPcapBytes);
    }
}

function renderRules() {
    const container = document.getElementById('active-rules-list');
    container.innerHTML = '';
    
    if (rules.length === 0) {
        container.innerHTML = '<p class="placeholder-text">No filtering rules configured.</p>';
        return;
    }
    
    rules.forEach((rule, idx) => {
        const item = document.createElement('div');
        item.className = 'rule-item';
        
        let label = 'IP';
        if (rule.type === 'domain') label = 'DNS/SNI';
        if (rule.type === 'app') label = 'APP';
        
        item.innerHTML = `
            <div class="rule-item-details">
                <span class="badge badge-${rule.type}">${label}</span>
                <span class="value">${escapeHtml(rule.value)}</span>
            </div>
            <button class="delete-rule-btn" onclick="deleteRule(${idx})">🗑️</button>
        `;
        container.appendChild(item);
    });
}

// 3. Upload & Processing Engine
let currentPcapBytes = null;

function initUpload() {
    const fileInput = document.getElementById('pcap-upload');
    fileInput.addEventListener('change', (e) => {
        const file = e.target.files[0];
        if (file) {
            const reader = new FileReader();
            showLoader(true);
            
            reader.onload = function(evt) {
                currentPcapBytes = evt.target.result;
                processPcap(currentPcapBytes);
            };
            
            reader.readAsArrayBuffer(file);
        }
    });
}

function processPcap(arrayBuffer) {
    showLoader(true);
    
    // We send rules and pcap to API
    // Since we want zero-dependencies, we send rules in a custom header
    // and raw binary in request body.
    fetch('/api/process', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/octet-stream',
            'X-AetherGuard-Rules': JSON.stringify(rules)
        },
        body: arrayBuffer
    })
    .then(response => {
        if (!response.ok) throw new Error('API processing error');
        return response.json();
    })
    .then(data => {
        currentStats = data;
        renderDashboard(data);
        renderFlows(data);
        document.getElementById('btn-download').removeAttribute('disabled');
        showLoader(false);
    })
    .catch(err => {
        console.error(err);
        showLoader(false);
        alert('Failed to inspect PCAP file. Ensure it is a valid format.');
    });
}

// 4. Download Result
function initDownload() {
    const btn = document.getElementById('btn-download');
    btn.addEventListener('click', () => {
        if (!currentStats) return;
        
        // Trigger file download from `/api/download`
        window.location.href = '/api/download';
    });
}

// 5. Visualizer Renderers
function renderDashboard(data) {
    // Stat Cards
    document.getElementById('val-total-packets').innerText = data.stats.packets_total.toLocaleString();
    document.getElementById('val-forwarded-packets').innerText = data.stats.packets_forwarded.toLocaleString();
    document.getElementById('val-blocked-packets').innerText = data.stats.packets_dropped.toLocaleString();
    document.getElementById('val-active-flows').innerText = data.flows.length.toLocaleString();
    
    const forwardPct = data.stats.packets_total > 0 ? (data.stats.packets_forwarded / data.stats.packets_total * 100).toFixed(1) : 0;
    const dropPct = data.stats.packets_total > 0 ? (data.stats.packets_dropped / data.stats.packets_total * 100).toFixed(1) : 0;
    
    document.getElementById('val-forwarded-pct').innerText = `${forwardPct}% of traffic`;
    document.getElementById('val-blocked-pct').innerText = `${dropPct}% drop rate`;
    
    // Protocol Chart Ratios
    const chart = document.getElementById('proto-chart');
    chart.innerHTML = '';
    
    const protos = ['HTTPS', 'HTTP', 'DNS', 'TCP', 'UDP', 'OTHER'];
    const total = data.stats.packets_total || 1;
    
    protos.forEach(proto => {
        const count = data.protocols[proto] || 0;
        if (count > 0) {
            const pct = (count / total * 100).toFixed(1);
            const row = document.createElement('div');
            row.className = 'chart-row';
            row.innerHTML = `
                <span class="chart-label">${proto}</span>
                <div class="chart-track">
                    <div class="chart-fill" style="width: ${pct}%"></div>
                </div>
                <span class="chart-pct">${pct}%</span>
            `;
            chart.appendChild(row);
        }
    });
    
    if (chart.innerHTML === '') {
        chart.innerHTML = '<p class="placeholder-text">No traffic matched standard protocols.</p>';
    }
    
    // Top Apps List
    const appContainer = document.getElementById('app-list-container');
    appContainer.innerHTML = '';
    
    const sortedApps = Object.entries(data.apps).sort((a, b) => b[1] - a[1]);
    if (sortedApps.length === 0) {
        appContainer.innerHTML = '<p class="placeholder-text">No application signatures matched.</p>';
    } else {
        sortedApps.forEach(([app, count]) => {
            const item = document.createElement('div');
            item.className = 'app-item';
            item.innerHTML = `
                <span class="app-name">${escapeHtml(app)}</span>
                <span class="app-count">${count.toLocaleString()} pkts</span>
            `;
            appContainer.appendChild(item);
        });
    }
    
    // Blocked logs
    const logsContainer = document.getElementById('blocked-logs');
    logsContainer.innerHTML = '';
    
    const blockedFlows = data.flows.filter(f => f.blocked);
    if (blockedFlows.length === 0) {
        logsContainer.innerHTML = '<p class="placeholder-text">No packets blocked. System secure.</p>';
    } else {
        // Show top 5 blocked flows
        blockedFlows.slice(0, 8).forEach(flow => {
            const item = document.createElement('div');
            item.className = 'blocked-log-item';
            item.innerHTML = `
                <span class="details">${escapeHtml(flow.src)} ➔ ${escapeHtml(flow.dst)} (${escapeHtml(flow.protocol)})</span>
                <span class="app-badge">${escapeHtml(flow.app !== 'UNKNOWN' ? flow.app : (flow.domain || 'Rule Block'))}</span>
            `;
            logsContainer.appendChild(item);
        });
    }
}

// 6. Flows Table Renderer
function renderFlows(data) {
    const tbody = document.getElementById('flow-table-body');
    tbody.innerHTML = '';
    
    if (!data.flows || data.flows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="placeholder-cell">No active connection flows tracked.</td></tr>';
        return;
    }
    
    // Bind search and filter events
    const searchInput = document.getElementById('flow-search');
    const filterSelect = document.getElementById('flow-filter');
    
    const filterFlows = () => {
        const query = searchInput.value.toLowerCase().trim();
        const actionFilter = filterSelect.value;
        
        tbody.innerHTML = '';
        let matchCount = 0;
        
        data.flows.forEach(flow => {
            // Apply Search filter
            const matchesSearch = flow.src.toLowerCase().includes(query) ||
                                  flow.dst.toLowerCase().includes(query) ||
                                  flow.protocol.toLowerCase().includes(query) ||
                                  flow.domain.toLowerCase().includes(query) ||
                                  flow.app.toLowerCase().includes(query);
                                  
            // Apply Actions drop-down filter
            let matchesAction = true;
            if (actionFilter === 'blocked') matchesAction = flow.blocked;
            if (actionFilter === 'allowed') matchesAction = !flow.blocked;
            
            if (matchesSearch && matchesAction) {
                matchCount++;
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td class="ip-col">${escapeHtml(flow.src)}</td>
                    <td class="ip-col">${escapeHtml(flow.dst)}</td>
                    <td><span class="proto-badge">${escapeHtml(flow.protocol)}</span></td>
                    <td class="domain-col">${escapeHtml(flow.domain || '-')}</td>
                    <td><strong>${escapeHtml(flow.app)}</strong></td>
                    <td class="vol-col">${flow.packets} pkts / ${formatBytes(flow.bytes)}</td>
                    <td class="${flow.blocked ? 'action-blocked' : 'action-allowed'}">
                        ${flow.blocked ? '❌ BLOCKED' : '🟢 ALLOWED'}
                    </td>
                `;
                tbody.appendChild(tr);
            }
        });
        
        if (matchCount === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="placeholder-cell">No matching connection flows found.</td></tr>';
        }
    };
    
    searchInput.oninput = filterFlows;
    filterSelect.onchange = filterFlows;
    
    // First render
    filterFlows();
}

// 7. Helpers
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;')
              .replace(/</g, '&lt;')
              .replace(/>/g, '&gt;')
              .replace(/"/g, '&quot;')
              .replace(/'/g, '&#039;');
}

function showLoader(visible) {
    const loader = document.getElementById('loader');
    if (visible) {
        loader.classList.add('active');
    } else {
        loader.classList.remove('active');
    }
}
