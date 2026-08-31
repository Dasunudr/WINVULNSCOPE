// ui/web/static/js/app.js

document.addEventListener("DOMContentLoaded", () => {
    // ==========================================
    // GLOBAL STATE MANAGEMENT
    // ==========================================
    let currentScanData = null;
    
    // 1. Dashboard & Scanner State
    let activeVulnFilter = "all";
    let activeVulnSort = "score-desc";

    // 2. Security Baseline State
    let baselineData = null;
    let activeBaselineFilter = "all";
    let activeBaselineSort = "status-fail-first";
    let baselineSearchQuery = "";

    // 3. Network & Ports State
    let networkPortsList = [];
    let activePortFilter = "all";
    let activePortSort = "risk-desc";
    let portSearchQuery = "";

    // 4. History State
    let scanHistoryList = [];
    let activeHistoryFilter = "all";
    let activeHistorySort = "id-desc";
    let historySearchQuery = "";

    // 5. Inventory State
    let inventorySubTab = "software";
    let inventorySortOrder = "name-asc";
    let inventorySearchQuery = "";
    
    // Cache Navigation Elements
    const navItems = document.querySelectorAll(".nav-item");
    const viewPanels = document.querySelectorAll(".view-panel");
    const pageTitle = document.getElementById("page-title");
    const pageDesc = document.getElementById("page-desc");
    const globalModeBadge = document.getElementById("global-mode-badge");
    
    // ==========================================
    // TAB NAVIGATION SYSTEM
    // ==========================================
    navItems.forEach(item => {
        item.addEventListener("click", (e) => {
            e.preventDefault();
            const target = item.getAttribute("data-target");
            
            navItems.forEach(nav => nav.classList.remove("active"));
            item.classList.add("active");
            
            viewPanels.forEach(panel => panel.classList.remove("active"));
            const targetPanel = document.getElementById(`view-${target}`);
            if (targetPanel) {
                targetPanel.classList.add("active");
            }
            
            updateHeaderDetails(target);

            // Lazy load tab data
            if (target === "security-baseline") loadSecurityBaseline();
            if (target === "network") loadNetworkPorts();
            if (target === "mitre") loadMitreMatrix();
            if (target === "history") loadScanHistory();
        });
    });

    function updateHeaderDetails(view) {
        const titles = {
            "dashboard": ["Security Dashboard", "Overview of your system's current exposure and posture"],
            "scan": ["Vulnerability Assessment Scanner", "Initiate passive scans and analyze security alerts"],
            "security-baseline": ["CIS / NIST Security Baseline & Remediation", "Audit Windows host controls and execute safe automated hardening"],
            "network": ["Network & Port Surface Exposure", "Correlate listening sockets with local processes and attack surface risks"],
            "mitre": ["MITRE ATT&CK Framework & Attack Paths", "Tactics matrix and adversary kill chain simulation"],
            "ai-advisor": ["AI Security Advisor & Playbook Synthesizer", "Explainable root-cause insights and automated PowerShell hardening scripts"],
            "history": ["Continuous Posture Trend & History", "Track vulnerability resolution and security score drift over time"],
            "fleet": ["Distributed Fleet & Subnet Prober", "Audit multiple Windows endpoints and aggregate enterprise fleet posture"],
            "inventory": ["System Environment Profile", "Details of installed apps, applied hotfixes, and active services"],
            "settings": ["Hardening & Sentinel Settings", "Manage notifications, webhooks, background audits, and NVD feeds"]
        };
        if (titles[view]) {
            pageTitle.innerText = titles[view][0];
            pageDesc.innerText = titles[view][1];
        }
    }

    document.querySelectorAll(".trigger-scan-view").forEach(btn => {
        btn.addEventListener("click", () => {
            const scanNav = document.querySelector('.nav-item[data-target="scan"]');
            if (scanNav) scanNav.click();
        });
    });

    const btnViewInScanner = document.getElementById("btn-view-in-scanner");
    if (btnViewInScanner) {
        btnViewInScanner.addEventListener("click", () => {
            const scanNav = document.querySelector('.nav-item[data-target="scan"]');
            if (scanNav) scanNav.click();
        });
    }

    // ==========================================
    // 1. DASHBOARD & SCANNER VULNERABILITIES
    // ==========================================
    function sortVulnerabilities(vulns, sortKey) {
        const sorted = [...vulns];
        const sevOrder = { "Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0 };

        if (sortKey === "score-desc") {
            sorted.sort((a, b) => (b.cvss_score || 0) - (a.cvss_score || 0));
        } else if (sortKey === "score-asc") {
            sorted.sort((a, b) => (a.cvss_score || 0) - (b.cvss_score || 0));
        } else if (sortKey === "severity-desc") {
            sorted.sort((a, b) => {
                const wA = sevOrder[a.cvss_severity] || 0;
                const wB = sevOrder[b.cvss_severity] || 0;
                if (wB !== wA) return wB - wA;
                return (b.cvss_score || 0) - (a.cvss_score || 0);
            });
        } else if (sortKey === "cve-asc") {
            sorted.sort((a, b) => (a.cve_id || "").localeCompare(b.cve_id || ""));
        } else if (sortKey === "comp-asc") {
            sorted.sort((a, b) => (a.component || "").localeCompare(b.component || ""));
        }
        return sorted;
    }

    function getFilteredAndSortedVulnerabilities(vulns, filter, sortKey) {
        const filtered = (vulns || []).filter(v => {
            if (filter === "all") return true;
            if (filter === "Mitigated") return v.status === "Mitigated";
            return (v.cvss_severity || "").toLowerCase() === filter.toLowerCase() && v.status !== "Mitigated";
        });
        return sortVulnerabilities(filtered, sortKey);
    }

    function applySeverityFilter(filterValue) {
        activeVulnFilter = filterValue;

        // Sync Stat Cards active state
        document.querySelectorAll("#dashboard-stats-grid .stat-card").forEach(card => {
            const cardSev = card.getAttribute("data-severity");
            if (cardSev && cardSev.toLowerCase() === activeVulnFilter.toLowerCase()) {
                card.classList.add("active");
            } else {
                card.classList.remove("active");
            }
        });

        // Sync Filter Chips
        document.querySelectorAll("#dash-filter-chips .filter-chip, #scan-filter-chips .filter-chip").forEach(chip => {
            const chipFilter = chip.getAttribute("data-filter") || chip.innerText.trim();
            if (chipFilter.toLowerCase() === activeVulnFilter.toLowerCase()) {
                chip.classList.add("active");
            } else {
                chip.classList.remove("active");
            }
        });

        // Sync Badges
        const badgeLabel = activeVulnFilter === "all" ? "All Findings" : `${activeVulnFilter} Severity`;
        const dashBadge = document.getElementById("dash-filter-badge");
        if (dashBadge) dashBadge.innerText = badgeLabel;
        const scanBadge = document.getElementById("scan-filter-badge");
        if (scanBadge) scanBadge.innerText = badgeLabel;

        // Render Lists
        if (currentScanData && currentScanData.vulnerabilities) {
            renderDashboardVulnHighlights(currentScanData.vulnerabilities);
            renderFindingsList(currentScanData.vulnerabilities);
        }
    }

    // Attach listeners to Dashboard Stat Cards
    document.querySelectorAll("#dashboard-stats-grid .stat-card").forEach(card => {
        card.addEventListener("click", () => {
            const sev = card.getAttribute("data-severity");
            if (!sev) return;
            if (activeVulnFilter.toLowerCase() === sev.toLowerCase()) {
                applySeverityFilter("all");
            } else {
                applySeverityFilter(sev);
            }
        });
    });

    // Attach listeners to Dashboard & Scan Filter Chips
    document.querySelectorAll("#dash-filter-chips .filter-chip, #scan-filter-chips .filter-chip").forEach(chip => {
        chip.addEventListener("click", (e) => {
            e.preventDefault();
            const filterVal = chip.getAttribute("data-filter") || chip.innerText.trim();
            applySeverityFilter(filterVal);
        });
    });

    // Attach Sort Dropdown listeners
    const dashSortSelect = document.getElementById("dash-sort-select");
    if (dashSortSelect) {
        dashSortSelect.addEventListener("change", (e) => {
            activeVulnSort = e.target.value;
            const scanSortSelect = document.getElementById("scan-sort-select");
            if (scanSortSelect) scanSortSelect.value = activeVulnSort;
            if (currentScanData && currentScanData.vulnerabilities) {
                renderDashboardVulnHighlights(currentScanData.vulnerabilities);
                renderFindingsList(currentScanData.vulnerabilities);
            }
        });
    }

    const scanSortSelect = document.getElementById("scan-sort-select");
    if (scanSortSelect) {
        scanSortSelect.addEventListener("change", (e) => {
            activeVulnSort = e.target.value;
            if (dashSortSelect) dashSortSelect.value = activeVulnSort;
            if (currentScanData && currentScanData.vulnerabilities) {
                renderDashboardVulnHighlights(currentScanData.vulnerabilities);
                renderFindingsList(currentScanData.vulnerabilities);
            }
        });
    }

    window.filterFindings = function(sev) {
        applySeverityFilter(sev);
    };


    function calculateOverallSecurityScore(scanData) {
        if (!scanData) return null;

        // 1. CIS/NIST Baseline Compliance Score (0-100)
        let baselineScore = 100;
        if (scanData.security_audit && scanData.security_audit.posture_score !== undefined) {
            baselineScore = Math.round(scanData.security_audit.posture_score);
        }

        // 2. Active Vulnerabilities Cleanliness Score (0-100)
        const counts = (scanData.summary && scanData.summary.counts) || {};
        const criticals = counts["Critical"] || 0;
        const highs = counts["High"] || 0;
        const mediums = counts["Medium"] || 0;
        const lows = counts["Low"] || 0;

        let vulnPenalty = (criticals * 25) + (highs * 12) + (mediums * 5) + (lows * 1);
        let vulnScore = Math.max(0, 100 - vulnPenalty);

        // 3. Network Surface Safety Score (0-100)
        let networkScore = 100;
        if (networkPortsList && networkPortsList.length > 0) {
            const highRiskPorts = networkPortsList.filter(p => p.risk_level === 'High' || p.risk_level === 'Critical').length;
            const medRiskPorts = networkPortsList.filter(p => p.risk_level === 'Medium').length;
            networkScore = Math.max(0, 100 - (highRiskPorts * 20 + medRiskPorts * 5));
        }

        // Composite Health Index: 50% Baseline Policies + 40% Vulnerabilities + 10% Network
        let overallScore = Math.round((baselineScore * 0.5) + (vulnScore * 0.4) + (networkScore * 0.1));
        overallScore = Math.max(0, Math.min(100, overallScore));

        // Grade & Visual Themes
        let grade = "A+ (Excellent)";
        let color = "#10b981";
        let statusText = "Excellent Protection";

        if (overallScore >= 90) {
            grade = "A+ (Optimal)";
            color = "#10b981";
            statusText = "Excellent Protection";
        } else if (overallScore >= 80) {
            grade = "A (Good)";
            color = "#34d399";
            statusText = "Good Security Health";
        } else if (overallScore >= 70) {
            grade = "B (Moderate)";
            color = "#38bdf8";
            statusText = "Minor Risks Present";
        } else if (overallScore >= 50) {
            grade = "C (Attention Needed)";
            color = "#eab308";
            statusText = "Remediation Recommended";
        } else if (overallScore >= 30) {
            grade = "D (Poor)";
            color = "#f97316";
            statusText = "High Risk Detected";
        } else {
            grade = "F (Critical)";
            color = "#ef4444";
            statusText = "Immediate Action Required";
        }

        return {
            overallScore,
            baselineScore,
            vulnScore,
            networkScore,
            grade,
            color,
            statusText
        };
    }

    function renderDashboardStats(data) {
        const summary = data.summary || {};
        const counts = summary.counts || {};
        
        document.getElementById("stat-critical").innerText = counts["Critical"] || 0;
        document.getElementById("stat-high").innerText = counts["High"] || 0;
        document.getElementById("stat-medium").innerText = counts["Medium"] || 0;
        document.getElementById("stat-low").innerText = counts["Low"] || 0;
        document.getElementById("stat-mitigated").innerText = counts["Mitigated"] || 0;

        const os = data.os || {};
        document.getElementById("snap-os-name").innerText = os.name || "Microsoft Windows";
        document.getElementById("snap-os-build").innerText = os.build || "-";
        document.getElementById("snap-os-arch").innerText = os.architecture || "64-bit";
        document.getElementById("snap-sw-count").innerText = (data.software || []).length;
        document.getElementById("snap-patch-count").innerText = (data.patches || []).length;
        document.getElementById("snap-svc-count").innerText = (data.services || []).length;

        // Render Overall PC Security Percentage Hero Card
        const scoreData = calculateOverallSecurityScore(data);
        if (scoreData) {
            const scoreValEl = document.getElementById("dash-overall-score");
            if (scoreValEl) {
                scoreValEl.innerText = `${scoreData.overallScore}%`;
                scoreValEl.style.color = scoreData.color;
            }

            const gradeEl = document.getElementById("dash-score-grade");
            if (gradeEl) {
                gradeEl.innerText = scoreData.grade;
                gradeEl.style.color = scoreData.color;
                gradeEl.style.borderColor = scoreData.color;
                gradeEl.style.backgroundColor = `${scoreData.color}22`;
            }

            const statusPill = document.getElementById("dash-score-status-pill");
            if (statusPill) {
                statusPill.innerText = scoreData.statusText;
                statusPill.style.color = scoreData.color;
                statusPill.style.borderColor = scoreData.color;
                statusPill.style.backgroundColor = `${scoreData.color}22`;
            }

            // Circular SVG Ring Animation (Circumference ≈ 364.4)
            const ringFill = document.getElementById("dash-score-ring");
            if (ringFill) {
                const offset = 364.4 - (364.4 * (scoreData.overallScore / 100));
                ringFill.style.strokeDashoffset = offset;
                ringFill.style.stroke = scoreData.color;
            }

            // Metric breakdown bars
            const barBaseline = document.getElementById("bar-fill-baseline");
            if (barBaseline) {
                barBaseline.style.width = `${scoreData.baselineScore}%`;
                barBaseline.style.backgroundColor = scoreData.baselineScore >= 70 ? "#10b981" : "#ef4444";
                document.getElementById("bar-val-baseline").innerText = `${scoreData.baselineScore}%`;
            }

            const barVuln = document.getElementById("bar-fill-vuln");
            if (barVuln) {
                barVuln.style.width = `${scoreData.vulnScore}%`;
                barVuln.style.backgroundColor = scoreData.vulnScore >= 70 ? "#10b981" : "#f97316";
                document.getElementById("bar-val-vuln").innerText = `${scoreData.vulnScore}%`;
            }

            const barNetwork = document.getElementById("bar-fill-network");
            if (barNetwork) {
                barNetwork.style.width = `${scoreData.networkScore}%`;
                barNetwork.style.backgroundColor = "#38bdf8";
                document.getElementById("bar-val-network").innerText = `${scoreData.networkScore}%`;
            }

            const snapScore = document.getElementById("snap-posture-score");
            if (snapScore) {
                snapScore.innerText = `${scoreData.overallScore}%`;
                snapScore.style.color = scoreData.color;
            }
        }
    }

    function renderDashboardVulnHighlights(vulns) {
        const summaryContainer = document.getElementById("dash-vuln-summary");
        if (!summaryContainer) return;
        summaryContainer.innerHTML = "";

        const items = getFilteredAndSortedVulnerabilities(vulns, activeVulnFilter, activeVulnSort);

        if (items.length === 0) {
            if ((vulns || []).length === 0) {
                summaryContainer.innerHTML = '<p class="placeholder-text" style="color:#10b981;">🛡️ No vulnerabilities identified on this system.</p>';
            } else {
                summaryContainer.innerHTML = `<p class="placeholder-text">No ${activeVulnFilter} severity vulnerabilities found.</p>`;
            }
            return;
        }

        items.forEach(v => {
            const isMitigated = v.status === "Mitigated";
            const sevKey = isMitigated ? 'mitigated' : (v.cvss_severity || 'Low').toLowerCase();
            const row = document.createElement("div");
            row.className = `dashboard-vuln-row sev-${sevKey}`;
            row.title = "Click to inspect root-cause analysis & mitigation steps";
            row.onclick = () => openVulnModal(v.cve_id);
            
            row.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <div style="display:flex; align-items:center; gap:0.5rem;">
                        <strong style="color:#f8fafc; font-size:0.95rem;">${v.cve_id}</strong>
                        <span style="font-size:0.75rem; color:#94a3b8;">(${v.component || 'System'})</span>
                    </div>
                    <div style="display:flex; align-items:center; gap:0.5rem;">
                        <span class="badge badge-${sevKey}">${isMitigated ? 'Mitigated' : v.cvss_severity} (${v.cvss_score})</span>
                        <span style="font-size:0.75rem; color:#818cf8; font-weight:600;">Details ↗</span>
                    </div>
                </div>
                <div style="font-size:0.8rem; color:#94a3b8; margin-top:0.35rem; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">
                    ${v.component} - ${v.cwe_id || 'CWE'}: ${v.cwe_name || 'Software Weakness'}
                </div>
            `;
            summaryContainer.appendChild(row);
        });
    }

    function renderFindingsList(vulns) {
        const container = document.getElementById("findings-list-container");
        if (!container) return;
        container.innerHTML = "";

        const filtered = getFilteredAndSortedVulnerabilities(vulns, activeVulnFilter, activeVulnSort);

        if (filtered.length === 0) {
            container.innerHTML = `<p class="placeholder-text">No vulnerabilities match the '${activeVulnFilter}' severity filter.</p>`;
            return;
        }

        filtered.forEach(v => {
            const card = document.createElement("div");
            const isMitigated = v.status === "Mitigated";
            const sevKey = isMitigated ? 'mitigated' : (v.cvss_severity || 'low').toLowerCase();
            card.className = `finding-card ${sevKey}`;
            
            let fixBtn = '';
            if (!isMitigated && (v.cve_id === "CVE-2021-34527" || (v.component && v.component.toLowerCase().includes("spooler")))) {
                fixBtn = `<button class="btn-fix" onclick="executeAutoFix('${v.cve_id}', this)">⚡ Fix Spooler</button>`;
            }

            card.innerHTML = `
                <div class="finding-header">
                    <div>
                        <span class="finding-cve">${v.cve_id}</span>
                        <span class="badge badge-${sevKey}">${isMitigated ? 'Mitigated' : v.cvss_severity}</span>
                        <span style="font-size:0.85rem; font-weight:700; margin-left:0.5rem; color:#cbd5e1;">Score: ${v.cvss_score}</span>
                    </div>
                    <div style="display:flex; gap:0.5rem; align-items:center;">
                        ${fixBtn}
                        <button class="btn btn-secondary btn-small" onclick="openVulnModal('${v.cve_id}')">Explain Root Cause</button>
                    </div>
                </div>
                <div class="finding-component">📦 Component: <strong>${v.component}</strong> (Version: ${v.installed_version})</div>
                <p class="finding-desc">${v.description}</p>
                <div class="finding-cwe-tag">🧠 Root Cause: <strong>${v.cwe_id || 'CWE'}</strong> - ${v.cwe_name || 'Software Weakness'}</div>
            `;
            container.appendChild(card);
        });
    }

    // ==========================================
    // 2. SECURITY BASELINE FILTERING & SORTING
    // ==========================================
    function loadSecurityBaseline() {
        const container = document.getElementById("baseline-checks-container");
        container.innerHTML = '<p class="placeholder-text">Auditing endpoint security baselines...</p>';

        fetch("/api/security-audit")
            .then(res => res.json())
            .then(res => {
                if (res.status === "success") {
                    baselineData = res.data;
                    renderSecurityBaselineDashboard(baselineData);
                }
            })
            .catch(err => {
                container.innerHTML = `<p class="placeholder-text" style="color:#ef4444;">Failed to audit security baselines: ${err}</p>`;
            });
    }

    function renderSecurityBaselineDashboard(auditData) {
        if (!auditData) return;
        const checks = auditData.checks || [];

        // Count stats
        const failedCount = checks.filter(c => c.status === "FAIL").length;
        const passedCount = checks.filter(c => c.status === "PASS").length;
        const warnCount = checks.filter(c => c.status === "WARN" || c.status === "UNKNOWN").length;

        const statFail = document.getElementById("stat-base-failed");
        if (statFail) statFail.innerText = failedCount;
        const statPass = document.getElementById("stat-base-passed");
        if (statPass) statPass.innerText = passedCount;
        const statWarn = document.getElementById("stat-base-warn");
        if (statWarn) statWarn.innerText = warnCount;
        const statScore = document.getElementById("stat-base-score");
        if (statScore) statScore.innerText = `${auditData.posture_score || 100}%`;

        renderFilteredBaselineChecks();
    }

    function renderFilteredBaselineChecks() {
        const container = document.getElementById("baseline-checks-container");
        if (!container || !baselineData) return;
        container.innerHTML = "";

        let list = [...(baselineData.checks || [])];

        // 1. Apply Filter
        if (activeBaselineFilter !== "all") {
            list = list.filter(c => {
                if (activeBaselineFilter === "FAIL") return c.status === "FAIL";
                if (activeBaselineFilter === "PASS") return c.status === "PASS";
                if (activeBaselineFilter === "WARN") return c.status === "WARN" || c.status === "UNKNOWN";
                return true;
            });
        }

        // 2. Apply Search
        if (baselineSearchQuery) {
            const q = baselineSearchQuery.toLowerCase();
            list = list.filter(c => 
                (c.rule_name && c.rule_name.toLowerCase().includes(q)) ||
                (c.description && c.description.toLowerCase().includes(q)) ||
                (c.category && c.category.toLowerCase().includes(q)) ||
                (c.id && c.id.toLowerCase().includes(q))
            );
        }

        // 3. Apply Sort
        if (activeBaselineSort === "status-fail-first") {
            const sOrder = { "FAIL": 3, "WARN": 2, "UNKNOWN": 1, "PASS": 0 };
            list.sort((a, b) => (sOrder[b.status] || 0) - (sOrder[a.status] || 0));
        } else if (activeBaselineSort === "status-pass-first") {
            const sOrder = { "PASS": 3, "WARN": 2, "UNKNOWN": 1, "FAIL": 0 };
            list.sort((a, b) => (sOrder[b.status] || 0) - (sOrder[a.status] || 0));
        } else if (activeBaselineSort === "name-asc") {
            list.sort((a, b) => (a.rule_name || "").localeCompare(b.rule_name || ""));
        } else if (activeBaselineSort === "category-asc") {
            list.sort((a, b) => (a.category || "").localeCompare(b.category || ""));
        }

        if (list.length === 0) {
            container.innerHTML = '<p class="placeholder-text">No baseline rules match your current filter and search criteria.</p>';
            return;
        }

        list.forEach(chk => {
            const card = document.createElement("div");
            const status = chk.status;
            card.className = `finding-card ${status === 'PASS' ? 'mitigated' : (status === 'FAIL' ? 'critical' : 'high')}`;

            let fixBtn = '';
            if (status !== "PASS") {
                fixBtn = `<button class="btn-fix" onclick="executeAutoFix('${chk.id}', this)">⚡ Auto-Remediate</button>`;
            }

            card.innerHTML = `
                <div class="finding-header">
                    <div>
                        <span class="finding-cve">${chk.rule_name}</span>
                        <span class="badge badge-${status === 'PASS' ? 'mitigated' : (status === 'FAIL' ? 'critical' : 'medium')}">${status}</span>
                        <span style="font-size:0.8rem; color:#94a3b8; margin-left:0.5rem;">[${chk.benchmark_source}]</span>
                    </div>
                    <div>${fixBtn}</div>
                </div>
                <div style="font-size:0.85rem; color:#cbd5e1; margin:0.35rem 0;"><strong>Current Value:</strong> ${chk.current_value}</div>
                <div style="font-size:0.85rem; color:#a5b4fc; margin-bottom:0.5rem;"><strong>Recommended:</strong> ${chk.recommended_value}</div>
                <p class="finding-desc">${chk.description}</p>
                <div style="margin-top:0.5rem; background:#090d16; padding:0.5rem 0.75rem; border-radius:6px; font-family:monospace; font-size:0.8rem; color:#38bdf8;">
                    ${chk.remediation_cmd}
                </div>
            `;
            container.appendChild(card);
        });
    }

    // Baseline Stat Cards click listener
    document.querySelectorAll("#baseline-stats-grid .stat-card").forEach(card => {
        card.addEventListener("click", () => {
            const filterVal = card.getAttribute("data-baseline-filter");
            if (!filterVal) return;
            activeBaselineFilter = (activeBaselineFilter === filterVal && filterVal !== "all") ? "all" : filterVal;

            // Sync card active states
            document.querySelectorAll("#baseline-stats-grid .stat-card").forEach(c => {
                c.classList.toggle("active", c.getAttribute("data-baseline-filter") === activeBaselineFilter);
            });
            // Sync filter chips
            document.querySelectorAll("#baseline-filter-chips .filter-chip").forEach(chip => {
                chip.classList.toggle("active", chip.getAttribute("data-baseline-filter") === activeBaselineFilter);
            });

            renderFilteredBaselineChecks();
        });
    });

    // Baseline Filter Chips click listener
    document.querySelectorAll("#baseline-filter-chips .filter-chip").forEach(chip => {
        chip.addEventListener("click", () => {
            activeBaselineFilter = chip.getAttribute("data-baseline-filter") || "all";
            document.querySelectorAll("#baseline-filter-chips .filter-chip").forEach(c => {
                c.classList.toggle("active", c === chip);
            });
            document.querySelectorAll("#baseline-stats-grid .stat-card").forEach(c => {
                c.classList.toggle("active", c.getAttribute("data-baseline-filter") === activeBaselineFilter);
            });
            renderFilteredBaselineChecks();
        });
    });

    // Baseline Sort Select
    const baseSortSelect = document.getElementById("baseline-sort-select");
    if (baseSortSelect) {
        baseSortSelect.addEventListener("change", (e) => {
            activeBaselineSort = e.target.value;
            renderFilteredBaselineChecks();
        });
    }

    // Baseline Live Search
    const baseSearchInput = document.getElementById("baseline-search");
    if (baseSearchInput) {
        baseSearchInput.addEventListener("input", (e) => {
            baselineSearchQuery = e.target.value.trim();
            renderFilteredBaselineChecks();
        });
    }

    const btnRefreshBaseline = document.getElementById("btn-refresh-baseline");
    if (btnRefreshBaseline) {
        btnRefreshBaseline.addEventListener("click", loadSecurityBaseline);
    }

    // ==========================================
    // 3. NETWORK & LISTENING PORTS FILTERING & SORTING
    // ==========================================
    function loadNetworkPorts() {
        const tbody = document.getElementById("table-body-ports");
        tbody.innerHTML = '<tr><td colspan="5" class="tbl-placeholder">Auditing open listening ports...</td></tr>';

        fetch("/api/network-audit")
            .then(res => res.json())
            .then(res => {
                if (res.status === "success") {
                    networkPortsList = res.open_ports || [];
                    renderNetworkStats();
                    renderFilteredNetworkPorts();
                }
            })
            .catch(err => {
                tbody.innerHTML = `<tr><td colspan="5" class="tbl-placeholder" style="color:#ef4444;">Error: ${err}</td></tr>`;
            });
    }

    function renderNetworkStats() {
        const highCount = networkPortsList.filter(p => p.risk_level === "High" || p.risk_level === "Critical").length;
        const medCount = networkPortsList.filter(p => p.risk_level === "Medium").length;
        const lowCount = networkPortsList.filter(p => p.risk_level === "Low" || p.risk_level === "Info").length;

        const statHigh = document.getElementById("stat-ports-high");
        if (statHigh) statHigh.innerText = highCount;
        const statMed = document.getElementById("stat-ports-medium");
        if (statMed) statMed.innerText = medCount;
        const statLow = document.getElementById("stat-ports-low");
        if (statLow) statLow.innerText = lowCount;
        const statTotal = document.getElementById("stat-ports-total");
        if (statTotal) statTotal.innerText = networkPortsList.length;
    }

    function renderFilteredNetworkPorts() {
        const tbody = document.getElementById("table-body-ports");
        if (!tbody) return;
        tbody.innerHTML = "";

        let list = [...networkPortsList];

        // 1. Filter
        if (activePortFilter !== "all") {
            list = list.filter(p => {
                if (activePortFilter === "High") return p.risk_level === "High" || p.risk_level === "Critical";
                if (activePortFilter === "Medium") return p.risk_level === "Medium";
                if (activePortFilter === "Low") return p.risk_level === "Low" || p.risk_level === "Info";
                return true;
            });
        }

        // 2. Search
        if (portSearchQuery) {
            const q = portSearchQuery.toLowerCase();
            list = list.filter(p => 
                String(p.port).includes(q) ||
                (p.service_name && p.service_name.toLowerCase().includes(q)) ||
                (p.process_name && p.process_name.toLowerCase().includes(q)) ||
                (p.bind_address && p.bind_address.toLowerCase().includes(q)) ||
                (p.risk_level && p.risk_level.toLowerCase().includes(q))
            );
        }

        // 3. Sort
        if (activePortSort === "risk-desc") {
            const rMap = { "Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0 };
            list.sort((a, b) => (rMap[b.risk_level] || 0) - (rMap[a.risk_level] || 0));
        } else if (activePortSort === "port-asc") {
            list.sort((a, b) => a.port - b.port);
        } else if (activePortSort === "port-desc") {
            list.sort((a, b) => b.port - a.port);
        } else if (activePortSort === "proc-asc") {
            list.sort((a, b) => (a.process_name || "").localeCompare(b.process_name || ""));
        }

        if (list.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="tbl-placeholder">No listening ports match your filter and search criteria.</td></tr>';
            return;
        }

        list.forEach(p => {
            const tr = document.createElement("tr");
            const riskClass = (p.risk_level || 'low').toLowerCase();
            tr.innerHTML = `
                <td><strong style="color:#6366f1;">${p.port}</strong></td>
                <td><code>${p.bind_address}</code></td>
                <td>${p.service_name}</td>
                <td>${p.process_name} (PID: ${p.pid || 'N/A'})</td>
                <td><span class="badge badge-${riskClass}">${p.risk_level}</span></td>
            `;
            tbody.appendChild(tr);
        });
    }

    // Network Stat Cards click listener
    document.querySelectorAll("#network-stats-grid .stat-card").forEach(card => {
        card.addEventListener("click", () => {
            const filterVal = card.getAttribute("data-port-filter");
            if (!filterVal) return;
            activePortFilter = (activePortFilter === filterVal && filterVal !== "all") ? "all" : filterVal;

            document.querySelectorAll("#network-stats-grid .stat-card").forEach(c => {
                c.classList.toggle("active", c.getAttribute("data-port-filter") === activePortFilter);
            });
            document.querySelectorAll("#ports-filter-chips .filter-chip").forEach(chip => {
                chip.classList.toggle("active", chip.getAttribute("data-port-filter") === activePortFilter);
            });

            renderFilteredNetworkPorts();
        });
    });

    // Network Filter Chips click listener
    document.querySelectorAll("#ports-filter-chips .filter-chip").forEach(chip => {
        chip.addEventListener("click", () => {
            activePortFilter = chip.getAttribute("data-port-filter") || "all";
            document.querySelectorAll("#ports-filter-chips .filter-chip").forEach(c => {
                c.classList.toggle("active", c === chip);
            });
            document.querySelectorAll("#network-stats-grid .stat-card").forEach(c => {
                c.classList.toggle("active", c.getAttribute("data-port-filter") === activePortFilter);
            });
            renderFilteredNetworkPorts();
        });
    });

    // Network Sort Select
    const portsSortSelect = document.getElementById("ports-sort-select");
    if (portsSortSelect) {
        portsSortSelect.addEventListener("change", (e) => {
            activePortSort = e.target.value;
            renderFilteredNetworkPorts();
        });
    }

    // Network Live Search
    const portsSearchInput = document.getElementById("ports-search");
    if (portsSearchInput) {
        portsSearchInput.addEventListener("input", (e) => {
            portSearchQuery = e.target.value.trim();
            renderFilteredNetworkPorts();
        });
    }

    const btnRefreshPorts = document.getElementById("btn-refresh-ports");
    if (btnRefreshPorts) {
        btnRefreshPorts.addEventListener("click", loadNetworkPorts);
    }

    // ==========================================
    // 4. SCAN HISTORY FILTERING & SORTING
    // ==========================================
    function loadScanHistory() {
        const tbody = document.getElementById("table-body-history");
        tbody.innerHTML = '<tr><td colspan="8" class="tbl-placeholder">Loading historical audit runs...</td></tr>';

        fetch("/api/history")
            .then(res => res.json())
            .then(res => {
                if (res.status === "success") {
                    scanHistoryList = res.history || [];
                    const diff = res.diff || {};
                    
                    const driftBadge = document.getElementById("drift-badge");
                    if (diff.has_diff) {
                        driftBadge.innerText = diff.score_drift_label;
                        driftBadge.className = `drift-badge ${diff.score_delta >= 0 ? 'positive' : 'negative'}`;
                        document.getElementById("drift-summary-text").innerText = 
                            `Latest Scan: ${diff.latest_scan_time} (${diff.latest_posture_score}%) vs Previous (${diff.previous_posture_score}%). Resolved CVEs: ${diff.resolved_cves.length}, New CVEs: ${diff.new_cves.length}.`;
                    } else {
                        driftBadge.innerText = "Baseline";
                        driftBadge.className = "drift-badge positive";
                    }

                    renderFilteredScanHistory();
                }
            })
            .catch(err => {
                tbody.innerHTML = `<tr><td colspan="8" class="tbl-placeholder" style="color:#ef4444;">Error: ${err}</td></tr>`;
            });
    }

    function renderFilteredScanHistory() {
        const tbody = document.getElementById("table-body-history");
        if (!tbody) return;
        tbody.innerHTML = "";

        let list = [...scanHistoryList];

        // 1. Filter by Mode
        if (activeHistoryFilter !== "all") {
            list = list.filter(h => h.scan_mode === activeHistoryFilter);
        }

        // 2. Search Query
        if (historySearchQuery) {
            const q = historySearchQuery.toLowerCase();
            list = list.filter(h => 
                String(h.id).includes(q) ||
                (h.timestamp && h.timestamp.toLowerCase().includes(q)) ||
                (h.scan_mode && h.scan_mode.toLowerCase().includes(q))
            );
        }

        // 3. Sort
        if (activeHistorySort === "id-desc") {
            list.sort((a, b) => b.id - a.id);
        } else if (activeHistorySort === "id-asc") {
            list.sort((a, b) => a.id - b.id);
        } else if (activeHistorySort === "score-desc") {
            list.sort((a, b) => (b.posture_score || 0) - (a.posture_score || 0));
        } else if (activeHistorySort === "vulns-desc") {
            list.sort((a, b) => (b.active_vulns || 0) - (a.active_vulns || 0));
        }

        if (list.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" class="tbl-placeholder">No scan history records match your search or filter.</td></tr>';
            return;
        }

        list.forEach(h => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td>#${h.id}</td>
                <td>${h.timestamp}</td>
                <td><span class="badge" style="background:#1e293b; color:#94a3b8;">${h.scan_mode}</span></td>
                <td>${h.total_vulns}</td>
                <td><span style="color:#ef4444; font-weight:bold;">${h.active_vulns}</span></td>
                <td><span style="color:#10b981; font-weight:bold;">${h.mitigated_vulns}</span></td>
                <td>${h.critical_count} / ${h.high_count}</td>
                <td><strong style="color:#38bdf8;">${h.posture_score || 100}%</strong></td>
            `;
            tbody.appendChild(tr);
        });
    }

    // History Filter Chips
    document.querySelectorAll("#history-filter-chips .filter-chip").forEach(chip => {
        chip.addEventListener("click", () => {
            activeHistoryFilter = chip.getAttribute("data-history-filter") || "all";
            document.querySelectorAll("#history-filter-chips .filter-chip").forEach(c => {
                c.classList.toggle("active", c === chip);
            });
            renderFilteredScanHistory();
        });
    });

    // History Sort Select
    const historySortSelect = document.getElementById("history-sort-select");
    if (historySortSelect) {
        historySortSelect.addEventListener("change", (e) => {
            activeHistorySort = e.target.value;
            renderFilteredScanHistory();
        });
    }

    // History Live Search
    const historySearchInput = document.getElementById("history-search");
    if (historySearchInput) {
        historySearchInput.addEventListener("input", (e) => {
            historySearchQuery = e.target.value.trim();
            renderFilteredScanHistory();
        });
    }

    // ==========================================
    // 5. INVENTORY FILTERING & SORTING
    // ==========================================
    document.querySelectorAll(".sub-tab").forEach(tab => {
        tab.addEventListener("click", () => {
            document.querySelectorAll(".sub-tab").forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".inventory-table-wrapper").forEach(w => w.classList.remove("active"));
            
            tab.classList.add("active");
            inventorySubTab = tab.getAttribute("data-sub");
            const targetWrap = document.getElementById(`inv-${inventorySubTab}`);
            if (targetWrap) targetWrap.classList.add("active");
            
            if (currentScanData) renderInventory(currentScanData);
        });
    });

    const inventorySearchInput = document.getElementById("inventory-search");
    if (inventorySearchInput) {
        inventorySearchInput.addEventListener("input", (e) => {
            inventorySearchQuery = e.target.value.trim().toLowerCase();
            if (currentScanData) renderInventory(currentScanData);
        });
    }

    const inventorySortSelect = document.getElementById("inventory-sort-select");
    if (inventorySortSelect) {
        inventorySortSelect.addEventListener("change", (e) => {
            inventorySortOrder = e.target.value;
            if (currentScanData) renderInventory(currentScanData);
        });
    }

    function renderInventory(data) {
        if (!data) return;
        const q = inventorySearchQuery;

        // Software
        const tbodySw = document.getElementById("table-body-software");
        if (tbodySw) {
            tbodySw.innerHTML = "";
            let swList = [...(data.software || [])];
            if (q) {
                swList = swList.filter(s => 
                    (s.name && s.name.toLowerCase().includes(q)) ||
                    (s.version && s.version.toLowerCase().includes(q)) ||
                    (s.publisher && s.publisher.toLowerCase().includes(q))
                );
            }
            if (inventorySortOrder === "name-asc") {
                swList.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
            } else {
                swList.sort((a, b) => (b.name || "").localeCompare(a.name || ""));
            }

            if (swList.length === 0) {
                tbodySw.innerHTML = '<tr><td colspan="3" class="tbl-placeholder">No matching installed applications found.</td></tr>';
            } else {
                swList.forEach(s => {
                    const tr = document.createElement("tr");
                    tr.innerHTML = `<td><strong>${s.name}</strong></td><td>${s.version}</td><td>${s.publisher || 'N/A'}</td>`;
                    tbodySw.appendChild(tr);
                });
            }
        }

        // Hotfixes
        const tbodyHf = document.getElementById("table-body-hotfixes");
        if (tbodyHf) {
            tbodyHf.innerHTML = "";
            let patchList = [...(data.patches || [])];
            if (q) {
                patchList = patchList.filter(p => 
                    (p.hotfix_id && p.hotfix_id.toLowerCase().includes(q)) ||
                    (p.description && p.description.toLowerCase().includes(q))
                );
            }
            if (inventorySortOrder === "name-asc") {
                patchList.sort((a, b) => (a.hotfix_id || "").localeCompare(b.hotfix_id || ""));
            } else {
                patchList.sort((a, b) => (b.hotfix_id || "").localeCompare(a.hotfix_id || ""));
            }

            if (patchList.length === 0) {
                tbodyHf.innerHTML = '<tr><td colspan="3" class="tbl-placeholder">No matching hotfixes found.</td></tr>';
            } else {
                patchList.forEach(p => {
                    const tr = document.createElement("tr");
                    tr.innerHTML = `<td><strong style="color:#10b981;">${p.hotfix_id}</strong></td><td>${p.description || 'Security Hotfix'}</td><td>${p.installed_on || 'N/A'}</td>`;
                    tbodyHf.appendChild(tr);
                });
            }
        }

        // Services
        const tbodySvc = document.getElementById("table-body-services");
        if (tbodySvc) {
            tbodySvc.innerHTML = "";
            let svcList = [...(data.services || [])];
            if (q) {
                svcList = svcList.filter(svc => 
                    (svc.name && svc.name.toLowerCase().includes(q)) ||
                    (svc.display_name && svc.display_name.toLowerCase().includes(q)) ||
                    (svc.status && svc.status.toLowerCase().includes(q))
                );
            }
            if (inventorySortOrder === "name-asc") {
                svcList.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
            } else {
                svcList.sort((a, b) => (b.name || "").localeCompare(a.name || ""));
            }

            if (svcList.length === 0) {
                tbodySvc.innerHTML = '<tr><td colspan="3" class="tbl-placeholder">No matching services found.</td></tr>';
            } else {
                svcList.forEach(svc => {
                    const tr = document.createElement("tr");
                    tr.innerHTML = `<td><code>${svc.name}</code></td><td>${svc.display_name || svc.name}</td><td><span class="badge badge-mitigated">${svc.status}</span></td>`;
                    tbodySvc.appendChild(tr);
                });
            }
        }
    }

    // ==========================================
    // MODAL, SCAN ENGINE & OTHER SERVICES
    // ==========================================
    window.openVulnModal = function(cveId) {
        if (!currentScanData) return;
        const vuln = (currentScanData.vulnerabilities || []).find(v => v.cve_id === cveId);
        if (!vuln) return;

        document.getElementById("modal-cve-id").innerText = vuln.cve_id;
        const compBadge = document.getElementById("modal-component-badge");
        if (compBadge) {
            compBadge.innerText = `📦 Component: ${vuln.component} (Version: ${vuln.installed_version || 'any'})`;
        }
        document.getElementById("modal-severity").innerText = vuln.cvss_severity;
        document.getElementById("modal-severity").className = `badge badge-${(vuln.cvss_severity || 'low').toLowerCase()}`;
        document.getElementById("modal-score").innerText = `CVSS: ${vuln.cvss_score}`;
        document.getElementById("modal-status").innerText = `Status: ${vuln.status || 'Active'}`;
        
        // 1. Plain English
        const plainEnglishEl = document.getElementById("modal-plain-english");
        if (plainEnglishEl) {
            plainEnglishEl.innerText = vuln.plain_english || vuln.description;
        }
        const impactEl = document.getElementById("modal-impact");
        if (impactEl) {
            impactEl.innerText = vuln.business_impact || "Potential risk of unauthorized data access, system crashes, or account compromise.";
        }

        // 2. Steps
        const stepsContainer = document.getElementById("modal-non-tech-steps");
        if (stepsContainer) {
            stepsContainer.innerHTML = "";
            const steps = vuln.non_tech_steps || [
                "1. Open Windows Update and install all pending security patches.",
                "2. Update the affected application to its newest version.",
                "3. Restart your computer."
            ];
            steps.forEach(step => {
                const stepDiv = document.createElement("div");
                stepDiv.style = "padding: 0.5rem 0.75rem; margin-bottom: 0.35rem; background: rgba(30, 41, 59, 0.7); border-left: 3px solid #6366f1; border-radius: 4px; font-size: 0.88rem; color: #f8fafc;";
                stepDiv.innerText = step;
                stepsContainer.appendChild(stepDiv);
            });
        }

        // 3. CWE
        document.getElementById("modal-cwe-id-name").innerText = `${vuln.cwe_id || 'CWE'}: ${vuln.cwe_name || 'Software Weakness'}`;
        document.getElementById("modal-cwe-desc").innerText = vuln.cwe_description || "Software flaw allowing security boundary violation.";
        document.getElementById("modal-cwe-edu").innerHTML = `<strong>Educational Context:</strong> <span>${vuln.educational_notes || 'Ensure adherence to least privilege and input validation.'}</span>`;

        // 4. Mitigations
        const mitContainer = document.getElementById("modal-mit-list");
        mitContainer.innerHTML = "";
        const mits = vuln.mitigations || [];
        if (mits.length === 0) {
            mitContainer.innerHTML = "<p style='font-size:0.85rem; color:#94a3b8;'>Standard vendor patch update recommended.</p>";
        } else {
            mits.forEach(m => {
                const item = document.createElement("div");
                item.className = "mit-item";
                item.innerHTML = `
                    <h5>${m.source || 'Remediation Step'}</h5>
                    <p>${m.guidance}</p>
                    ${m.reference_url ? `<a href="${m.reference_url}" target="_blank" class="advisory-link">🔗 Vendor Advisory Reference</a>` : ''}
                `;
                mitContainer.appendChild(item);
            });
        }

        // 5. Links
        const linksContainer = document.getElementById("modal-links-list");
        if (linksContainer) {
            linksContainer.innerHTML = "";
            const links = vuln.more_links || [
                { title: `🏛️ NIST NVD (${vuln.cve_id})`, url: `https://nvd.nist.gov/vuln/detail/${vuln.cve_id}`, description: "Official US Government security metrics and CVSS ratings." }
            ];
            links.forEach(link => {
                const linkCard = document.createElement("a");
                linkCard.href = link.url;
                linkCard.target = "_blank";
                linkCard.rel = "noopener noreferrer";
                linkCard.style = "display: block; padding: 0.6rem 0.8rem; margin-bottom: 0.4rem; background: rgba(99, 102, 241, 0.08); border: 1px solid rgba(99, 102, 241, 0.25); border-radius: 6px; text-decoration: none;";
                linkCard.innerHTML = `
                    <div style="font-weight: 600; color: #a5b4fc; font-size: 0.9rem;">${link.title} <span style="font-size:0.75rem;">↗</span></div>
                    <div style="font-size: 0.78rem; color: #94a3b8; margin-top: 0.15rem;">${link.description || ''}</div>
                `;
                linksContainer.appendChild(linkCard);
            });
        }

        document.getElementById("vuln-modal").classList.add("active");
    };

    const btnCloseModal = document.getElementById("btn-close-modal");
    if (btnCloseModal) {
        btnCloseModal.addEventListener("click", () => {
            document.getElementById("vuln-modal").classList.remove("active");
        });
    }

    // Auto-remediation
    window.executeAutoFix = function(ruleId, btnElement) {
        if (btnElement) {
            btnElement.disabled = true;
            btnElement.innerText = "Applying Fix...";
        }

        fetch("/api/remediate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rule_id: ruleId })
        })
        .then(res => res.json())
        .then(res => {
            if (res.status === "success") {
                if (btnElement) {
                    btnElement.innerText = "✓ Remediated";
                    btnElement.className = "btn-fix fixed";
                }
                alert(`[+] ${res.message}`);
                loadSecurityBaseline();
            } else {
                if (btnElement) {
                    btnElement.disabled = false;
                    btnElement.innerText = "Retry Fix";
                }
                alert(`[-] Remediation Error: ${res.message || res.error}`);
            }
        })
        .catch(err => {
            alert(`[-] Request failed: ${err}`);
            if (btnElement) btnElement.disabled = false;
        });
    };

    // MITRE ATT&CK
    function loadMitreMatrix() {
        const grid = document.getElementById("mitre-tactics-grid");
        const stepsList = document.getElementById("attack-steps-list");
        grid.innerHTML = '<p class="placeholder-text">Mapping findings to MITRE ATT&CK Matrix...</p>';

        const payload = {
            vulnerabilities: currentScanData ? currentScanData.vulnerabilities : [],
            security_checks: currentScanData && currentScanData.security_audit ? currentScanData.security_audit.checks : []
        };

        fetch("/api/mitre-matrix", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        })
        .then(res => res.json())
        .then(res => {
            if (res.status === "success") {
                const data = res.data || {};
                
                const scenario = data.attack_path_scenario || {};
                document.getElementById("attack-scenario-title").innerText = `Adversary Scenario: ${scenario.title}`;
                document.getElementById("attack-scenario-summary").innerText = scenario.risk_summary;

                stepsList.innerHTML = "";
                (scenario.steps || []).forEach((step, idx) => {
                    const row = document.createElement("div");
                    row.className = "attack-step-row";
                    row.innerHTML = `
                        <div class="attack-step-num">#${idx + 1}</div>
                        <div class="attack-step-text">${step}</div>
                    `;
                    stepsList.appendChild(row);
                });

                grid.innerHTML = "";
                const tactics = data.tactics || {};
                for (const [tacticName, items] of Object.entries(tactics)) {
                    const card = document.createElement("div");
                    card.className = "mitre-tactic-card";
                    
                    let itemsHtml = items.length === 0 
                        ? '<p style="font-size:0.8rem; color:#64748b; font-style:italic;">No active techniques observed.</p>'
                        : items.map(item => `
                            <div class="mitre-technique-pill">
                                <span>${item.identifier} (${item.source_type})</span>
                                <a href="${item.url}" target="_blank">${item.technique_id}</a>
                            </div>
                        `).join('');

                    card.innerHTML = `
                        <h4>${tacticName} <span class="badge" style="background:#312e81; color:#c7d2fe;">${items.length}</span></h4>
                        <div>${itemsHtml}</div>
                    `;
                    grid.appendChild(card);
                }
            }
        })
        .catch(err => {
            grid.innerHTML = `<p class="placeholder-text" style="color:#ef4444;">Error: ${err}</p>`;
        });
    }

    // AI Advisor
    window.askAiPrompt = function(queryText) {
        document.getElementById("ai-query-input").value = queryText;
        submitAiQuery();
    };

    const btnSubmitAi = document.getElementById("btn-submit-ai");
    if (btnSubmitAi) {
        btnSubmitAi.addEventListener("click", submitAiQuery);
    }

    function submitAiQuery() {
        const query = document.getElementById("ai-query-input").value.trim();
        if (!query) return;

        const providerSelect = document.getElementById("ai-provider-select");
        const apiKeyInput = document.getElementById("ai-api-key-input");
        const providerTag = document.getElementById("ai-resp-provider-tag");
        const activeBadge = document.getElementById("ai-active-provider-badge");

        const provider = providerSelect ? providerSelect.value : "auto";
        const apiKey = apiKeyInput ? apiKeyInput.value.trim() : "";

        btnSubmitAi.disabled = true;
        btnSubmitAi.innerText = "Synthesizing Security Playbook (Calling AI)...";
        if (activeBadge) activeBadge.innerText = "🤖 Querying AI Engine...";

        fetch("/api/ai-advisor", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ 
                query: query, 
                scan_data: currentScanData,
                provider: provider,
                api_key: apiKey
            })
        })
        .then(res => res.json())
        .then(res => {
            btnSubmitAi.disabled = false;
            btnSubmitAi.innerText = "💡 Analyze & Synthesize Playbook";
            if (res.status === "success") {
                const data = res.data || {};
                document.getElementById("ai-resp-title").innerText = data.title || "Security Playbook";
                document.getElementById("ai-resp-explanation").innerText = data.explanation || "";
                document.getElementById("ai-resp-impact").innerText = data.threat_impact || "-";
                document.getElementById("ai-resp-code").innerText = data.powershell_script || "# No script generated";
                
                const providerUsed = data.provider_used || "AI Engine";
                if (providerTag) providerTag.innerText = providerUsed;
                if (activeBadge) activeBadge.innerText = `✓ ${providerUsed}`;
            } else {
                alert("AI Advisor Error: " + res.message);
                if (activeBadge) activeBadge.innerText = "⚠️ Fallback Active";
            }
        })
        .catch(err => {
            btnSubmitAi.disabled = false;
            btnSubmitAi.innerText = "💡 Analyze & Synthesize Playbook";
            if (activeBadge) activeBadge.innerText = "⚠️ Error - Using Fallback";
            alert("Advisor query error: " + err);
        });
    }

    window.copyAiScript = function() {
        const codeText = document.getElementById("ai-resp-code").innerText;
        navigator.clipboard.writeText(codeText).then(() => {
            alert("PowerShell script copied to clipboard!");
        });
    };

    // Fleet Scanner
    const btnStartFleetScan = document.getElementById("btn-start-fleet-scan");
    if (btnStartFleetScan) {
        btnStartFleetScan.addEventListener("click", () => {
            const subnet = document.getElementById("fleet-subnet-input").value.trim() || "127.0.0.1/32";
            const container = document.getElementById("fleet-nodes-container");
            btnStartFleetScan.disabled = true;
            btnStartFleetScan.innerText = "Probing Subnet...";
            container.innerHTML = '<p class="placeholder-text">Probing network nodes and evaluating exposed SMB/RDP/WinRM ports...</p>';

            fetch("/api/fleet-scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ subnet: subnet })
            })
            .then(res => res.json())
            .then(res => {
                btnStartFleetScan.disabled = false;
                btnStartFleetScan.innerText = "🚀 Scan Fleet";
                if (res.status === "success") {
                    const data = res.data || {};
                    document.getElementById("fleet-live-count").innerText = data.live_hosts_discovered;
                    document.getElementById("fleet-health-status").innerText = data.fleet_health_status;

                    container.innerHTML = "";
                    const nodes = data.nodes || [];
                    if (nodes.length === 0) {
                        container.innerHTML = '<p class="placeholder-text">No active hosts replied to ICMP/TCP probe.</p>';
                        return;
                    }

                    nodes.forEach(node => {
                        const card = document.createElement("div");
                        card.className = "fleet-node-card";
                        
                        let portsBadges = (node.open_ports || []).map(p => 
                            `<span class="badge" style="background:#0f172a; color:#38bdf8; border:1px solid #38bdf8;">Port ${p}</span>`
                        ).join(' ');

                        card.innerHTML = `
                            <div class="node-ip">${node.ip}</div>
                            <div class="node-os">${node.os_guess}</div>
                            <div class="node-ports">${portsBadges || '<span style="color:#64748b; font-size:0.8rem;">No open management ports</span>'}</div>
                            <div style="font-size:0.8rem; margin-top:0.5rem; color:${node.vulnerability_risk === 'High' ? '#ef4444' : '#10b981'}; font-weight:600;">
                                Risk: ${node.vulnerability_risk}
                            </div>
                        `;
                        container.appendChild(card);
                    });
                }
            })
            .catch(err => {
                btnStartFleetScan.disabled = false;
                btnStartFleetScan.innerText = "🚀 Scan Fleet";
                container.innerHTML = `<p class="placeholder-text" style="color:#ef4444;">Fleet error: ${err}</p>`;
            });
        });
    }

    // Startup & Scan Engine
    const btnStartScan = document.getElementById("btn-start-scan");
    const scanProgressBox = document.getElementById("scan-progress-box");
    const scanProgressFill = document.getElementById("scan-progress-fill");
    const scanProgressPercentage = document.getElementById("scan-progress-percentage");
    const scanProgressStatus = document.getElementById("scan-progress-status");
    const exportCard = document.getElementById("export-card");

    if (btnStartScan) {
        btnStartScan.addEventListener("click", () => {
            btnStartScan.disabled = true;
            scanProgressBox.style.display = "block";
            exportCard.style.display = "none";
            
            animateProgress(0, 25, "Enumerating Registry, Hotfixes, and Services...", 400, () => {
                animateProgress(25, 65, "Correlating against NVD CVE knowledge base...", 600, () => {
                    animateProgress(65, 85, "Evaluating CIS/NIST Security Baselines & Hotfix Overrides...", 500, () => {
                        fetch("/api/scan", { method: "POST" })
                            .then(res => res.json())
                            .then(data => {
                                animateProgress(85, 100, "Assessment Complete!", 200, () => {
                                    currentScanData = data;
                                    btnStartScan.disabled = false;
                                    exportCard.style.display = "block";
                                    renderDashboardStats(data);
                                    renderDashboardVulnHighlights(data.vulnerabilities || []);
                                    renderFindingsList(data.vulnerabilities || []);
                                    renderInventory(data);
                                    if (data.security_audit) {
                                        baselineData = data.security_audit;
                                        renderSecurityBaselineDashboard(baselineData);
                                    }
                                });
                            })
                            .catch(err => {
                                scanProgressStatus.innerText = "Scan failed: " + err;
                                scanProgressStatus.style.color = "#ef4444";
                                btnStartScan.disabled = false;
                            });
                    });
                });
            });
        });
    }

    function animateProgress(start, end, statusText, duration, callback) {
        scanProgressStatus.innerText = statusText;
        let current = start;
        const stepTime = Math.max(10, Math.floor(duration / (end - start)));
        const timer = setInterval(() => {
            current++;
            scanProgressFill.style.width = current + "%";
            scanProgressPercentage.innerText = current + "%";
            if (current >= end) {
                clearInterval(timer);
                if (callback) callback();
            }
        }, stepTime);
    }

    // Settings & Integrations
    const checkSimMode = document.getElementById("setting-sim-mode");
    const inputMockPath = document.getElementById("setting-mock-path");
    const inputExportDir = document.getElementById("setting-export-dir");
    const inputApiKey = document.getElementById("setting-api-key");
    const checkWebhookEnabled = document.getElementById("setting-webhook-enabled");
    const inputWebhookUrl = document.getElementById("setting-webhook-url");
    const checkToastEnabled = document.getElementById("setting-toast-enabled");
    const checkEmailEnabled = document.getElementById("setting-email-enabled");
    const inputSmtpServer = document.getElementById("setting-smtp-server");
    const inputSenderEmail = document.getElementById("setting-sender-email");
    const inputSenderPassword = document.getElementById("setting-sender-password");
    const inputReceiverEmail = document.getElementById("setting-receiver-email");
    const checkBgEnabled = document.getElementById("setting-bg-enabled");
    const inputBgInterval = document.getElementById("setting-bg-interval");
    const checkDailyReport = document.getElementById("setting-daily-report");
    const inputDailyTime = document.getElementById("setting-daily-time");
    const btnSaveSettings = document.getElementById("btn-save-settings");
    const settingsStatusMsg = document.getElementById("settings-status-msg");

    fetchSettings();
    loadLatestScanOnStartup();

    function fetchSettings() {
        fetch("/api/profile")
            .then(res => res.json())
            .then(config => {
                if (checkSimMode) checkSimMode.checked = config.simulation_mode;
                if (inputMockPath) inputMockPath.value = config.mock_file_path || "";
                if (inputExportDir) inputExportDir.value = config.export_dir || "";
                if (inputApiKey) inputApiKey.value = config.nvd_api_key || "";
                
                const notif = config.notifications || {};
                if (checkWebhookEnabled) checkWebhookEnabled.checked = notif.webhook_enabled || false;
                if (inputWebhookUrl) inputWebhookUrl.value = notif.webhook_url || "";
                if (checkToastEnabled) checkToastEnabled.checked = notif.desktop_enabled;
                if (checkEmailEnabled) checkEmailEnabled.checked = notif.email_enabled;
                if (inputSmtpServer) inputSmtpServer.value = notif.smtp_server || "";
                if (inputSenderEmail) inputSenderEmail.value = notif.sender_email || "";
                if (inputSenderPassword) inputSenderPassword.value = notif.sender_password || "";
                if (inputReceiverEmail) inputReceiverEmail.value = notif.receiver_email || "";
                
                const bg = config.background_scan || {};
                if (checkBgEnabled) checkBgEnabled.checked = bg.enabled;
                if (inputBgInterval) inputBgInterval.value = bg.interval_minutes || "";
                if (checkDailyReport) checkDailyReport.checked = bg.daily_report_enabled;
                if (inputDailyTime) inputDailyTime.value = bg.daily_report_time || "";
                
                if (globalModeBadge) {
                    if (config.simulation_mode) {
                        globalModeBadge.innerText = "Simulation Mode";
                        globalModeBadge.style.color = "#a5b4fc";
                    } else {
                        globalModeBadge.innerText = "Live System Scan";
                        globalModeBadge.style.color = "#34d399";
                    }
                }
            })
            .catch(err => console.error("Failed to load settings:", err));
    }

    function loadLatestScanOnStartup() {
        fetch("/api/latest-scan")
            .then(res => res.json())
            .then(res => {
                if (res.status === "success" && res.data) {
                    currentScanData = res.data;
                    renderDashboardStats(currentScanData);
                    renderDashboardVulnHighlights(currentScanData.vulnerabilities || []);
                    renderFindingsList(currentScanData.vulnerabilities || []);
                    renderInventory(currentScanData);
                    if (currentScanData.security_audit) {
                        baselineData = currentScanData.security_audit;
                        renderSecurityBaselineDashboard(baselineData);
                    }
                    if (exportCard) exportCard.style.display = "block";
                }
            })
            .catch(err => console.log("No previous scan snapshot to load:", err));
    }

    if (btnSaveSettings) {
        btnSaveSettings.addEventListener("click", () => {
            const payload = {
                simulation_mode: checkSimMode.checked,
                mock_file_path: inputMockPath.value,
                export_dir: inputExportDir.value,
                nvd_api_key: inputApiKey.value,
                notifications: {
                    webhook_enabled: checkWebhookEnabled.checked,
                    webhook_url: inputWebhookUrl.value,
                    desktop_enabled: checkToastEnabled.checked,
                    email_enabled: checkEmailEnabled.checked,
                    smtp_server: inputSmtpServer.value,
                    smtp_port: 587,
                    sender_email: inputSenderEmail.value,
                    sender_password: inputSenderPassword.value,
                    receiver_email: inputReceiverEmail.value
                },
                background_scan: {
                    enabled: checkBgEnabled.checked,
                    interval_minutes: parseInt(inputBgInterval.value) || 15,
                    daily_report_enabled: checkDailyReport.checked,
                    daily_report_time: inputDailyTime.value
                }
            };
            
            settingsStatusMsg.innerText = "Saving settings...";
            fetch("/api/settings", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            })
            .then(res => res.json())
            .then(data => {
                settingsStatusMsg.innerText = data.message;
                settingsStatusMsg.style.color = "#10b981";
                fetchSettings();
                setTimeout(() => { settingsStatusMsg.innerText = ""; }, 4000);
            })
            .catch(err => {
                settingsStatusMsg.innerText = "Error saving settings.";
                settingsStatusMsg.style.color = "#ef4444";
            });
        });
    }

    // Sync Handlers
    const btnTestWebhook = document.getElementById("btn-test-webhook");
    if (btnTestWebhook) {
        btnTestWebhook.addEventListener("click", () => {
            btnTestWebhook.disabled = true;
            btnTestWebhook.innerText = "Sending Webhook...";
            fetch("/api/test-webhook", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ webhook_url: inputWebhookUrl.value })
            })
            .then(res => res.json())
            .then(res => {
                btnTestWebhook.disabled = false;
                btnTestWebhook.innerText = "📡 Send Test Webhook Alert";
                alert(res.message);
            })
            .catch(err => {
                btnTestWebhook.disabled = false;
                btnTestWebhook.innerText = "📡 Send Test Webhook Alert";
                alert("Webhook test failed: " + err);
            });
        });
    }

    const btnSyncCisa = document.getElementById("btn-sync-cisa");
    if (btnSyncCisa) {
        btnSyncCisa.addEventListener("click", () => {
            btnSyncCisa.disabled = true;
            btnSyncCisa.innerText = "Downloading CISA KEV Feed...";
            fetch("/api/sync-cisa-kev", { method: "POST" })
                .then(res => res.json())
                .then(res => {
                    btnSyncCisa.disabled = false;
                    btnSyncCisa.innerText = "⚡ Ingest All CISA Known Exploited CVEs";
                    alert(res.message);
                })
                .catch(err => {
                    btnSyncCisa.disabled = false;
                    btnSyncCisa.innerText = "⚡ Ingest All CISA Known Exploited CVEs";
                    alert("CISA KEV Sync error: " + err);
                });
        });
    }

    const btnSyncNvd = document.getElementById("btn-sync-nvd");
    if (btnSyncNvd) {
        btnSyncNvd.addEventListener("click", () => {
            btnSyncNvd.disabled = true;
            btnSyncNvd.innerText = "Syncing NVD Feed...";
            fetch("/api/sync", { method: "POST" })
                .then(res => res.json())
                .then(res => {
                    btnSyncNvd.disabled = false;
                    btnSyncNvd.innerText = "🔄 Manual NVD Cache Sync";
                    alert(res.message);
                })
                .catch(err => {
                    btnSyncNvd.disabled = false;
                    btnSyncNvd.innerText = "🔄 Manual NVD Cache Sync";
                    alert("NVD Sync error: " + err);
                });
        });
    }

    const btnTestEmail = document.getElementById("btn-test-email");
    if (btnTestEmail) {
        btnTestEmail.addEventListener("click", () => {
            btnTestEmail.disabled = true;
            btnTestEmail.innerText = "Sending SMTP Alert...";
            fetch("/api/test-email", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ sender_password: inputSenderPassword.value })
            })
            .then(res => res.json())
            .then(res => {
                btnTestEmail.disabled = false;
                btnTestEmail.innerText = "✉️ Send Test SMTP Alert";
                alert(res.message);
            })
            .catch(err => {
                btnTestEmail.disabled = false;
                btnTestEmail.innerText = "✉️ Send Test SMTP Alert";
                alert("SMTP Test Error: " + err);
            });
        });
    }

    window.exportReport = function(fmt) {
        if (!currentScanData) {
            alert("Please run a scan first before exporting reports.");
            return;
        }
        const statusMsg = document.getElementById("export-status-msg");
        statusMsg.innerText = `Generating ${fmt.toUpperCase()} report...`;

        fetch("/api/export", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ format: fmt, data: currentScanData })
        })
        .then(res => res.json())
        .then(res => {
            if (res.status === "success") {
                statusMsg.innerHTML = `Saved: <a href="/api/download?path=${encodeURIComponent(res.file_path)}" target="_blank" style="color:#6366f1;">${res.file_name}</a>`;
            } else {
                statusMsg.innerText = "Export failed: " + res.message;
            }
        })
        .catch(err => {
            statusMsg.innerText = "Export error: " + err;
        });
    };


    // ==========================================
    // INTERACTIVE MULTI-TURN AI CHAT COPILOT
    // ==========================================
    let chatConversationHistory = [];

    function removeAllTypingIndicators() {
        document.querySelectorAll(".chat-typing-row").forEach(el => el.remove());
    }

    window.sendQuickPrompt = function(promptText) {
        const chatInput = document.getElementById("chat-user-input");
        if (chatInput) {
            chatInput.value = promptText;
            submitChatMessage();
        }
    };

    window.askAiPrompt = function(promptText) {
        const aiNav = document.querySelector('.nav-item[data-target="ai-advisor"]');
        if (aiNav) aiNav.click();
        setTimeout(() => {
            window.sendQuickPrompt(promptText);
        }, 150);
    };

    const btnSendChat = document.getElementById("btn-send-chat");
    if (btnSendChat) {
        btnSendChat.addEventListener("click", submitChatMessage);
    }

    const chatUserInput = document.getElementById("chat-user-input");
    if (chatUserInput) {
        chatUserInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                submitChatMessage();
            }
        });
    }

    const btnClearChat = document.getElementById("btn-clear-chat");
    if (btnClearChat) {
        btnClearChat.addEventListener("click", () => {
            chatConversationHistory = [];
            const box = document.getElementById("chat-thread-box");
            if (box) {
                box.innerHTML = `
                    <div class="chat-msg-row assistant-row">
                        <div class="chat-avatar">🛡️</div>
                        <div class="chat-bubble assistant-bubble">
                            <div class="bubble-header">
                                <strong>WinVulnScope AI Security Copilot</strong>
                                <span class="bubble-badge">Live Telemetry Connected</span>
                            </div>
                            <div class="bubble-text">
                                Conversation cleared. How can I assist you with your system's security, CVE vulnerabilities, or hardening today?
                            </div>
                        </div>
                    </div>
                `;
            }
        });
    }

    function appendMessageBubble(role, text, providerTag = null, isStreaming = false) {
        const box = document.getElementById("chat-thread-box");
        if (!box) return;

        const row = document.createElement("div");
        row.className = `chat-msg-row ${role === 'user' ? 'user-row' : 'assistant-row'}`;

        const avatar = document.createElement("div");
        avatar.className = "chat-avatar";
        avatar.innerText = role === 'user' ? "👤" : "🛡️";

        const bubble = document.createElement("div");
        bubble.className = `chat-bubble ${role === 'user' ? 'user-bubble' : 'assistant-bubble'}`;

        const header = document.createElement("div");
        header.className = "bubble-header";
        header.innerHTML = `
            <strong>${role === 'user' ? 'You' : 'AI Security Copilot'}</strong>
            <span class="bubble-badge">${providerTag || (role === 'user' ? 'Local Operator' : 'Telemetry Context Attached')}</span>
        `;

        const body = document.createElement("div");
        body.className = "bubble-text";

        bubble.appendChild(header);
        bubble.appendChild(body);
        row.appendChild(avatar);
        row.appendChild(bubble);
        box.appendChild(row);
        box.scrollTop = box.scrollHeight;

        if (role === 'assistant' && isStreaming) {
            // Real-time Typewriter Streaming Effect like ChatGPT!
            let currentText = "";
            const raw = text || "";
            const words = raw.split(" ");
            let i = 0;

            function streamNextWord() {
                if (i < words.length) {
                    currentText += (i === 0 ? "" : " ") + words[i];
                    body.innerHTML = formatMarkdownChat(currentText) + '<span class="streaming-cursor" style="display:inline-block; width:8px; height:15px; background:#38bdf8; margin-left:3px; vertical-align:middle; animation:cursorBlink 0.8s infinite;"></span>';
                    box.scrollTop = box.scrollHeight;
                    i++;
                    setTimeout(streamNextWord, Math.min(30, Math.max(10, 300 / words.length)));
                } else {
                    body.innerHTML = formatMarkdownChat(raw);
                    box.scrollTop = box.scrollHeight;
                }
            }
            streamNextWord();
        } else {
            body.innerHTML = formatMarkdownChat(text);
            box.scrollTop = box.scrollHeight;
        }
    }

    function formatMarkdownChat(raw) {
        if (!raw) return "";
        let formatted = raw
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;");

        // Code blocks with syntax highlighting & copy button
        formatted = formatted.replace(/```(?:powershell|bash|sh|cmd|json)?\n?([\s\S]*?)```/g, (match, code) => {
            const cleanCode = code.trim();
            const encoded = encodeURIComponent(cleanCode);
            return `<pre style="position:relative; background:#090d16; border:1px solid #334155; border-radius:8px; padding:0.85rem 1rem; margin:0.75rem 0; color:#38bdf8; font-family:monospace; font-size:0.85rem; overflow-x:auto;"><button class="btn-copy-code" onclick="navigator.clipboard.writeText(decodeURIComponent('${encoded}')).then(() => alert('Script copied to clipboard!'))" style="position:absolute; right:8px; top:8px; padding:0.25rem 0.5rem; font-size:0.75rem; background:#1e293b; color:#38bdf8; border:1px solid #38bdf8; border-radius:4px; cursor:pointer;">📋 Copy Script</button><code>${cleanCode}</code></pre>`;
        });

        // Headings & Markdown elements
        formatted = formatted.replace(/### (.*?)(?:\n|<br>|$)/g, '<h4 style="color:#f87171; margin:0.5rem 0 0.25rem 0;">$1</h4>');
        formatted = formatted.replace(/## (.*?)(?:\n|<br>|$)/g, '<h3 style="color:#a5b4fc; margin:0.6rem 0 0.3rem 0;">$1</h3>');
        formatted = formatted.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
        formatted = formatted.replace(/`([^`]+)`/g, '<code style="background:rgba(255,255,255,0.1); padding:0.15rem 0.35rem; border-radius:4px; font-family:monospace;">$1</code>');
        formatted = formatted.replace(/\n/g, '<br>');

        return formatted;
    }

    function submitChatMessage() {
        const input = document.getElementById("chat-user-input");
        const box = document.getElementById("chat-thread-box");
        const btnSend = document.getElementById("btn-send-chat");
        if (!input || !box) return;

        const text = input.value.trim();
        if (!text) return;

        input.value = "";
        appendMessageBubble("user", text);
        chatConversationHistory.push({ role: "user", content: text });

        // Remove any previous typing indicator and append new one
        removeAllTypingIndicators();

        const typingRow = document.createElement("div");
        typingRow.className = "chat-msg-row assistant-row chat-typing-row";
        typingRow.innerHTML = `
            <div class="chat-avatar">🛡️</div>
            <div class="chat-bubble assistant-bubble">
                <div class="typing-indicator" style="display:flex; align-items:center; gap:6px;">
                    <span style="display:inline-block; width:8px; height:8px; border-radius:50%; background:#a5b4fc;"></span>
                    <strong style="margin-left: 0.5rem; font-size: 0.82rem; color: #a5b4fc;">Copilot is analyzing system telemetry & synthesizing security response...</strong>
                </div>
            </div>
        `;
        box.appendChild(typingRow);
        box.scrollTop = box.scrollHeight;

        if (btnSend) btnSend.disabled = true;

        const providerSelect = document.getElementById("ai-provider-select");
        const apiKeyInput = document.getElementById("ai-api-key-input");
        const activeBadge = document.getElementById("ai-active-provider-badge");

        const provider = providerSelect ? providerSelect.value : "auto";
        const apiKey = apiKeyInput ? apiKeyInput.value.trim() : "";

        fetch("/api/ai-chat", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                messages: chatConversationHistory,
                scan_data: currentScanData,
                provider: provider,
                api_key: apiKey
            })
        })
        .then(res => res.json())
        .then(res => {
            if (btnSend) btnSend.disabled = false;
            removeAllTypingIndicators();

            if (res.status === "success" && res.message) {
                const msg = res.message;
                const replyText = msg.content || "No response received.";
                const providerUsed = msg.provider_used || "AI Copilot";

                chatConversationHistory.push({ role: "assistant", content: replyText });
                appendMessageBubble("assistant", replyText, providerUsed, true);

                if (activeBadge) activeBadge.innerText = `✓ ${providerUsed}`;
            } else {
                appendMessageBubble("assistant", "⚠️ Error communicating with AI provider: " + (res.message || "Unknown error"), "Fallback Engine");
            }
        })
        .catch(err => {
            if (btnSend) btnSend.disabled = false;
            removeAllTypingIndicators();
            appendMessageBubble("assistant", "⚠️ Network error: " + err, "Error");
        });
    }
});
