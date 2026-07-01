// ui/web/static/js/app.js

document.addEventListener("DOMContentLoaded", () => {
    // Global State
    let currentScanData = null;
    let activeFilter = "all";
    let inventorySubTab = "software";
    
    // Cache DOM Elements
    const navItems = document.querySelectorAll(".nav-item");
    const viewPanels = document.querySelectorAll(".view-panel");
    const pageTitle = document.getElementById("page-title");
    const pageDesc = document.getElementById("page-desc");
    const globalModeBadge = document.getElementById("global-mode-badge");
    
    // --- Navigation System ---
    navItems.forEach(item => {
        item.addEventListener("click", (e) => {
            e.preventDefault();
            const target = item.getAttribute("data-target");
            
            // Switch navigation active state
            navItems.forEach(nav => nav.classList.remove("active"));
            item.classList.add("active");
            
            // Switch active panel view
            viewPanels.forEach(panel => panel.classList.remove("active"));
            document.getElementById(`view-${target}`).classList.add("active");
            
            // Update Page Headers
            updateHeaderDetails(target);
        });
    });

    function getProductIcon(name) {
        if (!name) return "⚙️";
        const n = name.toLowerCase();
        if (n.includes("chrome") || n.includes("google")) return "🌐";
        if (n.includes("spotify")) return "🎵";
        if (n.includes("winrar") || n.includes("rar")) return "📦";
        if (n.includes("spooler") || n.includes("print")) return "🖨️";
        if (n.includes("msmq") || n.includes("message")) return "✉️";
        if (n.includes("windows") || n.includes("os") || n.includes("operating")) return "🪟";
        if (n.includes("log4j") || n.includes("apache")) return "🪵";
        if (n.includes("office") || n.includes("word") || n.includes("excel")) return "📄";
        return "⚙️";
    }

    function updateHeaderDetails(view) {
        if (view === "dashboard") {
            pageTitle.innerText = "Security Dashboard";
            pageDesc.innerText = "Overview of your system's current exposure";
        } else if (view === "scan") {
            pageTitle.innerText = "Vulnerability Assessment Scanner";
            pageDesc.innerText = "Initiate passive scans and analyze security alerts";
        } else if (view === "inventory") {
            pageTitle.innerText = "System Environment Profile";
            pageDesc.innerText = "Details of installed apps, hotfixes, and services";
        } else if (view === "settings") {
            pageTitle.innerText = "Hardening & Settings Panel";
            pageDesc.innerText = "Manage notifications, background audits, and sync NVD feeds";
        }
    }

    // --- Tab-Switching on Scanner Start ---
    document.querySelectorAll(".trigger-scan-view").forEach(btn => {
        btn.addEventListener("click", () => {
            // Trigger tab navigation programmatically
            document.querySelector('.nav-item[data-target="scan"]').click();
        });
    });

    // --- Configuration Bindings ---
    const checkSimMode = document.getElementById("setting-sim-mode");
    const inputMockPath = document.getElementById("setting-mock-path");
    const inputExportDir = document.getElementById("setting-export-dir");
    const inputApiKey = document.getElementById("setting-api-key");
    
    const checkToastEnabled = document.getElementById("setting-toast-enabled");
    const checkEmailEnabled = document.getElementById("setting-email-enabled");
    const inputSmtpServer = document.getElementById("setting-smtp-server");
    const inputSmtpPort = document.getElementById("setting-smtp-port");
    const inputSenderEmail = document.getElementById("setting-sender-email");
    const inputSenderPassword = document.getElementById("setting-sender-password");
    const inputReceiverEmail = document.getElementById("setting-receiver-email");
    
    const checkBgEnabled = document.getElementById("setting-bg-enabled");
    const inputBgInterval = document.getElementById("setting-bg-interval");
    const checkDailyReport = document.getElementById("setting-daily-report");
    const inputDailyTime = document.getElementById("setting-daily-time");
    
    const btnSaveSettings = document.getElementById("btn-save-settings");
    const settingsStatusMsg = document.getElementById("settings-status-msg");

    // Fetch config values initially
    fetchSettings();

    function fetchSettings() {
        fetch("/api/profile")
            .then(res => res.json())
            .then(config => {
                checkSimMode.checked = config.simulation_mode;
                inputMockPath.value = config.mock_file_path || "";
                inputExportDir.value = config.export_dir || "";
                inputApiKey.value = config.nvd_api_key || "";
                
                checkToastEnabled.checked = config.notifications.desktop_enabled;
                checkEmailEnabled.checked = config.notifications.email_enabled;
                inputSmtpServer.value = config.notifications.smtp_server || "";
                inputSmtpPort.value = config.notifications.smtp_port || "";
                inputSenderEmail.value = config.notifications.sender_email || "";
                inputSenderPassword.value = config.notifications.sender_password || "";
                inputReceiverEmail.value = config.notifications.receiver_email || "";
                
                checkBgEnabled.checked = config.background_scan.enabled;
                inputBgInterval.value = config.background_scan.interval_minutes || "";
                checkDailyReport.checked = config.background_scan.daily_report_enabled;
                inputDailyTime.value = config.background_scan.daily_report_time || "";
                
                // Update global header badge
                if (config.simulation_mode) {
                    globalModeBadge.innerText = "Simulation Mode";
                    globalModeBadge.style.borderColor = "rgba(99, 102, 241, 0.3)";
                    globalModeBadge.style.color = "#a5b4fc";
                } else {
                    globalModeBadge.innerText = "Live System Scan";
                    globalModeBadge.style.borderColor = "rgba(249, 115, 22, 0.3)";
                    globalModeBadge.style.color = "#fdba74";
                }
            })
            .catch(err => console.error("Failed to load settings:", err));
    }

    btnSaveSettings.addEventListener("click", () => {
        const payload = {
            simulation_mode: checkSimMode.checked,
            mock_file_path: inputMockPath.value,
            export_dir: inputExportDir.value,
            nvd_api_key: inputApiKey.value,
            notifications: {
                desktop_enabled: checkToastEnabled.checked,
                email_enabled: checkEmailEnabled.checked,
                smtp_server: inputSmtpServer.value,
                smtp_port: inputSmtpPort.value ? parseInt(inputSmtpPort.value) : 587,
                sender_email: inputSenderEmail.value,
                sender_password: inputSenderPassword.value,
                receiver_email: inputReceiverEmail.value
            },
            background_scan: {
                enabled: checkBgEnabled.checked,
                interval_minutes: inputBgInterval.value ? parseInt(inputBgInterval.value) : 2,
                daily_report_enabled: checkDailyReport.checked,
                daily_report_time: inputDailyTime.value
            }
        };

        settingsStatusMsg.innerText = "Saving settings...";
        settingsStatusMsg.style.color = "var(--text-muted)";

        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        })
        .then(res => res.json())
        .then(data => {
            if (data.status === "success") {
                settingsStatusMsg.innerText = "Settings successfully applied!";
                settingsStatusMsg.style.color = "var(--color-mitigated)";
                fetchSettings(); // Refresh view
                setTimeout(() => settingsStatusMsg.innerText = "", 3000);
            } else {
                settingsStatusMsg.innerText = "Failed to save configurations.";
                settingsStatusMsg.style.color = "var(--color-critical)";
            }
        })
        .catch(err => {
            settingsStatusMsg.innerText = "Network error. Try again.";
            settingsStatusMsg.style.color = "var(--color-critical)";
            console.error(err);
        });
    });

    // --- Manual NVD Sync ---
    const btnSyncNvd = document.getElementById("btn-sync-nvd");
    btnSyncNvd.addEventListener("click", () => {
        if (!confirm("Initiating NVD Sync queries security database APIs. This might take up to 2 minutes depending on connection speeds. Proceed?")) {
            return;
        }
        
        btnSyncNvd.disabled = true;
        btnSyncNvd.innerText = "🔄 Syncing NVD API...";
        
        fetch("/api/sync", { method: "POST" })
        .then(res => res.json())
        .then(data => {
            alert(data.message);
        })
        .catch(err => {
            alert("NVD sync failed. Check server logs or connection state.");
            console.error(err);
        })
        .finally(() => {
            btnSyncNvd.disabled = false;
            btnSyncNvd.innerText = "🔄 Manual NVD Cache Sync";
        });
    });

    // --- SMTP Connection Test ---
    const btnTestEmail = document.getElementById("btn-test-email");
    btnTestEmail.addEventListener("click", () => {
        btnTestEmail.disabled = true;
        btnTestEmail.innerText = "✉️ Sending Test Email...";
        
        const payload = {
            sender_password: inputSenderPassword.value
        };
        
        fetch("/api/test-email", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        })
        .then(res => res.json())
        .then(data => {
            alert(data.message);
        })
        .catch(err => {
            alert("Failed to send test email. Review server logs and SMTP configurations.");
            console.error(err);
        })
        .finally(() => {
            btnTestEmail.disabled = false;
            btnTestEmail.innerText = "✉️ Send Test Connection Alert";
        });
    });

    // --- SYSTEM INVENTORY TAB ROUTING ---
    const subTabs = document.querySelectorAll(".sub-tab");
    const tableWrappers = document.querySelectorAll(".inventory-table-wrapper");
    const inventorySearch = document.getElementById("inventory-search");
    
    subTabs.forEach(tab => {
        tab.addEventListener("click", () => {
            subTabs.forEach(t => t.classList.remove("active"));
            tab.classList.add("active");
            
            inventorySubTab = tab.getAttribute("data-sub");
            
            tableWrappers.forEach(wrap => wrap.classList.remove("active"));
            document.getElementById(`inv-${inventorySubTab}`).classList.add("active");
            
            // Run empty filter on switch
            filterInventoryTable();
        });
    });

    inventorySearch.addEventListener("keyup", () => {
        filterInventoryTable();
    });

    function filterInventoryTable() {
        const query = inventorySearch.value.toLowerCase();
        const activeTable = document.querySelector(`.inventory-table-wrapper.active tbody`);
        const rows = activeTable.querySelectorAll("tr");
        
        rows.forEach(row => {
            const cells = row.querySelectorAll("td");
            let match = false;
            cells.forEach(cell => {
                if (cell.innerText.toLowerCase().includes(query)) {
                    match = true;
                }
            });
            if (row.classList.contains("tbl-placeholder")) {
                row.style.display = ""; // Always show placeholder if it is the only row
            } else {
                row.style.display = match ? "" : "none";
            }
        });
    }

    // --- SCAN ASSESSMENT & PROGRESS ENGINE ---
    const btnStartScan = document.getElementById("btn-start-scan");
    const progressBox = document.getElementById("scan-progress-box");
    const progressFill = document.getElementById("scan-progress-fill");
    const progressPercentage = document.getElementById("scan-progress-percentage");
    const progressStatus = document.getElementById("scan-progress-status");
    const findingsListContainer = document.getElementById("findings-list-container");
    const exportCard = document.getElementById("export-card");

    btnStartScan.addEventListener("click", () => {
        // 1. Prepare UI
        btnStartScan.disabled = true;
        progressBox.style.display = "flex";
        exportCard.style.display = "none";
        progressFill.style.width = "0%";
        progressPercentage.innerText = "0%";
        progressStatus.innerText = "Spawning scanning process...";
        findingsListContainer.innerHTML = `<p class="placeholder-text">Scan in progress... Please wait.</p>`;
        
        // 2. Start progress simulator loop
        let currentProgress = 0;
        let scanComplete = false;
        let responseData = null;
        
        const steps = [
            { limit: 20, text: "Step 1: Querying system environment and OS registry..." },
            { limit: 50, text: "Step 2: Enumerating installed software registry nodes..." },
            { limit: 75, text: "Step 3: Querying WMI for security patches and hotfixes..." },
            { limit: 90, text: "Step 4: Mapping inventory against cached CVE database..." }
        ];

        const progressInterval = setInterval(() => {
            if (currentProgress < 90) {
                currentProgress += 1;
                progressFill.style.width = `${currentProgress}%`;
                progressPercentage.innerText = `${currentProgress}%`;
                
                // Determine current status text
                for (let i = 0; i < steps.length; i++) {
                    if (currentProgress <= steps[i].limit) {
                        progressStatus.innerText = steps[i].text;
                        break;
                    }
                }
            }
            
            // Check if backend completed and we reached our boundary
            if (scanComplete && currentProgress >= 90) {
                clearInterval(progressInterval);
                finishScanProgress(responseData);
            }
        }, 50);

        // 3. Dispatch AJAX scan query
        fetch("/api/scan", { method: "POST" })
        .then(res => {
            if (!res.ok) throw new Error("HTTP error " + res.status);
            return res.json();
        })
        .then(data => {
            responseData = data;
            scanComplete = true;
        })
        .catch(err => {
            clearInterval(progressInterval);
            btnStartScan.disabled = false;
            progressStatus.innerText = "Scan failed.";
            progressStatus.style.color = "var(--color-critical)";
            findingsListContainer.innerHTML = `<p class="placeholder-text" style="color: var(--color-critical);">Assessment failed: ${err.message}</p>`;
            console.error(err);
        });
    });

    function finishScanProgress(data) {
        let progress = 90;
        progressStatus.innerText = "Compiling assessments & mitigations...";
        
        const finishInterval = setInterval(() => {
            if (progress < 100) {
                progress += 2;
                progressFill.style.width = `${progress}%`;
                progressPercentage.innerText = `${progress}%`;
            } else {
                clearInterval(finishInterval);
                progressStatus.innerText = "Assessment complete!";
                currentScanData = data;
                
                // Render UI components
                setTimeout(() => {
                    progressBox.style.display = "none";
                    btnStartScan.disabled = false;
                    exportCard.style.display = "block";
                    renderScanResults(data);
                }, 800);
            }
        }, 30);
    }

    function renderScanResults(data) {
        const vulns = data.vulnerabilities || [];
        const counts = data.summary.counts || {};
        
        // 1. Update stats on Dashboard
        document.getElementById("stat-critical").innerText = counts.Critical || 0;
        document.getElementById("stat-high").innerText = counts.High || 0;
        document.getElementById("stat-medium").innerText = counts.Medium || 0;
        document.getElementById("stat-low").innerText = counts.Low || 0;
        document.getElementById("stat-mitigated").innerText = counts.Mitigated || 0;
        
        // 2. Update System Snapshot details
        const os = data.os || {};
        document.getElementById("snap-os-name").innerText = os.os_name || "Windows";
        document.getElementById("snap-os-build").innerText = os.build || "-";
        document.getElementById("snap-os-arch").innerText = os.architecture || "64-bit";
        document.getElementById("snap-sw-count").innerText = (data.software || []).length;
        document.getElementById("snap-patch-count").innerText = (data.patches || []).length;
        document.getElementById("snap-svc-count").innerText = (data.services || []).length;
        
        // 3. Render Dashboard Recent Alerts List
        const dashVulnSummary = document.getElementById("dash-vuln-summary");
        if (vulns.length === 0) {
            dashVulnSummary.innerHTML = `<p class="placeholder-text" style="color: var(--color-mitigated);">✓ Congratulations! No vulnerabilities detected on this system.</p>`;
        } else {
            dashVulnSummary.innerHTML = "";
            vulns.slice(0, 5).forEach(v => {
                const badgeClass = v.status === "Mitigated" ? "mitigated" : v.cvss_severity.toLowerCase();
                const badgeLabel = v.status === "Mitigated" ? "Mitigated" : v.cvss_severity;
                const icon = getProductIcon(v.component);
                
                const item = document.createElement("div");
                item.className = "dash-vuln-item";
                item.innerHTML = `
                    <div class="dash-vuln-left">
                        <span class="badge-tiny ${badgeClass}">${badgeLabel}</span>
                        <div class="dash-vuln-info">
                            <h4>${icon} ${v.component} <span style="font-size: 0.8rem; color: var(--text-muted); font-weight: normal;">(${v.cve_id})</span></h4>
                        </div>
                    </div>
                    <div class="vuln-item-score">${v.cvss_score}</div>
                `;
                item.addEventListener("click", () => {
                    showVulnerabilityModal(v);
                });
                dashVulnSummary.appendChild(item);
            });
        }
        
        // 4. Render main Scan page list
        populateScanFindingsList(vulns);
        
        // 5. Populate tables in System Inventory
        populateInventoryTables(data);
    }

    function populateScanFindingsList(vulns) {
        findingsListContainer.innerHTML = "";
        
        if (vulns.length === 0) {
            findingsListContainer.innerHTML = `<p class="placeholder-text" style="color: var(--color-mitigated);">✓ System is secure. No vulnerability matches found.</p>`;
            return;
        }
        
        // Sort active first, then mitigated
        vulns.forEach((v, index) => {
            // Apply filtering logic
            let display = "flex";
            if (activeFilter === "Mitigated") {
                display = v.status === "Mitigated" ? "flex" : "none";
            } else if (activeFilter !== "all") {
                display = (v.cvss_severity === activeFilter && v.status === "Active") ? "flex" : "none";
            }
            
            const card = document.createElement("div");
            card.className = "vuln-item-card";
            card.style.display = display;
            card.setAttribute("data-severity", v.cvss_severity);
            card.setAttribute("data-status", v.status);
            
            const badgeClass = v.status === "Mitigated" ? "mitigated" : v.cvss_severity.toLowerCase();
            const badgeLabel = v.status === "Mitigated" ? "Mitigated" : v.cvss_severity;
            const icon = getProductIcon(v.component);
            
            card.innerHTML = `
                <div class="vuln-item-left">
                    <span class="badge-sev ${badgeClass}">${badgeLabel}</span>
                    <div class="vuln-item-details">
                        <h4>${icon} ${v.component} <span style="font-size: 0.85rem; color: var(--text-muted); font-weight: normal;">(${v.cve_id})</span></h4>
                        <p>Installed Version: <strong>${v.installed_version}</strong></p>
                    </div>
                </div>
                <div class="vuln-item-score">${v.cvss_score}</div>
            `;
            
            card.addEventListener("click", () => {
                showVulnerabilityModal(v);
            });
            
            findingsListContainer.appendChild(card);
        });
    }

    // Filter Trigger function
    window.filterFindings = (severity) => {
        activeFilter = severity;
        const chips = document.querySelectorAll(".filter-chip");
        chips.forEach(chip => chip.classList.remove("active"));
        event.target.classList.add("active");
        
        if (currentScanData) {
            populateScanFindingsList(currentScanData.vulnerabilities);
        }
    };

    function populateInventoryTables(data) {
        // Populate Software
        const tSoftware = document.getElementById("table-body-software");
        tSoftware.innerHTML = "";
        (data.software || []).forEach(sw => {
            const row = document.createElement("tr");
            row.innerHTML = `
                <td><strong>${sw.name}</strong></td>
                <td>${sw.version}</td>
                <td>${sw.publisher || "-"}</td>
            `;
            tSoftware.appendChild(row);
        });
        
        // Populate Hotfixes
        const tHotfixes = document.getElementById("table-body-hotfixes");
        tHotfixes.innerHTML = "";
        if ((data.patches || []).length === 0) {
            tHotfixes.innerHTML = `<tr><td colspan="3" class="tbl-placeholder">No KB hotfixes enumerated. System might lack updates or WMI is restricted.</td></tr>`;
        } else {
            data.patches.forEach(p => {
                const row = document.createElement("tr");
                row.innerHTML = `
                    <td><code>${p.id}</code></td>
                    <td>${p.description || "-"}</td>
                    <td>${p.installed_on || "-"}</td>
                `;
                tHotfixes.appendChild(row);
            });
        }
        
        // Populate Services
        const tServices = document.getElementById("table-body-services");
        tServices.innerHTML = "";
        (data.services || []).forEach(s => {
            const row = document.createElement("tr");
            row.innerHTML = `
                <td><code>${s.name}</code></td>
                <td>${s.display_name}</td>
                <td><span style="color: var(--color-mitigated); font-weight: bold;">${s.status}</span></td>
            `;
            tServices.appendChild(row);
        });
        
        // Refresh filter
        filterInventoryTable();
    }

    // --- DETAILED ROOT CAUSE ANALYSES MODAL ---
    const modal = document.getElementById("vuln-modal");
    const modalClose = document.getElementById("btn-close-modal");
    const mCveId = document.getElementById("modal-cve-id");
    const mSeverity = document.getElementById("modal-severity");
    const mScore = document.getElementById("modal-score");
    const mStatus = document.getElementById("modal-status");
    const mComponent = document.getElementById("modal-component");
    const mDesc = document.getElementById("modal-desc");
    const mCweIdName = document.getElementById("modal-cwe-id-name");
    const mCweDesc = document.getElementById("modal-cwe-desc");
    const mCweEdu = document.querySelector("#modal-cwe-edu span");
    const mMitList = document.getElementById("modal-mit-list");

    modalClose.addEventListener("click", () => {
        modal.classList.remove("active");
    });
    
    window.addEventListener("click", (e) => {
        if (e.target === modal) {
            modal.classList.remove("active");
        }
    });

    function showVulnerabilityModal(v) {
        mCveId.innerText = v.cve_id;
        
        // Severity settings
        mSeverity.innerText = v.status === "Mitigated" ? "Mitigated" : v.cvss_severity;
        mSeverity.className = "badge " + (v.status === "Mitigated" ? "mitigated" : v.cvss_severity.toLowerCase());
        
        mScore.innerText = `CVSS Base: ${v.cvss_score}`;
        
        let statusText = "Active vulnerability";
        if (v.status === "Mitigated") {
            statusText = `Mitigated on this system by Hotfix ${v.mitigated_by}`;
            mStatus.style.color = "var(--color-mitigated)";
        } else {
            mStatus.style.color = "var(--color-critical)";
        }
        mStatus.innerText = statusText;
        
        mComponent.innerHTML = `<strong>${v.component}</strong> (Installed Version: ${v.installed_version})`;
        mDesc.innerText = v.description;
        
        // CWE details
        mCweIdName.innerText = `${v.cwe_id || "CWE-Unknown"}: ${v.cwe_name || "Generic Weakness"}`;
        mCweDesc.innerText = v.cwe_description || "No CWE weakness details stored.";
        mCweEdu.innerText = v.cwe_educational_notes || "Understand general memory management, bounds checks, and input filters.";
        
        // Mitigations Checklist
        mMitList.innerHTML = "";
        const mits = v.mitigations || [];
        
        mits.forEach(m => {
            const item = document.createElement("div");
            item.className = "mit-item";
            
            let html = `
                <h5>${m.type}</h5>
                <p>${m.guidance}</p>
                <span class="source">Source Reference: ${m.source}</span>
            `;
            
            if (m.reference_url) {
                html += `<a href="${m.reference_url}" target="_blank" class="advisory-link">View Security Advisory &rarr;</a>`;
            }
            
            item.innerHTML = html;
            mMitList.appendChild(item);
        });
        
        // Open Modal
        modal.classList.add("active");
    }

    // --- REPORT EXPORTS API HANDLER ---
    window.exportReport = (format) => {
        if (!currentScanData) {
            alert("No scan data available. Run a system scan first.");
            return;
        }
        
        const exportStatusMsg = document.getElementById("export-status-msg");
        exportStatusMsg.innerText = `Compiling ${format.toUpperCase()} report...`;
        exportStatusMsg.style.color = "var(--text-muted)";
        
        const payload = {
            format: format,
            data: currentScanData
        };
        
        fetch("/api/export", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        })
        .then(res => res.json())
        .then(data => {
            if (data.status === "success") {
                exportStatusMsg.innerHTML = `Report exported! <a href="/api/download?path=${encodeURIComponent(data.file_path)}" style="color: var(--primary); font-weight: bold;">Download ${data.file_name}</a>`;
                exportStatusMsg.style.color = "var(--color-mitigated)";
            } else {
                exportStatusMsg.innerText = `Export failed: ${data.message}`;
                exportStatusMsg.style.color = "var(--color-critical)";
            }
        })
        .catch(err => {
            exportStatusMsg.innerText = "Network export error.";
            exportStatusMsg.style.color = "var(--color-critical)";
            console.error(err);
        });
    };
});
