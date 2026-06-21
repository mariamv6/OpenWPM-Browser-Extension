document.addEventListener('DOMContentLoaded', async () => {
    const CONFIG = {
        badgeClasses: {
            success: "badge-ui bg-success-custom",
            danger: "badge-ui bg-danger-custom"
        },
        HEX_PALETTE: {
            excellent: "#B3E89B",
            good:      "#D4F593", 
            moderate:  "#FFE68A", 
            risky:     "#FFB370", 
            critical:  "#FF7070"  
        }
    };

    const auditedDomainEl = document.getElementById('audited-domain');
    const loadingOverlay = document.getElementById('loading-overlay');
    const errorContainer = document.getElementById('error-container');
    const errorMessageEl = document.getElementById('error-message');
    const mainContent = document.getElementById('main-content');
    const scoreNum = document.getElementById('score-num');
    const heroCardElement = document.getElementById('hero-card');

    const urlParams = new URLSearchParams(window.location.search);
    const targetDomain = urlParams.get('url');

    if (!targetDomain) {
        showError("No target domain found in dashboard URL parameters. Example: dashboard.html?url=example.com");
        return;
    }

    if (auditedDomainEl) auditedDomainEl.textContent = cleanDomainString(targetDomain);
    
    await executeForensicAudit(targetDomain);

    async function executeForensicAudit(domain) {
        try {
            const response = await fetch(`http://127.0.0.1:8000/results?url=${encodeURIComponent(domain)}`);
            const data = await response.json();

            if (data.status !== 'success') {
                showError(data.message || "The selected URL has not been analyzed by the backend engine yet.");
                return;
            }

            if (loadingOverlay) loadingOverlay.classList.add('hidden');
            if (mainContent) mainContent.classList.remove('hidden');

            if (auditedDomainEl && data.audited_url) {
                auditedDomainEl.textContent = cleanDomainString(data.audited_url);
            }

            renderHeroScore(data.privacy_score.web_tracking_score);

            renderCombinedNetworkBlock(data);

            renderExtendedFingerprintingBlock(data.browser_environment_leak_checks, data.ip_privacy_risks, data.network_and_environment);
            
            renderAdvancedNetworkLists(data.third_party_privacy_risks);
            
            renderCookiesForensicSection(data.detailed_cookies_audit, data.audited_url);

        } catch (error) {
            console.error("[TFM Dashboard Error]", error);
            showError("Critical connection failure. Unable to reach FastAPI backend server.");
        }
    }

    function renderHeroScore(score) {
        if (!scoreNum || !heroCardElement) return;
        scoreNum.textContent = score;

        let scoreColor = CONFIG.HEX_PALETTE.critical; 
        if (score >= 85.0) scoreColor = CONFIG.HEX_PALETTE.excellent;
        else if (score >= 65.0) scoreColor = CONFIG.HEX_PALETTE.good;
        else if (score >= 45.0) scoreColor = CONFIG.HEX_PALETTE.moderate;
        else if (score >= 25.0) scoreColor = CONFIG.HEX_PALETTE.risky;

        heroCardElement.style.backgroundColor = scoreColor;
    }

    function renderCombinedNetworkBlock(data) {
        const totalRequests = data.volumetric_summary.total_http_requests;
        const ratioStr = data.third_party_privacy_risks.third_party_traffic_ratio || "0%";
        const ratioNum = parseFloat(ratioStr.toString().replace('%', ''));

        document.getElementById('stat-requests').textContent = totalRequests;
        document.getElementById('stat-ratio').textContent = ratioStr;

        const trafficBarFill = document.getElementById('traffic-bar-fill');
        if (trafficBarFill) {
            const widthPercentage = Math.min(100, Math.max(0, ratioNum));
            trafficBarFill.style.width = `${widthPercentage}%`;

            if (ratioNum === 0) trafficBarFill.style.backgroundColor = CONFIG.HEX_PALETTE.excellent;
            else if (ratioNum < 35.0) trafficBarFill.style.backgroundColor = CONFIG.HEX_PALETTE.moderate;
            else if (ratioNum < 70.0) trafficBarFill.style.backgroundColor = CONFIG.HEX_PALETTE.risky;
            else trafficBarFill.style.backgroundColor = CONFIG.HEX_PALETTE.critical;
        }
    }

    function renderExtendedFingerprintingBlock(leaks, ipRisks, net) {
        if (!leaks || !ipRisks) return;
        
        const indicators = {
            'leak-canvas': leaks.canvas_fingerprinting_detected,
            'leak-webgl': leaks.webgl_fingerprinting_detected,
            'leak-audio': leaks.audio_fingerprinting_detected,
            'leak-fonts': leaks.system_fonts_enumerated,
            'leak-screen': leaks.screen_size_accessed,
            'leak-color': leaks.color_depth_accessed,
            'leak-hardware': leaks.hardware_peripherals_enumerated,
            'leak-storage': leaks.local_storage_tracking_accessed,
            'leak-battery': leaks.battery_status_fingerprinting_detected,
            'leak-geo': leaks.geolocation_api_requested,
            'leak-webrtc': ipRisks.webrtc_hardware_ip_leak_risk,
            'leak-iplookup': ipRisks.http_ip_lookup_api_detected,
            'leak-ua': (net && net.user_agent && net.user_agent.trim() !== ""),
            'leak-accept': (net && net.http_accept && net.http_accept.trim() !== ""),
            'leak-browser': (net && net.browser && net.browser.trim() !== ""),
            'leak-os': (net && net.operating_system && net.operating_system.trim() !== "")

        };

        for (const [id, isDetected] of Object.entries(indicators)) {
            const element = document.getElementById(id);
            if (!element) continue;

            if (isDetected) {
                element.textContent = "DETECTED";
                element.className = CONFIG.badgeClasses.danger;
            } else {
                element.textContent = "CLEAN";
                element.className = CONFIG.badgeClasses.success;
            }
        }
    }

    function renderAdvancedNetworkLists(privacyRisks) {
        if (!privacyRisks) return;
        
        const trackersListEl = document.getElementById('list-trackers');
        if (trackersListEl) {
            trackersListEl.innerHTML = '';
            const trackers = privacyRisks.potential_trackers_domains_intercepted || [];
            if (trackers.length === 0) {
                trackersListEl.innerHTML = `<li class="empty-list">No commercial tracking domains matched.</li>`;
            } else {
                trackers.forEach(domain => {
                    const li = document.createElement('li');
                    li.className = "tracker-item";
                    li.textContent = domain;
                    trackersListEl.appendChild(li);
                });
            }
        }

        const cnameBadge = document.getElementById('leak-cname');
        if (cnameBadge) {
            const cnames = privacyRisks.cname_cloaking_hidden_trackers || [];
            if (cnames.length === 0) {
                cnameBadge.textContent = "CLEAN / NO EVASION";
                cnameBadge.className = "badge-ui bg-success-custom";
            } else {
                cnameBadge.textContent = `${cnames.length} EVASION VECTORS`;
                cnameBadge.className = "badge-ui bg-danger-custom";
            }
        }
    }

    function renderCookiesForensicSection(detailedCookiesAudit, auditedUrl) {
        const tbody = document.getElementById('cookies-tbody');
        if (!tbody) return;
        tbody.innerHTML = '';

        if (!detailedCookiesAudit || !detailedCookiesAudit.summary) {
            tbody.innerHTML = `<tr><td colspan="5" class="empty-list" style="text-align:center; padding:30px;">Invalid or telemetry cookies packet missing.</td></tr>`;
            return;
        }

        const summary = detailedCookiesAudit.summary;
        const cookiesList = detailedCookiesAudit.cookies_list || [];

        const f1Sess = summary.first_party_session || 0;
        const f1Pers = summary.first_party_persistent || 0;
        const f3Sess = summary.third_party_session || 0;
        const f3Pers = summary.third_party_persistent || 0;

        if(document.getElementById('cnt-1ps')) document.getElementById('cnt-1ps').textContent = f1Sess;
        if(document.getElementById('cnt-1pp')) document.getElementById('cnt-1pp').textContent = f1Pers;
        if(document.getElementById('cnt-3ps')) document.getElementById('cnt-3ps').textContent = f3Sess;
        if(document.getElementById('cnt-3pp')) document.getElementById('cnt-3pp').textContent = f3Pers;

        const total = f1Sess + f1Pers + f3Sess + f3Pers;
        const totalCookiesEl = document.getElementById('stat-cookies');
        if (totalCookiesEl) totalCookiesEl.textContent = total;

        const rings = {
            'ring-1ps': f1Sess,
            'ring-1pp': f1Pers,
            'ring-3ps': f3Sess,
            'ring-3pp': f3Pers
        };

        let currentOffset = 0;
        for (const [ringId, count] of Object.entries(rings)) {
            const el = document.getElementById(ringId);
            if (!el) continue;

            if (total === 0 || count === 0) {
                el.setAttribute('stroke-dasharray', `0 100`);
                el.setAttribute('stroke-dashoffset', `0`);
                continue;
            }

            const percentage = (count / total) * 100;
            el.setAttribute('stroke-dasharray', `${percentage} 100`);
            el.setAttribute('stroke-dashoffset', `${-currentOffset}`);
            currentOffset += percentage;
        }

        if (cookiesList.length === 0) {
            tbody.innerHTML = `<tr><td colspan="5" class="empty-list" style="text-align:center; padding:30px;">No persistent or session cookies were dropped.</td></tr>`;
            return;
        }

        let immortalCount = 0;
        let httponlyMissingCount = 0;
        let secureMissingCount = 0;
        let maxLifespanSeconds = 0;
        let hasImmortalExpiry = false;

        const baseHost = cleanDomainString(auditedUrl);

        cookiesList.forEach(cookie => {
            if (cookie.is_immortal_evasion === true) {
                immortalCount++;
            }

            if (!cookie.is_http_only && !cookie.httpOnly) {
            httponlyMissingCount++;
            }

            if (!cookie.is_secure_encrypted && !cookie.secure) {
                secureMissingCount++;
            }

            if (cookie.expiry) {
                if (cookie.expiry.startsWith('9999')) {
                    hasImmortalExpiry = true;
                } else {
                    const expiryDate = new Date(cookie.expiry);
                    const diffSeconds = Math.floor((expiryDate.getTime() - Date.now()) / 1000);
                    if (diffSeconds > maxLifespanSeconds) {
                        maxLifespanSeconds = diffSeconds;
                    }
                }
            }

            const tr = document.createElement('tr');
            
            let is3p = cookie.party_type === "third_party";

            if (!cookie.party_type && cookie.domain) {
                const cookieDomain = cookie.domain.toLowerCase().replace(/^\./, '');
                if (baseHost && !baseHost.includes(cookieDomain) && !cookieDomain.includes(baseHost)) {
                    is3p = true; 
                }
            }

            let isPersistent = cookie.lifecycle === "persistent";

            const contextBadgeHTML = `<span class="badge-ui ${is3p ? 'bg-danger-custom' : 'bg-success-custom'}">${is3p ? 'Third-Party' : 'First-Party'}</span>`;
            const lifespanBadgeHTML = `<span class="badge-ui ${isPersistent ? 'bg-danger-custom' : 'bg-success-custom'}">${isPersistent ? 'Persistent' : 'Session'}</span>`;

            let policyFlags = [];
            if (cookie.is_secure_encrypted || cookie.secure) policyFlags.push("Secure");
            if (cookie.is_http_only || cookie.httpOnly) policyFlags.push("HttpOnly");
            const policiesText = policyFlags.length > 0 ? policyFlags.join(" | ") : "None";

            tr.innerHTML = `
                <td class="mono-cell">${escapeHtml(cookie.domain || cookie.host)}</td>
                <td class="mono-cell" style="font-weight:600;">${escapeHtml(cookie.name)}</td>
                <td>${contextBadgeHTML}</td>
                <td>${lifespanBadgeHTML}</td>
                <td class="mono-cell" style="color:#6c757d;">${policiesText}</td>
            `;
            tbody.appendChild(tr);
        });

        // Actualizar los marcadores de la Card de Evasión Inmortal
        const statImmortalEl = document.getElementById('stat-immortal');
        const statLifespanEl = document.getElementById('stat-lifespan');

        if (document.getElementById('cnt-httponly-missing')) document.getElementById('cnt-httponly-missing').textContent = httponlyMissingCount;
        if (document.getElementById('cnt-secure-missing')) document.getElementById('cnt-secure-missing').textContent = secureMissingCount;
        
        if (statImmortalEl) statImmortalEl.textContent = immortalCount;
        
        if (statLifespanEl) {
            if (hasImmortalExpiry) {
                statLifespanEl.textContent = "Immortal";
            } else if (maxLifespanSeconds <= 0) {
                statLifespanEl.textContent = "Session Only";
            } else {
                const days = Math.round(maxLifespanSeconds / 86400);
                if (days >= 365) {
                    const years = Math.round(days / 365);
                    statLifespanEl.textContent = `~${years} ${years === 1 ? 'Year' : 'Years'}`;
                } else if (days === 0) {
                    const hours = Math.round(maxLifespanSeconds / 3600);
                    statLifespanEl.textContent = `${hours > 0 ? hours : 1} Hours`;
                } else {
                    statLifespanEl.textContent = `${days} Days`;
                }
            }
        }
    }

    function showError(message) {
        if (loadingOverlay) loadingOverlay.classList.add('hidden');
        if (mainContent) mainContent.classList.add('hidden');
        if (errorContainer) errorContainer.classList.remove('hidden');
        if (errorMessageEl) errorMessageEl.textContent = message;
    }

    function cleanDomainString(urlStr) {
        if (!urlStr) return "";
        let clean = urlStr.toLowerCase().trim();
        clean = clean.replace(/^(https?:\/\/)?(www\.)?/, '');
        clean = clean.split('/')[0];
        return clean;
    }

    function escapeHtml(str) {
        if (!str) return '';
        return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
    }
});