document.addEventListener('DOMContentLoaded', async () => {
    const domainTxt = document.getElementById('domain-txt');
    const btnDashboard = document.getElementById('btn-dashboard');
    const msgStatus = document.getElementById('msg-status');

    const scoreNum = document.getElementById('score-num');
    const scoreStatusPill = document.getElementById('score-status-pill');

    const countFps = document.getElementById('count-fps');
    const countFpp = document.getElementById('count-fpp');
    const countTps = document.getElementById('count-tps');
    const countTpp = document.getElementById('count-tpp');

    const badgeTraffic = document.getElementById('badge-traffic');

    const labelFingerprint = document.getElementById('label-fingerprint');
    const labelStorageEnv = document.getElementById('label-storage-env');

    let fetching = false;

    function cleanUrl(url) {
        try {
            const parsed = new URL(url);
            let clean = parsed.origin + parsed.pathname;
            if (clean.endsWith('/') && clean.length > parsed.origin.length + 1) {
                clean = clean.slice(0, -1);
            }
            return clean.toLowerCase();
        } catch (e) {
            return url.toLowerCase();
        }
    }

    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url) {
        domainTxt.textContent = "Non-Auditable Area";
        return;
    }

    if (tab.url.startsWith('chrome-extension://')) {
        window.close();
        return;
    }

    const urlObj = new URL(tab.url);
    const cleanDomain = urlObj.hostname.replace('www.', '');
    const cleanUrlStr = cleanUrl(tab.url);
    domainTxt.textContent = cleanDomain;

    async function fetchPrivacyData() {
        if (fetching) {
            console.log("Already fetching.");
            return;
        }
        fetching = true;

        try {
            console.log("Requesting resutls for:", cleanUrlStr);
            const resultsResponse = await fetch(`http://127.0.0.1:8000/results?url=${encodeURIComponent(urlObj)}`);
            const data = await resultsResponse.json();

            chrome.runtime.sendMessage({
                action: "synchronizing_state_popup",
                url: cleanUrlStr,
                rawUrl: tab.url,
                serverStatus: data.status
            }, (response) => {
                fetching = false;
                const statusFinal = (response && response.status) ? response.status : 'loading';
                console.log("Status request completed for", cleanUrlStr, " with result:", statusFinal);

                if (statusFinal === 'loading') {
                    showAnalyzingState();
                } else if (statusFinal === 'success' && data.status === 'success') {
                    
                    msgStatus.style.display = "none";

                    const HEX_PALETTE = {
                        excellent: "#8dcd6f",
                        good:      "#D4F593", 
                        moderate:  "#f9e46b", 
                        risky:     "#fba94c", 
                        critical:  "#FF7070"  
                    };

                    const score = data.privacy_score.web_tracking_score;
                    scoreNum.textContent = score;

                    let scoreColor = HEX_PALETTE.critical; 
                    if (score >= 85.0) {
                        scoreColor = HEX_PALETTE.excellent;
                    } else if (score >= 65.0) {
                        scoreColor = HEX_PALETTE.good;
                    } else if (score >= 45.0) {
                        scoreColor = HEX_PALETTE.moderate;
                    } else if (score >= 25.0) {
                        scoreColor = HEX_PALETTE.risky;
                    }

                    const heroCardElement = document.querySelector('.hero-card');
                    if (heroCardElement) heroCardElement.style.backgroundColor = scoreColor;

                    const totalRequests = data.volumetric_summary.total_http_requests;
                    const totalCookies = data.volumetric_summary.total_cookies;
                    
                    if (document.getElementById('stat-cookies')) {
                        document.getElementById('stat-cookies').textContent = totalCookies;
                    }

                    const summary = data.detailed_cookies_audit.summary;
                    const f1Sess = summary.first_party_session || 0;
                    const f1Pers = summary.first_party_persistent || 0;
                    const f3Sess = summary.third_party_session || 0;
                    const f3Pers = summary.third_party_persistent || 0;

                    if(document.getElementById('cnt-1ps')) document.getElementById('cnt-1ps').textContent = f1Sess;
                    if(document.getElementById('cnt-1pp')) document.getElementById('cnt-1pp').textContent = f1Pers;
                    if(document.getElementById('cnt-3ps')) document.getElementById('cnt-3ps').textContent = f3Sess;
                    if(document.getElementById('cnt-3pp')) document.getElementById('cnt-3pp').textContent = f3Pers;

                    const total = f1Sess + f1Pers + f3Sess + f3Pers;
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

                    const ratioStr = data.third_party_privacy_risks.third_party_traffic_ratio || "0%";
                    const ratioNum = parseFloat(ratioStr.toString().replace('%', ''));

                    badgeTraffic.textContent = ratioStr;

                    const trafficBarFill = document.getElementById('traffic-bar-fill');
                    if (trafficBarFill) {
                        const widthPercentage = Math.min(100, Math.max(0, ratioNum));
                        trafficBarFill.style.width = `${widthPercentage}%`;

                        if (ratioNum === 0) {
                            trafficBarFill.style.backgroundColor = HEX_PALETTE.excellent;
                        } else if (ratioNum < 35.0) {
                            trafficBarFill.style.backgroundColor = HEX_PALETTE.moderate;
                        } else if (ratioNum < 70.0) {
                            trafficBarFill.style.backgroundColor = HEX_PALETTE.risky;
                        } else {
                            trafficBarFill.style.backgroundColor = HEX_PALETTE.critical;
                        }
                    }

                    const leaks = data.browser_environment_leak_checks;
                    const ipLeaks = data.ip_privacy_risks;

                    const hasFingerprint = leaks.canvas_fingerprinting_detected || 
                                           leaks.webgl_fingerprinting_detected || 
                                           leaks.audio_fingerprinting_detected;

                    if (hasFingerprint) {
                        labelFingerprint.textContent = "DETECTED";
                        labelFingerprint.className = "badge highlight-red";
                    } else {
                        labelFingerprint.textContent = "CLEAN";
                        labelFingerprint.className = "badge highlight-green";
                    }

                    const hasStorageOrEnv = leaks.local_storage_tracking_accessed || 
                                            leaks.indexed_db_storage_accessed ||
                                            leaks.hardware_peripherals_enumerated || 
                                            leaks.battery_status_fingerprinting_detected || 
                                            leaks.geolocation_api_requested ||
                                            ipLeaks.webrtc_hardware_ip_leak_risk ||
                                            leaks.system_fonts_enumerated;

                    if (hasStorageOrEnv) {
                        labelStorageEnv.textContent = "DETECTED";
                        labelStorageEnv.className = "badge highlight-red";
                    } else {
                        labelStorageEnv.textContent = "CLEAN";
                        labelStorageEnv.className = "badge highlight-green";
                    }

                    chrome.storage.local.set({ lastAuditedDomain: cleanDomain });
                }
            });

        } catch (error) {
            console.error("[Popup Fetch Exception]", error);
            msgStatus.style.display = "block";
            msgStatus.style.color = "#dc3545"; 
            msgStatus.textContent = "FastAPI backend connection failure.";
        } finally {
            fetching = false;
        }
    }

    function showAnalyzingState() {
        scoreNum.textContent = "--";
        const heroCardElement = document.querySelector('.hero-card');
        if (heroCardElement) heroCardElement.style.backgroundColor = "#F1F3F4";
        scoreNum.style.color = "#ffffff";

        badgeTraffic.textContent = "Analyzing";
        badgeTraffic.style.color = "#4a5f75";
        labelFingerprint.textContent = "Analyzing";
        labelFingerprint.style.color = "#ffffff";
        labelStorageEnv.textContent = "Analyzing";
        labelStorageEnv.style.color = "#ffffff";
    }

    fetchPrivacyData();

    chrome.runtime.onMessage.addListener((message) => {
        if (message.action === "statusUpdated" && message.url === cleanUrlStr) {
            console.log(`[Popup] Notificación de actualización recibida desde Background: ${message.status}`);
            if (message.status === "loading" || message.status === "processing") {
                showAnalyzingState();
            } else {
                fetchPrivacyData();
            }
        }
    });

    btnDashboard.addEventListener('click', () => {
        try {
            chrome.tabs.create({ url: `dashboard.html?url=${encodeURIComponent(urlObj.hostname)}` });
        } catch (e) {
            console.error("Error al abrir el dashboard:", e);
        }
    });
});