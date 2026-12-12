/*
 * ==================================================================================
 * GPL MODS GLOBAL JAVASCRIPT
 * ==================================================================================
 * Table of Contents:
 * 0.  Global Error Interceptor
 * 1.  Document Ready Initializer (with Try/Catch Safety)
 * 2.  Homepage 2-Tier Tab Navigation
 * 3.  Star Rating System
 * 4.  VPN Detection System (Multi-API)
 * 5.  Search Bar Handler (Dynamic Animation & Suggestions)
 * 6.  Search History & Suggestions
 * 7.  Global Header Coordinator & Mutual Exclusion Manager
 * 8.  Mobile Navigation Handler
 * 9.  Global Popup Coordinator, Policy Banner & PWA Sequence
 * 10. Floating Dual-Source Music Player with Timeline
 * 11. Smart Audio Handler
 * 12. Notifications & PWA Service Worker Bridge
 * 13. Newsletter Form Handler
 * 14. Reusable Social Carousel Logic
 * 15. Global Custom Select Dropdowns
 * 16. Custom Multi-Language Engine (via DeepL API)
 * ==================================================================================
 */

console.log("GPL Mods main.js is loading...");

/**
 * ==================================================================================
 * 0. GLOBAL ERROR INTERCEPTOR
 * Shows a diagnostic modal for unexpected runtime failures and unhandled promises.
 * ==================================================================================
 */
(() => {
    const recentErrors = new Map();
    let activeAlert = false;

    const ignoredErrorText = [
        'script error',
        'err_blocked_by_client',
        'cashfree',
        'interrupted by a call to pause',
        'play() request was interrupted'
    ];

    function shouldIgnore(value) {
        const text = String(value || '').toLowerCase();
        return ignoredErrorText.some(item => text.includes(item));
    }

    function stringifyLog(data) {
        return Object.entries(data)
            .map(([key, value]) => `${key}: ${typeof value === 'object' ? JSON.stringify(value, null, 2) : value}`)
            .join('\n');
    }

    function getModal() {
        let modal = document.getElementById('gpl-diagnostic-modal');
        if (modal) return modal;

        if (!document.body) return null;

        const style = document.createElement('style');
        style.textContent = `
            #gpl-diagnostic-modal { display: none; position: fixed; inset: 0; z-index: 10000; align-items: center; justify-content: center; padding: 20px; background: rgba(0, 0, 0, .82); backdrop-filter: blur(6px); }
            #gpl-diagnostic-modal.is-visible { display: flex; }
            #gpl-diagnostic-modal .gpl-diagnostic-card { width: min(680px, 100%); max-height: min(760px, 92vh); overflow: auto; padding: 28px; color: #fff; background: #1a1a1a; border: 1px solid #552020; border-top: 4px solid #ff3333; border-radius: 12px; box-shadow: 0 18px 60px rgba(0, 0, 0, .7); text-align: left; }
            #gpl-diagnostic-modal h2 { margin: 0 0 10px; color: #ff5555; font-size: 1.45rem; }
            #gpl-diagnostic-modal p { margin: 0 0 18px; color: #c0c0c0; line-height: 1.55; }
            #gpl-diagnostic-modal textarea { width: 100%; min-height: 230px; padding: 14px; resize: vertical; color: #e8e8e8; background: #0a0a0a; border: 1px solid #444; border-radius: 8px; font: 12px/1.5 Consolas, monospace; }
            #gpl-diagnostic-modal .gpl-diagnostic-actions { display: flex; gap: 10px; margin-top: 16px; }
            #gpl-diagnostic-modal button { flex: 1; padding: 11px 14px; border: 0; border-radius: 7px; cursor: pointer; font-weight: 700; display: inline-flex; align-items: center; justify-content: center; gap: 6px; }
            #gpl-diagnostic-modal .gpl-copy { color: #fff; background: #2563eb; transition: background 0.2s ease; }
            #gpl-diagnostic-modal .gpl-copy:hover { background: #1d4ed8; }
            #gpl-diagnostic-modal .gpl-download { color: #0a0a0a; background: #ffd700; transition: background 0.2s ease; }
            #gpl-diagnostic-modal .gpl-download:hover { background: #e6c200; }
            #gpl-diagnostic-modal .gpl-close { color: #fff; background: #444; }
            #gpl-diagnostic-modal .gpl-close:hover { background: #555; }
            @media (max-width: 520px) { #gpl-diagnostic-modal .gpl-diagnostic-actions { flex-direction: column; } }
        `;
        document.head.appendChild(style);

        modal = document.createElement('div');
        modal.id = 'gpl-diagnostic-modal';
        modal.setAttribute('role', 'alertdialog');
        modal.setAttribute('aria-modal', 'true');
        modal.innerHTML = `
            <div class="gpl-diagnostic-card">
                <h2 id="gpl-diagnostic-title">Application Error Detected</h2>
                <p id="gpl-diagnostic-message">An unexpected error occurred. Copy or download the diagnostic log and attach it to a support ticket.</p>
                <textarea id="gpl-diagnostic-log" readonly aria-label="Diagnostic log"></textarea>
                <div class="gpl-diagnostic-actions">
                    <button type="button" class="gpl-copy" id="gpl-diagnostic-copy"><i class="fas fa-copy"></i> Copy Log</button>
                    <button type="button" class="gpl-download" id="gpl-diagnostic-download"><i class="fas fa-download"></i> Download .txt</button>
                    <button type="button" class="gpl-close" id="gpl-diagnostic-close">Close</button>
                </div>
            </div>
        `;
        document.body.appendChild(modal);

        const close = () => {
            modal.classList.remove('is-visible');
            document.body.style.overflow = '';
            activeAlert = false;
        };
        modal.querySelector('#gpl-diagnostic-close').addEventListener('click', close);
        modal.addEventListener('click', event => {
            if (event.target === modal) close();
        });
        modal.querySelector('#gpl-diagnostic-copy').addEventListener('click', () => {
            const textarea = modal.querySelector('#gpl-diagnostic-log');
            const log = textarea.value;
            const btn = modal.querySelector('#gpl-diagnostic-copy');
            const setCopied = () => {
                const orig = btn.innerHTML;
                btn.innerHTML = '<i class="fas fa-check"></i> Copied!';
                btn.style.background = '#16a34a';
                setTimeout(() => {
                    btn.innerHTML = orig;
                    btn.style.background = '#2563eb';
                }, 2000);
            };

            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(log).then(setCopied).catch(() => {
                    textarea.select();
                    document.execCommand('copy');
                    setCopied();
                });
            } else {
                textarea.select();
                document.execCommand('copy');
                setCopied();
            }
        });
        modal.querySelector('#gpl-diagnostic-download').addEventListener('click', () => {
            const log = modal.querySelector('#gpl-diagnostic-log').value;
            const blob = new Blob([log], { type: 'text/plain;charset=utf-8' });
            const link = document.createElement('a');
            link.href = URL.createObjectURL(blob);
            link.download = `gplmods-error-${new Date().toISOString().replace(/[:.]/g, '-')}.txt`;
            link.click();
            URL.revokeObjectURL(link.href);
        });
        return modal;
    }

    window.showDynamicAlert = function (type, title, message, errorData = {}) {
        const log = stringifyLog({
            Type: type || 'Error',
            ...errorData,
            URL: errorData.URL || window.location.href,
            Browser: errorData.Browser || navigator.userAgent,
            Time: errorData.Time || new Date().toISOString()
        });
        const fingerprint = `${title}|${errorData.Message || errorData.Reason || message}`;
        const lastShown = recentErrors.get(fingerprint) || 0;
        if (Date.now() - lastShown < 30000 || activeAlert) return;
        recentErrors.set(fingerprint, Date.now());

        const modal = getModal();
        if (!modal) return;
        modal.querySelector('#gpl-diagnostic-title').textContent = title || 'Application Error Detected';
        modal.querySelector('#gpl-diagnostic-message').textContent = message || 'An unexpected error occurred.';
        modal.querySelector('#gpl-diagnostic-log').value = log;
        modal.classList.add('is-visible');
        document.body.style.overflow = 'hidden';
        activeAlert = true;
    };

    window.onerror = function (message, source, lineno, colno, error) {
        if (shouldIgnore(message)) return false;
        setTimeout(() => window.showDynamicAlert(
            'Runtime Error',
            'Application Crash Detected',
            'An unexpected error occurred on this page. Download the log and send it with a support ticket.',
            { Message: message, File: source, Line: lineno, Column: colno, Stack: error?.stack || 'No stack trace available' }
        ), 0);
        return false;
    };

    window.addEventListener('unhandledrejection', event => {
        const reason = event.reason;
        const reasonText = reason?.message || String(reason || 'Unknown rejection reason');
        if (shouldIgnore(reasonText)) return;
        setTimeout(() => window.showDynamicAlert(
            'Unhandled Promise Rejection',
            'Background Task Failed',
            'A background process failed. Download the log and send it with a support ticket if the problem continues.',
            { Reason: reasonText, Stack: reason?.stack || 'No stack trace available' }
        ), 0);
    });
})();

// ==================================================================================
// 1. DOCUMENT READY INITIALIZER
// ==================================================================================
document.addEventListener('DOMContentLoaded', () => {
    console.log("DOM loaded. Running initializers...");

    const runInitializers = async () => {
        try { initializeMobileMenu(); } catch (e) { console.error("Mobile Menu Error:", e); }
        try { initializeStarRatings(); } catch (e) { console.error("Star Ratings Error:", e); }
        try { initializeHomepageTabs(); } catch (e) { console.error("Homepage Tabs Error:", e); }
        try { initializeSmartAudioHandler(); } catch (e) { console.error("Smart Audio Error:", e); }
        try { initializePolicyBanner(); } catch (e) { console.error("Policy Banner Error:", e); }
        try { initializeMusicPlayer(); } catch (e) { console.error("Music Player Error:", e); }
        try { initializeNewsletter(); } catch (e) { console.error("Newsletter Error:", e); }
        try { initializeNotificationsAndPWA(); } catch (e) { console.error("PWA/Notif Error:", e); }
        try { window.GplVpnCheckPromise = initializeVpnDetector(); } catch (e) { console.error("VPN Detector Error:", e); }
        try { await initializeSearchBar(); } catch (e) { console.error("Search Bar Error:", e); }
        try { initializeLanguageSystem(); } catch (e) { console.error("Language System Error:", e); }
        try { initializeSocialCarousels(); } catch (e) { console.error("Carousel Error:", e); }
        console.log("All initializers finished.");
    };

    runInitializers();
});

/**
 * ==================================================================================
 * 2. HOMEPAGE 2-TIER TAB NAVIGATION
 * Handles main tabs and iOS sub-tabs
 * ==================================================================================
 */
function initializeHomepageTabs() {
    const mainTabNav = document.getElementById('main-tabs-nav');
    const iosSubTabsContainer = document.getElementById('ios-sub-tabs-container');
    const iosTabNav = document.getElementById('ios-tabs-nav');

    if (!mainTabNav) return;

    const allTabContents = document.querySelectorAll('.tab-content');
    const mainTabHighlight = document.getElementById('main-tab-highlight');
    const iosTabHighlight = document.getElementById('ios-tab-highlight');

    // Helper to animate the golden pill
    function moveHighlight(targetTab, highlightElement) {
        if (!targetTab || !highlightElement) return;
        requestAnimationFrame(() => {
            highlightElement.style.width = `${targetTab.offsetWidth}px`;
            highlightElement.style.transform = `translateX(${targetTab.offsetLeft}px)`;
        });
    }

    // Generic setup function for a tab row
    function setupTabGroup(navElement, highlightElement, isMainGroup) {
        if (!navElement) return;
        const tabButtons = navElement.querySelectorAll('.tab-button');
        const initialActiveTab = navElement.querySelector('.tab-button.active');
        if (initialActiveTab) moveHighlight(initialActiveTab, highlightElement);

        tabButtons.forEach(button => {
            button.addEventListener('click', () => {
                const targetTabId = button.dataset.tab;

                // Update active classes
                tabButtons.forEach(btn => btn.classList.remove('active'));
                button.classList.add('active');
                moveHighlight(button, highlightElement);

                // Logic for Main Tabs vs Sub Tabs
                if (isMainGroup) {
                    if (window.switchFeaturedCouncil) {
                        window.switchFeaturedCouncil(targetTabId);
                    }
                    if (targetTabId === 'ios') {
                        // Open iOS sub-tabs, default to Jailed
                        if (iosSubTabsContainer) iosSubTabsContainer.style.display = 'block';
                        const defaultSubTab = iosTabNav.querySelector('[data-tab="ios-jailed"]');
                        iosTabNav.querySelectorAll('.tab-button').forEach(btn => btn.classList.remove('active'));
                        defaultSubTab.classList.add('active');
                        moveHighlight(defaultSubTab, iosTabHighlight);

                        allTabContents.forEach(content => content.classList.remove('active'));
                        document.getElementById('ios-jailed-mods').classList.add('active');
                    } else {
                        // Standard tab clicked, hide sub-tabs
                        if (iosSubTabsContainer) iosSubTabsContainer.style.display = 'none';
                        allTabContents.forEach(content => content.classList.remove('active'));
                        const targetContent = document.getElementById(`${targetTabId}-mods`);
                        if (targetContent) targetContent.classList.add('active');
                    }
                } else {
                    // Sub-tab clicked (Jailed or Jailbroken)
                    allTabContents.forEach(content => content.classList.remove('active'));
                    const targetContent = document.getElementById(`${targetTabId}-mods`);
                    if (targetContent) targetContent.classList.add('active');
                }

                button.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' });
            });
        });
    }

    // Initialize both groups
    setupTabGroup(mainTabNav, mainTabHighlight, true);
    setupTabGroup(iosTabNav, iosTabHighlight, false);

    // Keep highlights perfectly sized on window resize
    window.addEventListener('resize', () => {
        const activeMain = mainTabNav.querySelector('.tab-button.active');
        if (activeMain) moveHighlight(activeMain, mainTabHighlight);

        if (iosTabNav && iosSubTabsContainer.style.display === 'block') {
            const activeIos = iosTabNav.querySelector('.tab-button.active');
            if (activeIos) moveHighlight(activeIos, iosTabHighlight);
        }
    });
}

/**
 * ==================================================================================
 * 3. STAR RATING SYSTEM
 * ==================================================================================
 */
function initializeStarRatings() {
    const allRatingContainers = document.querySelectorAll('.star-rating');
    allRatingContainers.forEach(container => {
        const rating = parseFloat(container.dataset.rating);
        if (isNaN(rating)) return;

        const stars = container.querySelectorAll('.star');
        const fullStars = Math.floor(rating);
        const partialStarPercentage = (rating % 1) * 100;

        for (let i = 0; i < fullStars; i++) {
            if (stars[i]) stars[i].classList.add('filled');
        }

        if (fullStars < 5 && partialStarPercentage > 0 && stars[fullStars]) {
            const partialStar = stars[fullStars];
            partialStar.style.setProperty('--fill-percentage', `${partialStarPercentage}%`);
            partialStar.classList.add('partial');
        }
    });
}

/**
 * ==================================================================================
 * 4. VPN DETECTION SYSTEM (Multi-API Reliable Detection Method)
 * ==================================================================================
 */
async function initializeVpnDetector() {
    const vpnModal = document.getElementById('vpn-modal-container');
    const understoodBtn = document.getElementById('understoodVpnBtn');
    const exemptPaths = ['/membership', '/login', '/register', '/signup'];

    // 1. Check if they already dismissed it
    if (!vpnModal || !understoodBtn || exemptPaths.includes(window.location.pathname) || localStorage.getItem('gplmods_vpn_dismissed') === 'true') {
        return;
    }

    try {
        // 2. Use multiple VPN detection APIs for higher reliability
        const isVpnDetected = await checkVpnStatus();

        if (isVpnDetected) {
            console.log("VPN/Proxy/Datacenter IP Detected.");

            // Show the modal
            const showVpnModal = () => {
                vpnModal.style.display = 'flex';
                vpnModal.classList.add('show');

                setTimeout(() => {
                    const contentBox = vpnModal.querySelector('.policy-modal-content');
                    if (contentBox) contentBox.classList.add('active');
                }, 10);
            };
            if (window.GplModalCoordinator) window.GplModalCoordinator.show('vpn', showVpnModal);
            else showVpnModal();
        } else {
            console.log("Clean IP detected. No VPN active.");
        }
    } catch (error) {
        console.error("VPN detection error:", error);
    }

    // 3. Handle the "Understood!" Button Click and Confetti
    understoodBtn.addEventListener('click', () => {
        localStorage.setItem('gplmods_vpn_dismissed', 'true');

        const contentBox = vpnModal.querySelector('.policy-modal-content');
        if (contentBox) contentBox.classList.remove('active');

        setTimeout(() => {
            vpnModal.classList.remove('show');
            vpnModal.style.display = 'none';
            if (window.GplModalCoordinator) window.GplModalCoordinator.complete('vpn');
        }, 300);

        // Trigger the Colorful Party Popper (Confetti) Effect!
        const duration = 2000;
        const end = Date.now() + duration;

        (function frame() {
            confetti({
                particleCount: 5,
                angle: 60,
                spread: 55,
                origin: { x: 0 },
                colors: ['#FFD700', '#c0c0c0', '#2196F3', '#e53935', '#43a047']
            });
            confetti({
                particleCount: 5,
                angle: 120,
                spread: 55,
                origin: { x: 1 },
                colors: ['#FFD700', '#c0c0c0', '#2196F3', '#e53935', '#43a047']
            });

            if (Date.now() < end) {
                requestAnimationFrame(frame);
            }
        }());
    });
}

/**
 * Check VPN status via backend API (vpnapi.io + DB Cache)
 */
async function checkVpnStatus() {
    try {
        const response = await fetch('/api/check-vpn');
        if (response.ok) {
            const data = await response.json();
            console.log("VPN Check API response:", data);
            if (data && data.success && data.isVpn) {
                console.log("VPN/Proxy detected for IP:", data.ip, "Security details:", data.security);
                return true;
            }
        }
    } catch (error) {
        console.warn("VPN detection API request failed:", error);
    }

    return false;
}
/**
 * ==================================================================================
 * 5. SEARCH BAR HANDLER (DYNAMIC ANIMATION & SUGGESTIONS)
 * ==================================================================================
 */
async function initializeSearchBar() {
    const searchInput = document.getElementById('searchInput');
    const suggestionsBox = document.getElementById('searchSuggestions');
    const searchHistoryBox = document.getElementById('searchHistory');
    const searchBar = document.getElementById('animatedSearchBar');

    if (!searchInput) return;

    // --- 1. Focus & Blur Handling ---
    let blurTimeout;
    const searchClearBtn = document.getElementById('searchClearBtn');

    function updateClearBtnVisibility() {
        if (!searchClearBtn) return;
        searchClearBtn.style.display = searchInput.value.trim().length > 0 ? 'flex' : 'none';
    }

    searchInput.addEventListener('focus', () => {
        if (window.GPLHeaderCoordinator) window.GPLHeaderCoordinator.closeAll('search');
        if (searchBar) searchBar.classList.add('active');
        updateClearBtnVisibility();
        // Only show history if the input is empty
        if (searchInput.value.trim() === '') {
            displaySearchHistory();
        }
    });

    searchInput.addEventListener('blur', () => {
        // Use a timeout to allow clicks inside the dropdown to register first
        blurTimeout = setTimeout(() => {
            if (searchBar) searchBar.classList.remove('active');
            if (suggestionsBox) suggestionsBox.style.display = 'none';
            if (searchHistoryBox) searchHistoryBox.style.display = 'none';
        }, 200);
    });

    if (searchClearBtn) {
        searchClearBtn.addEventListener('click', (e) => {
            e.preventDefault();
            searchInput.value = '';
            updateClearBtnVisibility();
            if (suggestionsBox) suggestionsBox.style.display = 'none';
            displaySearchHistory();
            searchInput.focus();
        });
    }

    // --- 2. Live Typing (Input Handling) ---
    searchInput.addEventListener('input', () => {
        updateClearBtnVisibility();
        const query = searchInput.value.trim();
        if (query.length > 1) {
            fetchAndDisplaySuggestions(query);
            if (searchHistoryBox) searchHistoryBox.style.display = 'none';
        } else {
            if (suggestionsBox) suggestionsBox.style.display = 'none';
            if (query.length === 0) displaySearchHistory(); // Show history again if cleared
        }
    });

    // --- 3. Form Submission Handling ---
    if (searchBar) {
        const searchForm = searchBar.querySelector('form');
        if (searchForm) {
            searchForm.addEventListener('submit', (e) => {
                const query = searchInput.value.trim();
                if (query) {
                    saveSearchTerm(normalizeSearchTerm(query));
                }
            });
        }
    }

    // --- 4. Keyboard "Enter" Handling ---
    searchInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === 'Go' || e.key === 'Search') {
            const query = searchInput.value.trim();
            if (query) {
                saveSearchTerm(normalizeSearchTerm(query));
            }
        }
    });

    // --- 5. IMPORTANT FIX: Handle Clicks INSIDE the Dropdown ---
    // Mousedown fires before blur, ensuring the click is registered
    const handleDropdownClick = (e) => {
        const deleteBtn = e.target.closest('.delete-history-btn');
        if (deleteBtn) {
            e.preventDefault();
            e.stopPropagation();
            clearTimeout(blurTimeout);
            const termToDelete = deleteBtn.getAttribute('data-delete-history');
            if (termToDelete) {
                let history = getSearchHistory();
                history = history.filter(item => item.toLowerCase() !== termToDelete.toLowerCase());
                localStorage.setItem(SEARCH_HISTORY_KEY, JSON.stringify(history));
                displaySearchHistory();
                searchInput.focus();
            }
            return;
        }

        const clearAllBtn = e.target.closest('#clearAllSearchHistory');
        if (clearAllBtn) {
            e.preventDefault();
            e.stopPropagation();
            clearTimeout(blurTimeout);
            localStorage.removeItem(SEARCH_HISTORY_KEY);
            if (searchHistoryBox) searchHistoryBox.style.display = 'none';
            searchInput.focus();
            return;
        }

        const link = e.target.closest('a');
        if (link) {
            // Cancel the blur timeout so the box doesn't disappear
            clearTimeout(blurTimeout);

            try {
                const url = new URL(link.href);
                const queryParam = url.searchParams.get('q');
                if (queryParam) {
                    saveSearchTerm(queryParam);
                }
            } catch (err) {
                saveSearchTerm(link.textContent);
            }
        }
    };

    if (suggestionsBox) {
        suggestionsBox.addEventListener('mousedown', handleDropdownClick);
    }
    if (searchHistoryBox) {
        searchHistoryBox.addEventListener('mousedown', handleDropdownClick);
    }


    // --- 6. Dynamic Typing Animation ---
    let searchTerms = ["Search for mods..."];
    try {
        const response = await fetch('/api/trending-searches');
        if (response.ok) {
            const trending = await response.json();
            if (Array.isArray(trending) && trending.length > 0) {
                if (trending.length === 1 && trending[0] === 'No Mods Found') {
                    searchTerms = ["No Mods Found"];
                } else {
                    searchTerms = trending.map(term => term === 'No Mods Found' ? term : `${term}...`);
                }
            } else {
                searchTerms = ["No Mods Found"];
            }
        }
    } catch (error) {
        console.error("Could not fetch trending searches:", error);
        searchTerms = ["No Mods Found"];
    }

    const themeColors = ["var(--gold)", "var(--silver)"];
    let termIndex = 0, letterIndex = 0, currentTerm = '', isDeleting = false, typingTimeout;
    let colorIndex = 0;

    function typeAnimation() {
        if (document.activeElement === searchInput) return;
        const fullTerm = searchTerms[termIndex] || "Search...";

        if (isDeleting) {
            currentTerm = fullTerm.substring(0, letterIndex - 1);
            letterIndex--;
        } else {
            currentTerm = fullTerm.substring(0, letterIndex + 1);
            letterIndex++;
        }

        searchInput.placeholder = currentTerm;
        let typeSpeed = isDeleting ? 60 : 120;

        if (!isDeleting && letterIndex === fullTerm.length) {
            isDeleting = true;
            typeSpeed = 1500;
        } else if (isDeleting && letterIndex === 0) {
            isDeleting = false;
            termIndex = (termIndex + 1) % searchTerms.length;
            colorIndex++;
            searchInput.style.setProperty('--placeholder-color', themeColors[colorIndex % 2]);
            typeSpeed = 300;
        }
        typingTimeout = setTimeout(typeAnimation, typeSpeed);
    }

    searchInput.style.setProperty('--placeholder-color', 'var(--gold)');
    typeAnimation();

    searchInput.addEventListener('focus', () => {
        clearTimeout(typingTimeout);
        searchInput.placeholder = "Search for mods...";
        searchInput.style.setProperty('--placeholder-color', 'var(--silver)');
    });

    searchInput.addEventListener('blur', () => {
        if (searchInput.value === '') {
            searchInput.placeholder = "";
            letterIndex = 0;
            isDeleting = false;
            termIndex = (termIndex + 1) % searchTerms.length;
            typeAnimation();
        }
    });
}

/**
 * ==================================================================================
 * 6. SEARCH HISTORY & SUGGESTIONS
 * ==================================================================================
 */
var SEARCH_HISTORY_KEY = window.SEARCH_HISTORY_KEY || 'gplmods_search_history';
var MAX_HISTORY_ITEMS = window.MAX_HISTORY_ITEMS || 5;

function getSearchHistory() {
    const historyJSON = localStorage.getItem(SEARCH_HISTORY_KEY);
    return historyJSON ? JSON.parse(historyJSON) : [];
}

function normalizeSearchTerm(term) {
    return term.replace(/\s+/g, ' ').trim();
}

function saveSearchTerm(term) {
    const normalized = normalizeSearchTerm(term);
    if (!normalized) return;

    let history = getSearchHistory();
    history = history.filter(item => item.toLowerCase() !== normalized.toLowerCase());
    history.unshift(normalized);
    if (history.length > MAX_HISTORY_ITEMS) history.pop();
    localStorage.setItem(SEARCH_HISTORY_KEY, JSON.stringify(history));
}

function displaySearchHistory() {
    const history = getSearchHistory();
    const historyBox = document.getElementById('searchHistory');
    const suggestionsBox = document.getElementById('searchSuggestions');
    if (!historyBox) return;

    historyBox.innerHTML = '';
    if (history.length > 0) {
        const header = document.createElement('div');
        header.style.cssText = 'display: flex; justify-content: space-between; align-items: center; padding: 8px 14px 6px; border-bottom: 1px solid rgba(255,255,255,0.08);';
        header.innerHTML = `
            <h4 style="margin: 0; font-size: 0.85em; color: var(--silver); text-transform: uppercase; letter-spacing: 0.5px;">Recent Searches</h4>
            <button type="button" id="clearAllSearchHistory" style="background: none; border: none; color: var(--gold); font-size: 0.76em; cursor: pointer; padding: 2px 6px; font-weight: 600; transition: opacity 0.2s;">Clear All</button>
        `;
        historyBox.appendChild(header);

        const list = document.createElement('ul');
        list.style.cssText = 'margin: 0; padding: 4px 0; list-style: none;';
        history.forEach(term => {
            const listItem = document.createElement('li');
            listItem.style.cssText = 'display: flex; justify-content: space-between; align-items: center; padding: 4px 12px; transition: background 0.15s;';
            listItem.innerHTML = `
                <a href="/search?q=${encodeURIComponent(term)}" style="flex: 1; text-decoration: none; color: var(--white); font-size: 0.9em; padding: 4px 0; display: block;">
                    <i class="fas fa-history" style="color: var(--silver); margin-right: 8px; font-size: 0.8em;"></i>${safeEscapeHtml(term)}
                </a>
                <button type="button" class="delete-history-btn" data-delete-history="${safeEscapeHtml(term)}" title="Remove from history" style="background: none; border: none; color: var(--silver); font-size: 1.1em; cursor: pointer; padding: 2px 6px; line-height: 1; opacity: 0.65; transition: opacity 0.2s;">&times;</button>
            `;
            list.appendChild(listItem);
        });
        historyBox.appendChild(list);
        historyBox.style.display = 'block';
        if (suggestionsBox) suggestionsBox.style.display = 'none';
    } else {
        historyBox.style.display = 'none';
    }
}

function safeEscapeHtml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function safeCompactNum(num) {
    const n = Number(num) || 0;
    try {
        return Intl.NumberFormat('en-US', { notation: "compact", maximumFractionDigits: 1 }).format(n);
    } catch (e) {
        return n >= 1000 ? (n / 1000).toFixed(1) + 'k' : n;
    }
}

function getClientSuggestionPlatformBadge(mod) {
    if (mod.platformLabel && mod.platformColor && mod.platformBg) {
        return {
            label: mod.platformLabel,
            color: mod.platformColor,
            bg: mod.platformBg,
            border: mod.platformBorder || 'transparent'
        };
    }
    const cat = (mod.category || '').toLowerCase().trim();
    const platArr = Array.isArray(mod.platforms) ? mod.platforms.map(p => String(p).toLowerCase().trim()) : [];

    if (cat === 'ios-jailed' || cat === 'ios-ipa' || cat === 'ipa' || platArr.some(p => p.includes('ipa') || p.includes('jailed'))) {
        return { label: 'iOS (IPA)', color: '#60a5fa', bg: 'rgba(0, 122, 255, 0.15)', border: 'rgba(0, 122, 255, 0.35)' };
    }
    if (cat === 'ios-jailbroken' || cat === 'ios-deb' || cat === 'deb' || platArr.some(p => p.includes('deb') || p.includes('jailbroken'))) {
        return { label: 'iOS (DEB)', color: '#fb923c', bg: 'rgba(251, 146, 60, 0.15)', border: 'rgba(251, 146, 60, 0.35)' };
    }
    if (cat === 'android' || platArr.some(p => p.includes('android'))) {
        return { label: 'Android', color: '#3ddc84', bg: 'rgba(61, 220, 132, 0.15)', border: 'rgba(61, 220, 132, 0.35)' };
    }
    if (cat === 'windows' || platArr.some(p => p.includes('windows') || p.includes('win'))) {
        return { label: 'Windows', color: '#38bdf8', bg: 'rgba(0, 164, 239, 0.15)', border: 'rgba(0, 164, 239, 0.35)' };
    }
    if (cat === 'wordpress' || platArr.some(p => p.includes('wordpress') || p.includes('wp'))) {
        return { label: 'WordPress', color: '#38bdf8', bg: 'rgba(33, 117, 155, 0.18)', border: 'rgba(33, 117, 155, 0.4)' };
    }
    if (cat === 'mac' || cat === 'macos' || platArr.some(p => p.includes('mac'))) {
        return { label: 'macOS', color: '#c084fc', bg: 'rgba(192, 132, 252, 0.15)', border: 'rgba(192, 132, 252, 0.35)' };
    }
    if (cat === 'linux' || platArr.some(p => p.includes('linux'))) {
        return { label: 'Linux', color: '#f59e0b', bg: 'rgba(245, 158, 11, 0.15)', border: 'rgba(245, 158, 11, 0.35)' };
    }
    if (cat.startsWith('ios')) {
        return { label: 'iOS', color: '#60a5fa', bg: 'rgba(0, 122, 255, 0.15)', border: 'rgba(0, 122, 255, 0.35)' };
    }
    return { label: (cat || 'Global').toUpperCase().replace(/-/g, ' '), color: 'var(--gold, #ffd700)', bg: 'rgba(255, 215, 0, 0.12)', border: 'rgba(255, 215, 0, 0.3)' };
}

async function fetchAndDisplaySuggestions(query) {
    const suggestionsBox = document.getElementById('searchSuggestions');
    if (!suggestionsBox) return;

    try {
        const response = await fetch(`/api/search/suggestions?q=${encodeURIComponent(query)}`);
        if (!response.ok) throw new Error('Network error');
        const data = await response.json();
        suggestionsBox.innerHTML = '';

        const mods = (data && data.mods) ? data.mods : [];
        const users = (data && data.users) ? data.users : [];
        const categories = (data && data.categories) ? data.categories : [];
        const community = (data && data.community) ? data.community : [];
        const legacyNames = Array.isArray(data) ? data : ((data && data.names) ? data.names : []);

        const hasResults = mods.length > 0 || users.length > 0 || categories.length > 0 || community.length > 0 || legacyNames.length > 0;

        if (!hasResults) {
            suggestionsBox.innerHTML = `
                <div class="suggestion-empty" style="padding: 16px 20px; text-align: center; color: var(--silver); font-size: 0.9em;">
                    <i class="fas fa-search" style="margin-right: 6px; color: var(--gold);"></i> No Mods Found for "<strong>${safeEscapeHtml(query)}</strong>"
                    <div style="margin-top: 6px;">
                        <a href="/search?q=${encodeURIComponent(query)}" style="color: var(--gold); text-decoration: underline; font-weight: 600;">Press Enter to search all mods &amp; users &rarr;</a>
                    </div>
                </div>
            `;
            suggestionsBox.style.display = 'block';
            return;
        }

        let containerHtml = '';

        // 1. Categories / Quick Navigation
        if (categories.length > 0) {
            containerHtml += `<div class="suggestion-header" style="padding: 8px 16px 4px; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 1px; color: var(--gold); font-weight: 700; border-bottom: 1px solid rgba(255,255,255,0.06); background: rgba(0,0,0,0.35);"><i class="fas fa-compass" style="margin-right: 6px;"></i> Quick Links</div>`;
            categories.forEach(cat => {
                containerHtml += `
                    <a href="${cat.url}" class="suggestion-item suggestion-cat" style="display: flex; align-items: center; gap: 12px; padding: 9px 16px; color: var(--white); text-decoration: none; border-bottom: 1px solid rgba(255,255,255,0.04); transition: background 0.15s ease;">
                        <div style="width: 28px; height: 28px; border-radius: 6px; background: rgba(255,215,0,0.15); border: 1px solid rgba(255,215,0,0.3); display: flex; align-items: center; justify-content: center; color: var(--gold); flex-shrink: 0;">
                            <i class="${cat.icon || 'fas fa-link'}" style="font-size: 0.85em;"></i>
                        </div>
                        <div style="flex-grow: 1; font-weight: 600; font-size: 0.88em;">${cat.name}</div>
                        <span style="font-size: 0.7em; color: var(--silver); background: rgba(255,255,255,0.06); padding: 2px 7px; border-radius: 4px; text-transform: uppercase;">Direct</span>
                    </a>
                `;
            });
        }

        // 2. Mods & Apps
        if (mods.length > 0) {
            containerHtml += `<div class="suggestion-header" style="padding: 8px 16px 4px; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 1px; color: var(--gold); font-weight: 700; border-bottom: 1px solid rgba(255,255,255,0.06); background: rgba(0,0,0,0.35);"><i class="fas fa-cubes" style="margin-right: 6px;"></i> Mods &amp; Apps</div>`;
            mods.forEach(mod => {
                const escapedQuery = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const regex = new RegExp(escapedQuery, 'gi');
                const boldedTitle = safeEscapeHtml(mod.name).replace(regex, (match) => `<b>${match}</b>`);
                const platInfo = getClientSuggestionPlatformBadge(mod);
                containerHtml += `
                    <a href="${mod.url}" class="suggestion-item suggestion-mod" style="display: flex; align-items: center; gap: 12px; padding: 9px 16px; color: var(--white); text-decoration: none; border-bottom: 1px solid rgba(255,255,255,0.04); transition: background 0.15s ease;">
                        <img src="${mod.iconUrl || '/images/default-app-icon.png'}" alt="${safeEscapeHtml(mod.name)}" style="width: 34px; height: 34px; border-radius: 8px; object-fit: cover; background: #000; border: 1px solid rgba(255,215,0,0.25); flex-shrink: 0;" onerror="this.onerror=null; this.src='/images/default-app-icon.png';">
                        <div style="flex-grow: 1; min-width: 0;">
                            <div style="font-weight: 600; font-size: 0.9em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--white);">${boldedTitle}</div>
                            <div style="display: flex; gap: 8px; align-items: center; font-size: 0.72em; color: var(--silver); margin-top: 2px;">
                                <span style="background: ${platInfo.bg}; color: ${platInfo.color}; border: 1px solid ${platInfo.border}; padding: 1px 7px; border-radius: 4px; font-weight: 700; font-size: 0.74em; letter-spacing: 0.3px; display: inline-flex; align-items: center;">${safeEscapeHtml(platInfo.label)}</span>
                                ${mod.isVariant ? `<span style="background: rgba(168, 85, 247, 0.18); color: #c084fc; border: 1px solid rgba(168, 85, 247, 0.4); padding: 1px 6px; border-radius: 4px; font-weight: 700; font-size: 0.74em; display: inline-flex; align-items: center; gap: 4px;"><i class="fas fa-code-branch" style="font-size: 0.75em;"></i> Variant</span>` : ''}
                                ${mod.isMaster ? `<span style="background: rgba(255, 215, 0, 0.15); color: var(--gold); border: 1px solid rgba(255, 215, 0, 0.35); padding: 1px 6px; border-radius: 4px; font-weight: 700; font-size: 0.74em; display: inline-flex; align-items: center; gap: 4px;"><i class="fas fa-crown" style="font-size: 0.75em;"></i> Master</span>` : ''}
                                ${mod.developer ? `<span title="Developer"><i class="fas fa-laptop-code" style="font-size: 0.85em;"></i> ${safeEscapeHtml(mod.developer)}</span>` : ''}
                                <span><i class="fas fa-download" style="font-size: 0.85em;"></i> ${safeCompactNum(mod.downloads || 0)}</span>
                            </div>
                        </div>
                    </a>
                `;
            });
        }

        // 3. Creators & Members
        if (users.length > 0) {
            containerHtml += `<div class="suggestion-header" style="padding: 8px 16px 4px; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 1px; color: #46b5e8; font-weight: 700; border-bottom: 1px solid rgba(255,255,255,0.06); background: rgba(0,0,0,0.35);"><i class="fas fa-users" style="margin-right: 6px;"></i> Creators &amp; Members</div>`;
            users.forEach(u => {
                const escapedQuery = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const regex = new RegExp(escapedQuery, 'gi');
                const boldedUser = safeEscapeHtml(u.username).replace(regex, (match) => `<b>${match}</b>`);
                containerHtml += `
                    <a href="${u.url}" class="suggestion-item suggestion-user" style="display: flex; align-items: center; gap: 12px; padding: 9px 16px; color: var(--white); text-decoration: none; border-bottom: 1px solid rgba(255,255,255,0.04); transition: background 0.15s ease;">
                        <img src="${u.avatarUrl || '/images/default-avatar.png'}" alt="${safeEscapeHtml(u.username)}" style="width: 32px; height: 32px; border-radius: 50%; object-fit: cover; background: #000; border: 1.5px solid var(--gold); flex-shrink: 0;" onerror="this.onerror=null; this.src='/images/default-avatar.png';">
                        <div style="flex-grow: 1; min-width: 0;">
                            <div style="font-weight: 600; font-size: 0.9em; color: var(--white); display: flex; align-items: center; gap: 6px;">
                                <span>${boldedUser}</span>
                                ${u.isVerified ? '<i class="fas fa-check-circle" style="color: #00e676; font-size: 0.85em;" title="Verified"></i>' : ''}
                            </div>
                            <div style="font-size: 0.72em; color: var(--silver); text-transform: uppercase; margin-top: 1px;">
                                <span style="background: rgba(255,255,255,0.08); padding: 1px 6px; border-radius: 4px; font-weight: 600;">${u.role}</span>
                            </div>
                        </div>
                    </a>
                `;
            });
        }

        // 4. Forums & Docs Suggestions
        if (community.length > 0) {
            containerHtml += `<div class="suggestion-header" style="padding: 8px 16px 4px; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 1px; color: #a78bfa; font-weight: 700; border-bottom: 1px solid rgba(255,255,255,0.06); background: rgba(0,0,0,0.35);"><i class="fas fa-book-open" style="margin-right: 6px;"></i> Forums &amp; Docs</div>`;
            community.forEach(c => {
                containerHtml += `
                    <a href="${c.url}" class="suggestion-item suggestion-community" style="display: flex; align-items: center; gap: 12px; padding: 9px 16px; color: var(--white); text-decoration: none; border-bottom: 1px solid rgba(255,255,255,0.04); transition: background 0.15s ease;">
                        <div style="width: 28px; height: 28px; border-radius: 6px; background: rgba(167,139,250,0.15); border: 1px solid rgba(167,139,250,0.3); display: flex; align-items: center; justify-content: center; color: #a78bfa; flex-shrink: 0;">
                            <i class="${c.icon || 'fas fa-file-alt'}" style="font-size: 0.85em;"></i>
                        </div>
                        <div style="flex-grow: 1; min-width: 0;">
                            <div style="font-weight: 600; font-size: 0.88em; color: var(--white); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">${safeEscapeHtml(c.title)}</div>
                        </div>
                        <span style="font-size: 0.7em; color: var(--silver); background: rgba(255,255,255,0.06); padding: 2px 7px; border-radius: 4px; text-transform: uppercase;">${c.type}</span>
                    </a>
                `;
            });
        }

        // 5. Fallback for legacy plain array
        if (mods.length === 0 && users.length === 0 && categories.length === 0 && legacyNames.length > 0) {
            const list = document.createElement('ul');
            legacyNames.forEach(name => {
                const listItem = document.createElement('li');
                const escapedQuery = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const regex = new RegExp(escapedQuery, 'gi');
                const bolded = safeEscapeHtml(name).replace(regex, (match) => `<b>${match}</b>`);
                listItem.innerHTML = `<a href="/search?q=${encodeURIComponent(name)}">${bolded}</a>`;
                list.appendChild(listItem);
            });
            suggestionsBox.appendChild(list);
        } else {
            // 5. Footer: View all results
            containerHtml += `
                <a href="/search?q=${encodeURIComponent(query)}" class="suggestion-footer" style="display: flex; align-items: center; justify-content: center; gap: 8px; padding: 12px 16px; background: rgba(255,215,0,0.08); color: var(--gold); font-weight: 700; font-size: 0.85em; text-decoration: none; border-top: 1px solid rgba(255,215,0,0.2); transition: background 0.2s ease;">
                    <i class="fas fa-search"></i> See all results for "<strong>${safeEscapeHtml(query)}</strong>" &rarr;
                </a>
            `;
            suggestionsBox.innerHTML = containerHtml;
        }

        suggestionsBox.style.display = 'block';

        // Add hover effect listeners to suggestion items
        suggestionsBox.querySelectorAll('.suggestion-item, .suggestion-footer').forEach(el => {
            el.addEventListener('mouseenter', () => { el.style.backgroundColor = 'rgba(255,255,255,0.08)'; });
            el.addEventListener('mouseleave', () => { el.style.backgroundColor = el.classList.contains('suggestion-footer') ? 'rgba(255,215,0,0.08)' : 'transparent'; });
        });
    } catch (error) {
        console.error("Suggestions display error:", error);
        suggestionsBox.style.display = 'none';
    }
}

/**
 * ==================================================================================
 * 7. GLOBAL HEADER COORDINATOR & MUTUAL EXCLUSION MANAGER
 * Automatically closes any open dropdown/menu when another header icon is clicked.
 * Handles language menu, notifications popup, mobile navigation drawer, and search.
 * ==================================================================================
 */
window.GPLHeaderCoordinator = {
    closeAll(except) {
        // 1. Language Menu
        const langMenu = document.getElementById('lang-menu');
        const langBtn = document.getElementById('lang-btn');
        if (langMenu && except !== 'lang') {
            langMenu.classList.remove('show');
            if (langBtn) langBtn.setAttribute('aria-expanded', 'false');
        }

        // 1b. Theme Switcher Dropdown
        const themeMenu = document.getElementById('theme-menu');
        const themeBtn = document.getElementById('theme-btn');
        if (themeMenu && except !== 'theme') {
            themeMenu.classList.remove('show');
            if (themeBtn) themeBtn.setAttribute('aria-expanded', 'false');
        }

        // 2. Notification Dropdown
        const notifDrop = document.getElementById('headerNotifDropdown');
        const bellLink = document.getElementById('nav-bell-link');
        if (notifDrop && except !== 'notif') {
            notifDrop.style.display = 'none';
            notifDrop.classList.remove('show');
            if (bellLink) bellLink.setAttribute('aria-expanded', 'false');
        }

        // 3. Mobile Navigation Drawer
        const mobileNav = document.getElementById('mobileNav');
        const mobileNavBackdrop = document.getElementById('mobileNavBackdrop');
        const hamburger = document.getElementById('hamburger');
        if (mobileNav && except !== 'mobileNav') {
            mobileNav.style.display = 'none';
            mobileNav.classList.remove('open');
            mobileNav.setAttribute('aria-hidden', 'true');
            if (mobileNavBackdrop) mobileNavBackdrop.classList.remove('show');
            if (hamburger) {
                hamburger.classList.remove('open');
                hamburger.setAttribute('aria-expanded', 'false');
            }
        }

        // 4. Search Suggestions & History
        if (except !== 'search') {
            const suggestions = document.getElementById('searchSuggestions');
            const history = document.getElementById('searchHistory');
            if (suggestions) suggestions.style.display = 'none';
            if (history) history.style.display = 'none';
        }

        // 5. Profile Dropdown
        if (except !== 'profile') {
            document.querySelectorAll('.profile-dropdown.active, #profileDropdown.active').forEach(p => p.classList.remove('active'));
        }
    },

    positionDropdown(menuEl) {
        if (!menuEl) return;
        const headerEl = document.querySelector('.main-header');
        if (headerEl) {
            const hRect = headerEl.getBoundingClientRect();
            const topPx = Math.max(54, Math.min(Math.round(hRect.bottom + 8), window.innerHeight - 180));
            document.documentElement.style.setProperty('--gpl-header-bottom', topPx + 'px');
        }
        menuEl.style.right = '';
        menuEl.style.left = '';
        if (window.innerWidth > 1023) {
            requestAnimationFrame(() => {
                const rect = menuEl.getBoundingClientRect();
                if (rect.left < 10) {
                    const shiftLeft = Math.ceil(10 - rect.left);
                    menuEl.style.right = `-${shiftLeft}px`;
                }
            });
        }
    },

    toggleLanguage(e) {
        if (e) {
            e.preventDefault();
            e.stopPropagation();
        }
        const langMenu = document.getElementById('lang-menu');
        const langBtn = document.getElementById('lang-btn');
        if (!langMenu) return;
        const willOpen = !langMenu.classList.contains('show');
        this.closeAll(willOpen ? 'lang' : null);
        if (willOpen) {
            langMenu.classList.add('show');
            if (langBtn) langBtn.setAttribute('aria-expanded', 'true');
            this.positionDropdown(langMenu);
        } else {
            langMenu.classList.remove('show');
            if (langBtn) langBtn.setAttribute('aria-expanded', 'false');
        }
    },

    toggleThemeMenu(e) {
        if (e) {
            e.preventDefault();
            e.stopPropagation();
        }
        const themeMenu = document.getElementById('theme-menu');
        const themeBtn = document.getElementById('theme-btn');
        if (!themeMenu) return;
        const willOpen = !themeMenu.classList.contains('show');
        this.closeAll(willOpen ? 'theme' : null);
        if (willOpen) {
            themeMenu.classList.add('show');
            if (themeBtn) themeBtn.setAttribute('aria-expanded', 'true');
            this.positionDropdown(themeMenu);
        } else {
            themeMenu.classList.remove('show');
            if (themeBtn) themeBtn.setAttribute('aria-expanded', 'false');
        }
    },

    toggleNotifications(e) {
        if (e) {
            e.preventDefault();
            e.stopPropagation();
        }
        const drop = document.getElementById('headerNotifDropdown');
        const bell = document.getElementById('nav-bell-link');
        if (!drop) return;
        const willOpen = (drop.style.display !== 'block' && !drop.classList.contains('show'));
        this.closeAll(willOpen ? 'notif' : null);
        if (willOpen) {
            drop.style.display = 'block';
            drop.classList.add('show');
            if (bell) bell.setAttribute('aria-expanded', 'true');
            this.positionDropdown(drop);
        } else {
            drop.style.display = 'none';
            drop.classList.remove('show');
            if (bell) bell.setAttribute('aria-expanded', 'false');
        }
    },

    toggleMobileNav(e) {
        if (e) {
            e.preventDefault();
            e.stopPropagation();
        }
        const mobileNav = document.getElementById('mobileNav');
        const mobileNavBackdrop = document.getElementById('mobileNavBackdrop');
        const hamburger = document.getElementById('hamburger');
        if (!mobileNav || !hamburger) return;
        const willOpen = (mobileNav.style.display !== 'block' && !mobileNav.classList.contains('open'));
        this.closeAll(willOpen ? 'mobileNav' : null);
        if (willOpen) {
            mobileNav.style.display = 'block';
            mobileNav.classList.add('open');
            mobileNav.setAttribute('aria-hidden', 'false');
            if (mobileNavBackdrop) mobileNavBackdrop.classList.add('show');
            hamburger.classList.add('open');
            hamburger.setAttribute('aria-expanded', 'true');
        } else {
            mobileNav.style.display = 'none';
            mobileNav.classList.remove('open');
            mobileNav.setAttribute('aria-hidden', 'true');
            if (mobileNavBackdrop) mobileNavBackdrop.classList.remove('show');
            hamburger.classList.remove('open');
            hamburger.setAttribute('aria-expanded', 'false');
        }
    }
};

window.toggleHeaderNotifDropdown = function (e) {
    if (window.GPLHeaderCoordinator) {
        window.GPLHeaderCoordinator.toggleNotifications(e);
    }
};

/**
 * ==================================================================================
 * 8. MOBILE NAVIGATION HANDLER
 * ==================================================================================
 */
function initializeMobileMenu() {
    const hamburger = document.getElementById('hamburger');
    const mobileNav = document.getElementById('mobileNav');
    const mobileNavBackdrop = document.getElementById('mobileNavBackdrop');

    if (!hamburger || !mobileNav) {
        console.warn("Mobile menu elements not found.");
        return;
    }

    const openNav = () => {
        if (window.GPLHeaderCoordinator) window.GPLHeaderCoordinator.closeAll('mobileNav');
        mobileNav.style.display = 'block';
        mobileNav.classList.add('open');
        mobileNav.setAttribute('aria-hidden', 'false');
        if (mobileNavBackdrop) mobileNavBackdrop.classList.add('show');
        hamburger.classList.add('open');
        hamburger.setAttribute('aria-expanded', 'true');
    };

    const closeNav = () => {
        mobileNav.style.display = 'none';
        mobileNav.classList.remove('open');
        mobileNav.setAttribute('aria-hidden', 'true');
        if (mobileNavBackdrop) mobileNavBackdrop.classList.remove('show');
        hamburger.classList.remove('open');
        hamburger.setAttribute('aria-expanded', 'false');
    };

    // Toggle on hamburger click with mutual exclusion
    hamburger.addEventListener('click', (e) => {
        if (window.GPLHeaderCoordinator) {
            window.GPLHeaderCoordinator.toggleMobileNav(e);
        } else {
            e.stopPropagation();
            if (mobileNav.style.display === 'block') {
                closeNav();
            } else {
                openNav();
            }
        }
    });

    // Close when a normal menu link is clicked
    mobileNav.querySelectorAll('a').forEach(link => {
        if (!link.classList.contains('collapsible-trigger')) {
            link.addEventListener('click', closeNav);
        }
    });

    // Close on explicit close button or backdrop click
    const closeBtn = document.getElementById('closeMobileNav');
    if (closeBtn) {
        closeBtn.addEventListener('click', closeNav);
    }
    if (mobileNavBackdrop) {
        mobileNavBackdrop.addEventListener('click', closeNav);
    }

    // Handle collapsible sub-menus
    const collapsibleTriggers = mobileNav.querySelectorAll('.collapsible-trigger');
    collapsibleTriggers.forEach(trigger => {
        trigger.addEventListener('click', function (e) {
            e.preventDefault();
            this.parentElement.classList.toggle('open');
        });
    });

    // Close when clicking outside any header element
    document.addEventListener('click', (event) => {
        if (!event.target.closest('#mobileNav') &&
            !event.target.closest('#hamburger') &&
            !event.target.closest('.lang-dropdown-wrapper') &&
            !event.target.closest('.header-notif-wrapper') &&
            !event.target.closest('.search-bar')) {
            if (window.GPLHeaderCoordinator) {
                window.GPLHeaderCoordinator.closeAll();
            } else {
                closeNav();
            }
        }
    });

    // Close safely on Escape key
    document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') {
            if (window.GPLHeaderCoordinator) {
                window.GPLHeaderCoordinator.closeAll();
            } else if (mobileNav.style.display === 'block') {
                closeNav();
            }
        }
    });
}

/**
 * ==================================================================================
 * 9. GLOBAL POPUP COORDINATOR, POLICY BANNER & PWA SEQUENCE
 * Guarantees no two popups appear simultaneously, queues lower priority prompts,
 * and ensures zero popunder or intrusive ad collisions.
 * ==================================================================================
 */
window.GPLPopupCoordinator = {
    activePopups: new Set(),
    isAnyActive() {
        if (this.activePopups.size > 0) return true;
        const newsletter = document.getElementById('newsletter-popup');
        const pwa = document.getElementById('pwa-install-banner');
        const videoAd = document.getElementById('video-ad-modal');
        const policy = document.getElementById('policy-modal-container');
        const deployment = document.getElementById('deployment-notice-modal');
        const notifModal = document.getElementById('globalNotificationModal');
        const chatWindow = document.getElementById('gplChatWindow');

        if (newsletter && newsletter.classList.contains('show')) return true;
        if (pwa && pwa.classList.contains('show')) return true;
        if (videoAd && (videoAd.style.display === 'flex' || videoAd.classList.contains('show'))) return true;
        if (policy && (policy.style.display === 'flex' || policy.classList.contains('show'))) return true;
        if (deployment && (deployment.style.display === 'flex' || deployment.classList.contains('show'))) return true;
        if (notifModal && (notifModal.style.display === 'flex' || notifModal.classList.contains('show'))) return true;
        if (chatWindow && chatWindow.classList.contains('open')) return true;
        return false;
    },
    canShow(popupName) {
        if (this.activePopups.has(popupName)) return true;
        return !this.isAnyActive();
    },
    register(popupName) {
        this.activePopups.add(popupName);
        window.dispatchEvent(new CustomEvent('gplmods:popup-opened', { detail: { name: popupName } }));
    },
    unregister(popupName) {
        this.activePopups.delete(popupName);
        window.dispatchEvent(new CustomEvent('gplmods:popup-closed', { detail: { name: popupName } }));
    }
};

/**
 * ==================================================================================
 * POLICY BANNER & SEQUENCE ORCHESTRATOR
 * This controls the TOS, PWA, and Newsletter sequence.
 * ==================================================================================
 */
function initializePolicyBanner() {
    const policyModal = document.getElementById('policy-modal-container');
    const acceptBtn = document.getElementById('acceptPolicy');
    const declineBtn = document.getElementById('declinePolicy');

    // 1. Safety Check: If HTML is missing, exit gracefully
    if (!policyModal || !acceptBtn || !declineBtn) return;

    // Check current page: Don't show TOS if they are reading the policies!
    const currentPath = window.location.pathname;
    const isPolicyPage = currentPath === '/tos' || currentPath === '/privacy-policy';

    if (isPolicyPage) {
        policyModal.style.display = 'none';
        return;
    }

    window.acceptGplPolicy = function () {
        localStorage.setItem('gplmods_policy_accepted', 'true');
        localStorage.setItem('gplmods_policy_accepted_at', Date.now().toString());
        if (window.GPLPopupCoordinator) {
            window.GPLPopupCoordinator.unregister('policy');
        }
        window.dispatchEvent(new CustomEvent('gplmods:policy-accepted'));
        document.body.style.overflow = '';
        if (policyModal) {
            const contentBox = policyModal.querySelector('.policy-modal-content');
            if (contentBox) contentBox.classList.remove('active');
            setTimeout(() => {
                policyModal.classList.remove('show');
                policyModal.style.display = 'none';
                startEngagementSequence();
            }, 200);
        }
    };

    window.declineGplPolicy = function () {
        if (policyModal) {
            const contentBox = policyModal.querySelector('.policy-modal-content');
            if (contentBox) {
                contentBox.innerHTML = `
                    <h2 style="color: var(--red); margin-bottom: 15px; font-size: 1.8em;">Policies Declined</h2>
                    <p style="color: var(--silver); margin-bottom: 25px; font-size: 1em;">
                        To continue using GPL Mods, you must accept our Terms of Service and Privacy Policy.
                    </p>
                    <button type="button" onclick="location.reload()" style="background-color: var(--gold); color: var(--black); padding: 12px 30px; border-radius: 25px; text-decoration: none; font-weight: bold; border: none; cursor: pointer; font-size: 1.1em; box-shadow: 0 0 15px var(--glow-gold);">
                        Refresh Page
                    </button>
                `;
            }
        }
    };

    // Attach robust direct listeners
    acceptBtn.onclick = window.acceptGplPolicy;
    declineBtn.onclick = window.declineGplPolicy;

    // Delegated click listener to catch clicks anytime
    document.addEventListener('click', (e) => {
        if (e.target && (e.target.id === 'acceptPolicy' || e.target.closest('#acceptPolicy'))) {
            e.preventDefault();
            window.acceptGplPolicy();
        } else if (e.target && (e.target.id === 'declinePolicy' || e.target.closest('#declinePolicy'))) {
            e.preventDefault();
            window.declineGplPolicy();
        }
    });

    const hasAcceptedTOS = localStorage.getItem('gplmods_policy_accepted') === 'true';

    if (!hasAcceptedTOS) {
        // --- PHASE 1: Show TOS Modal (Sequenced strictly after deployment notice) ---
        function showPolicyModal() {
            if (localStorage.getItem('gplmods_policy_accepted') === 'true') return;
            policyModal.style.display = 'flex';
            policyModal.classList.add('show');
            if (window.GPLPopupCoordinator) {
                window.GPLPopupCoordinator.register('policy');
            }
            document.body.style.overflow = 'hidden';

            setTimeout(() => {
                const contentBox = policyModal.querySelector('.policy-modal-content');
                if (contentBox) contentBox.classList.add('active');
            }, 10);
        }

        const isDeploymentNoticePending = () => {
            if (window.gplmodsDeploymentNoticeActive || window.gplmodsDeploymentNoticePending) return true;
            const deploymentModal = document.getElementById('deployment-notice-modal');
            if (deploymentModal) {
                const testSeen = localStorage.getItem('gplmods_test_deployment_notice_seen') === 'true';
                const unoffSeen = localStorage.getItem('gplmods_deployment_notice_seen') === 'true';
                if (!testSeen && !unoffSeen) {
                    return true;
                }
            }
            return false;
        };

        if (isDeploymentNoticePending()) {
            // Local development / unofficial developer notice modal must appear FIRST
            window.addEventListener('gplmods:deployment-notice-dismissed', () => {
                setTimeout(showPolicyModal, 250);
            }, { once: true });
        } else {
            showPolicyModal();
        }

    } else {
        // They already accepted TOS previously. Just run the sequence logic.
        startEngagementSequence();
    }
}

/**
 * ORCHESTRATOR: Handles the timing of PWA and Newsletter banners
 */
function startEngagementSequence() {
    const pwaDelay = 3 * 60 * 1000;
    const newsletterFallbackDelay = 5 * 60 * 1000;
    const newsletterAfterPwaDelay = 2 * 60 * 1000;

    // --- PWA LOGIC ---
    let deferredPrompt;
    let pwaShown = false;
    const pwaBanner = document.getElementById('pwa-install-banner');
    const installBtn = document.getElementById('pwa-install');
    const dismissBtn = document.getElementById('pwa-dismiss');

    // Globally accessible PWA installed detector
    window.isGplPwaInstalled = function () {
        try {
            const urlParams = new URLSearchParams(window.location.search);
            return Boolean(
                window.matchMedia('(display-mode: standalone)').matches ||
                window.matchMedia('(display-mode: fullscreen)').matches ||
                window.matchMedia('(display-mode: minimal-ui)').matches ||
                window.navigator.standalone === true ||
                (document.referrer && document.referrer.includes('android-app://')) ||
                localStorage.getItem('gpl_pwa_installed') === 'true' ||
                urlParams.get('source') === 'pwa' ||
                urlParams.get('mode') === 'pwa'
            );
        } catch (e) {
            return false;
        }
    };

    const isPwaInstalled = window.isGplPwaInstalled();
    if (isPwaInstalled) {
        document.documentElement.classList.add('is-pwa-standalone');
        localStorage.setItem('gpl_pwa_installed', 'true');
        localStorage.setItem('pwaDismissed', 'true');
        if (pwaBanner) {
            pwaBanner.classList.remove('show');
            pwaBanner.remove();
        }
    }
    const isPwaDismissed = isPwaInstalled || localStorage.getItem('pwaDismissed') === 'true';

    // We set a fallback timer for the newsletter in case the PWA prompt NEVER fires
    let newsletterTimer = setTimeout(() => {
        if (!pwaShown) triggerNewsletter();
    }, newsletterFallbackDelay);

    function tryShowPwa() {
        if (window.isGplPwaInstalled() || isPwaDismissed) {
            if (pwaBanner) pwaBanner.remove();
            return;
        }

        if (!window.GPLPopupCoordinator.canShow('pwa')) {
            const onPopupClosed = () => {
                if (window.GPLPopupCoordinator.canShow('pwa')) {
                    window.removeEventListener('gplmods:popup-closed', onPopupClosed);
                    tryShowPwa();
                }
            };
            window.addEventListener('gplmods:popup-closed', onPopupClosed);
            return;
        }

        if (pwaBanner && !pwaBanner.classList.contains('show')) {
            pwaBanner.classList.add('show');
            pwaShown = true;
            window.GPLPopupCoordinator.register('pwa');
            clearTimeout(newsletterTimer);
        }
    }

    // --- PWA MODAL CONTROLLERS ---
    const pwaModal = document.getElementById('gpl-pwa-modal');
    const pwaModalClose = document.getElementById('gpl-pwa-modal-close');
    const pwaModalCancel = document.getElementById('gpl-pwa-modal-cancel-btn');
    const pwaModalInstall = document.getElementById('gpl-pwa-modal-install-btn');
    const pwaModalLearn = document.getElementById('gpl-pwa-modal-learn-btn');
    const pwaManualGuide = document.getElementById('gpl-pwa-manual-guide');
    const pwaAppOrigin = document.getElementById('gpl-pwa-app-origin');

    if (pwaAppOrigin) {
        pwaAppOrigin.textContent = window.location.host || 'gplmods.com';
    }

    window.openGplPwaModal = function () {
        if (!pwaModal) return;
        pwaModal.style.display = 'flex';
        requestAnimationFrame(() => {
            pwaModal.classList.add('show');
        });
        document.body.style.overflow = 'hidden';
    };

    window.closeGplPwaModal = function () {
        if (!pwaModal) return;
        pwaModal.classList.remove('show');
        document.body.style.overflow = '';
        setTimeout(() => {
            pwaModal.style.display = 'none';
        }, 300);
    };

    if (pwaModalClose) pwaModalClose.addEventListener('click', window.closeGplPwaModal);
    if (pwaModalCancel) pwaModalCancel.addEventListener('click', window.closeGplPwaModal);
    if (pwaModal) {
        pwaModal.addEventListener('click', (e) => {
            if (e.target === pwaModal) window.closeGplPwaModal();
        });
    }

    if (pwaModalLearn && pwaManualGuide) {
        pwaModalLearn.addEventListener('click', () => {
            const isHidden = pwaManualGuide.style.display === 'none' || !pwaManualGuide.style.display;
            pwaManualGuide.style.display = isHidden ? 'block' : 'none';
            pwaModalLearn.innerHTML = isHidden
                ? '<i class="fas fa-chevron-up"></i> Hide instructions'
                : '<i class="fas fa-question-circle"></i> Learn more';
        });
    }

    async function executePwaInstallPrompt() {
        const promptToUse = window.gplDeferredPrompt || deferredPrompt;
        if (promptToUse) {
            try {
                promptToUse.prompt();
                const choice = await promptToUse.userChoice;
                if (choice && choice.outcome === 'accepted') {
                    localStorage.setItem('gpl_pwa_installed', 'true');
                    window.dispatchEvent(new CustomEvent('gplmods:pwa-installed'));
                    window.closeGplPwaModal();
                    if (pwaBanner) pwaBanner.remove();
                }
                deferredPrompt = null;
                window.gplDeferredPrompt = null;
                return;
            } catch (err) {
                console.error('[PWA] Prompt error:', err);
            }
        }
        // Fallback: If no deferred prompt is available, reveal instructions in modal
        if (pwaManualGuide) {
            pwaManualGuide.style.display = 'block';
            if (pwaModalLearn) {
                pwaModalLearn.innerHTML = '<i class="fas fa-chevron-up"></i> Hide instructions';
            }
        }
    }

    if (pwaModalInstall) {
        pwaModalInstall.addEventListener('click', executePwaInstallPrompt);
    }

    // Always capture beforeinstallprompt regardless of dismissed state
    window.addEventListener('beforeinstallprompt', (e) => {
        e.preventDefault();
        deferredPrompt = e;
        window.gplDeferredPrompt = e;
        window.dispatchEvent(new CustomEvent('gplmods:pwa-installable'));
        if (!isPwaDismissed && !isPwaInstalled) {
            setTimeout(tryShowPwa, pwaDelay);
        }
    });

    window.triggerPwaInstallPrompt = async function (instructionsId) {
        const promptToUse = window.gplDeferredPrompt || deferredPrompt;
        if (promptToUse) {
            window.openGplPwaModal();
            return;
        }
        // If modal exists, open it and show manual guide
        if (pwaModal) {
            window.openGplPwaModal();
            if (pwaManualGuide) pwaManualGuide.style.display = 'block';
            return;
        }
        const inst = instructionsId ? document.getElementById(instructionsId) : document.querySelector('.pwa-install-guide');
        if (inst) {
            const isHidden = window.getComputedStyle(inst).display === 'none';
            inst.style.display = isHidden ? 'block' : 'none';
            if (isHidden) {
                inst.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            }
        }
    };

    if (installBtn) {
        installBtn.addEventListener('click', () => {
            if (pwaBanner) pwaBanner.classList.remove('show');
            window.GPLPopupCoordinator.unregister('pwa');
            window.openGplPwaModal();
        });
    }

    if (dismissBtn) {
        dismissBtn.addEventListener('click', () => {
            if (pwaBanner) pwaBanner.classList.remove('show');
            window.GPLPopupCoordinator.unregister('pwa');
            localStorage.setItem('pwaDismissed', 'true');
            setTimeout(triggerNewsletter, newsletterAfterPwaDelay);
        });
    }

    window.addEventListener('appinstalled', () => {
        if (pwaBanner) pwaBanner.classList.remove('show');
        window.GPLPopupCoordinator.unregister('pwa');
        localStorage.setItem('pwaDismissed', 'true');
        localStorage.setItem('gpl_pwa_installed', 'true');
        deferredPrompt = null;
        window.gplDeferredPrompt = null;
        window.closeGplPwaModal();
        window.dispatchEvent(new CustomEvent('gplmods:pwa-installed'));
    });

    // --- NEWSLETTER TRIGGER ---
    function triggerNewsletter() {
        const popup = document.getElementById('newsletter-popup');
        if (!popup) return;

        const serverSubscribed = popup.getAttribute('data-user-subscribed');
        if (serverSubscribed === 'true') {
            localStorage.setItem('gplmods_subscribed', 'true');
        } else if (serverSubscribed === 'false') {
            localStorage.removeItem('gplmods_subscribed');
        }

        const isSubscribed = localStorage.getItem('gplmods_subscribed') === 'true' || serverSubscribed === 'true';
        if (isSubscribed) {
            return;
        }

        const dismissedTime = localStorage.getItem('gplmods_newsletter_dismissed');
        const now = new Date().getTime();

        let shouldShow = true;
        if (dismissedTime && (now - parseInt(dismissedTime)) < (3 * 24 * 60 * 60 * 1000)) {
            shouldShow = false;
        }

        if (shouldShow) {
            if (!window.GPLPopupCoordinator.canShow('newsletter')) {
                const onPopupClosed = () => {
                    if (window.GPLPopupCoordinator.canShow('newsletter')) {
                        window.removeEventListener('gplmods:popup-closed', onPopupClosed);
                        triggerNewsletter();
                    }
                };
                window.addEventListener('gplmods:popup-closed', onPopupClosed);
                return;
            }

            popup.classList.add('show');
            window.GPLPopupCoordinator.register('newsletter');
        }
    }
}

/**
 * ==================================================================================
 * 10. FLOATING DUAL-SOURCE MUSIC PLAYER WITH TIMELINE
 * ==================================================================================
 */
function initializeMusicPlayer() {
    const playerContainer = document.getElementById('floating-music-player');
    const toggleBtn = document.getElementById('music-toggle-btn');
    const audioPlayer = document.getElementById('background-audio');
    const playPauseBtn = document.getElementById('music-play-pause-btn');
    const playPauseIcon = document.getElementById('play-pause-icon');
    const prevBtn = document.getElementById('music-prev-btn');
    const nextBtn = document.getElementById('music-next-btn');
    const trackNameDisplay = document.getElementById('music-track-name');
    const volumeSlider = document.getElementById('music-volume-slider');

    const timeline = document.getElementById('music-timeline');
    const currentTimeDisplay = document.getElementById('music-current-time');
    const durationDisplay = document.getElementById('music-duration');
    let ytProgressInterval;

    const customYtInput = document.getElementById('custom-yt-url');
    const loadYtBtn = document.getElementById('load-yt-btn');
    const ytStatusMsg = document.getElementById('yt-status-msg');
    const closeBtn = document.getElementById('music-close-btn');

    if (!audioPlayer || !playPauseBtn || !trackNameDisplay) return;

    if (toggleBtn && playerContainer) {
        toggleBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            playerContainer.classList.toggle('open');
        });

        // Header close button inside the music card
        if (closeBtn) {
            closeBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                playerContainer.classList.remove('open');
            });
        }

        // Prevent clicks inside the music player from closing it
        playerContainer.addEventListener('click', (e) => {
            e.stopPropagation();
        });

        // Close when clicking anywhere else on the screen
        document.addEventListener('click', (e) => {
            if (playerContainer.classList.contains('open') && !playerContainer.contains(e.target)) {
                playerContainer.classList.remove('open');
            }
        });

        // Close on Escape key
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && playerContainer.classList.contains('open')) {
                playerContainer.classList.remove('open');
            }
        });
    }

    let playlist = [];
    let currentSource = localStorage.getItem('musicSource') || 'local';
    let trackIndex = parseInt(localStorage.getItem('musicTrackIndex')) || 0;
    let ytVideoId = localStorage.getItem('customYtId') || null;
    let ytPlayer = null;
    let isYtReady = false;

    function formatTime(seconds) {
        if (!seconds || isNaN(seconds)) return "0:00";
        const m = Math.floor(seconds / 60);
        const s = Math.floor(seconds % 60);
        return `${m}:${s < 10 ? '0' : ''}${s}`;
    }

    const tag = document.createElement('script');
    tag.src = "https://www.youtube.com/iframe_api";
    const firstScriptTag = document.getElementsByTagName('script')[0];
    firstScriptTag.parentNode.insertBefore(tag, firstScriptTag);

    window.onYouTubeIframeAPIReady = function () {
        ytPlayer = new YT.Player('yt-player-container', {
            height: '0', width: '0',
            videoId: ytVideoId || '',
            playerVars: { 'autoplay': 0, 'controls': 0, 'disablekb': 1, 'fs': 0, 'playsinline': 1, 'loop': 1, 'playlist': ytVideoId || '' },
            events: {
                'onReady': onPlayerReady,
                'onStateChange': onPlayerStateChange
            }
        });
    };

    function onPlayerReady(event) {
        isYtReady = true;
        setGlobalVolume(volumeSlider ? volumeSlider.value : (localStorage.getItem('musicVolume') || 0.5));
        if (currentSource === 'youtube' && localStorage.getItem('musicState') === 'playing') {
            ytPlayer.playVideo();
        }
    }

    function onPlayerStateChange(event) {
        if (event.data === 0) {
            if (isSingleTrackLoop && ytPlayer && typeof ytPlayer.playVideo === 'function') {
                ytPlayer.seekTo(0, true);
                ytPlayer.playVideo();
            } else if (nextBtn) {
                nextBtn.click();
            }
        }
        if (event.data === 1 && currentSource === 'youtube') {
            const videoData = (ytPlayer && typeof ytPlayer.getVideoData === 'function') ? ytPlayer.getVideoData() : null;
            if (videoData && videoData.title) trackNameDisplay.textContent = "YT: " + videoData.title;
            startYtProgress();
        } else {
            stopYtProgress();
        }
    }

    function updatePlayIcon(isPlaying) {
        if (!playPauseIcon) return;
        playPauseIcon.className = isPlaying ? 'fas fa-pause' : 'fas fa-play';
        playPauseBtn.title = isPlaying ? "Pause Music" : "Play Music";
        if (toggleBtn) toggleBtn.classList.toggle('playing', isPlaying);
    }

    function loadLocalTrack(index) {
        currentSource = 'local';
        localStorage.setItem('musicSource', 'local');
        localStorage.setItem('musicTrackIndex', index);
        if (isYtReady && ytPlayer && typeof ytPlayer.pauseVideo === 'function') ytPlayer.pauseVideo();
        stopYtProgress();
        const track = playlist[index];
        if (!track) return;
        audioPlayer.src = track.src;
        audioPlayer.loop = isSingleTrackLoop;
        const total = playlist.length;
        const trackTitle = track.title || `Track ${index + 1}`;
        trackNameDisplay.textContent = total > 1 ? `(${index + 1}/${total}) ${trackTitle}` : trackTitle;
        setGlobalVolume(volumeSlider ? volumeSlider.value : (localStorage.getItem('musicVolume') || 0.5));
    }

    function playMusic() {
        localStorage.setItem('musicState', 'playing');
        if (currentSource === 'local') {
            audioPlayer.play().then(() => updatePlayIcon(true)).catch(e => pauseMusic());
        } else if (currentSource === 'youtube' && isYtReady && ytVideoId) {
            if (ytPlayer && typeof ytPlayer.playVideo === 'function') ytPlayer.playVideo();
            updatePlayIcon(true);
            trackNameDisplay.textContent = "Loading YT Track...";
        }
    }

    function pauseMusic() {
        localStorage.setItem('musicState', 'paused');
        updatePlayIcon(false);
        audioPlayer.pause();
        if (isYtReady && ytPlayer && typeof ytPlayer.pauseVideo === 'function') ytPlayer.pauseVideo();
    }

    function setGlobalVolume(val) {
        val = parseFloat(val);
        if (isNaN(val)) val = 0.5;
        audioPlayer.volume = val;
        if (isYtReady && ytPlayer && typeof ytPlayer.setVolume === 'function') ytPlayer.setVolume(val * 100);
        localStorage.setItem('musicVolume', val);
        if (volumeSlider) volumeSlider.value = val;
    }

    audioPlayer.addEventListener('loadedmetadata', () => {
        if (currentSource === 'local') {
            if (timeline) timeline.max = audioPlayer.duration;
            if (durationDisplay) durationDisplay.textContent = formatTime(audioPlayer.duration);
        }
    });

    audioPlayer.addEventListener('timeupdate', () => {
        if (currentSource === 'local') {
            if (timeline) timeline.value = audioPlayer.currentTime;
            if (currentTimeDisplay) currentTimeDisplay.textContent = formatTime(audioPlayer.currentTime);
            if (!audioPlayer.paused) localStorage.setItem('musicCurrentTime', audioPlayer.currentTime);
        }
    });

    function startYtProgress() {
        stopYtProgress();
        ytProgressInterval = setInterval(() => {
            if (ytPlayer && typeof ytPlayer.getPlayerState === 'function' && ytPlayer.getPlayerState() === 1) {
                const curr = ytPlayer.getCurrentTime();
                const dur = ytPlayer.getDuration();
                if (timeline) {
                    timeline.max = dur;
                    timeline.value = curr;
                }
                if (currentTimeDisplay) currentTimeDisplay.textContent = formatTime(curr);
                if (durationDisplay) durationDisplay.textContent = formatTime(dur);
                localStorage.setItem('musicCurrentTime', curr);
            }
        }, 1000);
    }

    function stopYtProgress() { clearInterval(ytProgressInterval); }

    if (timeline) {
        timeline.addEventListener('input', (e) => {
            const seekTo = parseFloat(e.target.value);
            if (currentTimeDisplay) currentTimeDisplay.textContent = formatTime(seekTo);
            if (currentSource === 'local') {
                audioPlayer.currentTime = seekTo;
            } else if (currentSource === 'youtube' && isYtReady && ytPlayer && typeof ytPlayer.seekTo === 'function') {
                ytPlayer.seekTo(seekTo, true);
            }
        });
    }

    playPauseBtn.addEventListener('click', () => {
        const isPlaying = (currentSource === 'local' && !audioPlayer.paused) ||
            (currentSource === 'youtube' && isYtReady && ytPlayer && typeof ytPlayer.getPlayerState === 'function' && ytPlayer.getPlayerState() === 1);
        if (isPlaying) pauseMusic();
        else playMusic();
    });

    const loopBtn = document.getElementById('music-loop-btn');
    const loopIcon = document.getElementById('music-loop-icon');
    let isSingleTrackLoop = localStorage.getItem('musicLoopMode') === 'single';

    function updateLoopUI() {
        if (!loopBtn) return;
        if (isSingleTrackLoop) {
            loopBtn.classList.add('active');
            loopBtn.title = "Single Track Loop: ON (Click for Auto Next)";
        } else {
            loopBtn.classList.remove('active');
            loopBtn.title = "Single Track Loop: OFF (Auto Next Enabled)";
        }
        audioPlayer.loop = isSingleTrackLoop;
    }
    updateLoopUI();

    if (loopBtn) {
        loopBtn.addEventListener('click', () => {
            isSingleTrackLoop = !isSingleTrackLoop;
            localStorage.setItem('musicLoopMode', isSingleTrackLoop ? 'single' : 'all');
            updateLoopUI();
            if (window.showGplToast) {
                window.showGplToast({
                    title: isSingleTrackLoop ? 'Single Track Loop: ON' : 'Single Track Loop: OFF',
                    body: isSingleTrackLoop ? 'The current track will repeat continuously.' : 'The player will auto-play the next track.'
                });
            }
        });
    }

    if (nextBtn) {
        nextBtn.addEventListener('click', () => {
            if (!playlist || !playlist.length) return;
            trackIndex = (trackIndex + 1) % playlist.length;
            loadLocalTrack(trackIndex);
            playMusic();
        });
    }

    if (prevBtn) {
        prevBtn.addEventListener('click', () => {
            if (!playlist || !playlist.length) return;
            trackIndex = (trackIndex - 1 + playlist.length) % playlist.length;
            loadLocalTrack(trackIndex);
            playMusic();
        });
    }

    audioPlayer.addEventListener('ended', () => {
        if (isSingleTrackLoop) {
            audioPlayer.currentTime = 0;
            audioPlayer.play().catch(() => { });
        } else if (nextBtn) {
            nextBtn.click();
        }
    });
    if (volumeSlider) {
        volumeSlider.addEventListener('input', (e) => setGlobalVolume(e.target.value));
    }

    if (customYtInput && loadYtBtn) {
        loadYtBtn.addEventListener('click', () => {
            const url = customYtInput.value.trim();
            const match = url.match(/(?:v=|youtu\.be\/|youtube\.com\/embed\/|music\.youtube\.com\/watch\?v=)([^&?]+)/);
            if (match && match[1]) {
                ytVideoId = match[1];
                currentSource = 'youtube';
                localStorage.setItem('musicSource', 'youtube');
                localStorage.setItem('customYtId', ytVideoId);
                audioPlayer.pause();
                if (isYtReady) {
                    ytPlayer.loadVideoById({ videoId: ytVideoId });
                    playMusic();
                }
                customYtInput.value = '';
                ytStatusMsg.style.display = 'block';
                setTimeout(() => ytStatusMsg.style.display = 'none', 3000);
            } else {
                alert("Invalid YouTube or YouTube Music URL!");
            }
        });
    }

    // Exposed Global Controller
    window.GplMusicPlayer = {
        async playTrack(track) {
            if (!track || !track.src) return;

            const isYt = track.src.includes('youtube.com') || track.src.includes('youtu.be');

            if (isYt) {
                const match = track.src.match(/(?:v=|youtu\.be\/|youtube\.com\/embed\/|music\.youtube\.com\/watch\?v=)([^&?]+)/);
                if (match && match[1]) {
                    ytVideoId = match[1];
                    currentSource = 'youtube';
                    localStorage.setItem('musicSource', 'youtube');
                    localStorage.setItem('customYtId', ytVideoId);
                    audioPlayer.pause();
                    if (isYtReady) {
                        ytPlayer.loadVideoById({ videoId: ytVideoId });
                        playMusic();
                    }
                    trackNameDisplay.textContent = track.title || "YouTube Track";
                }
            } else {
                currentSource = 'local';
                localStorage.setItem('musicSource', 'local');
                audioPlayer.src = track.src;
                trackNameDisplay.textContent = track.title || "Local Track";
                if (isYtReady) ytPlayer.pauseVideo();
                stopYtProgress();
                playMusic();
            }
        }
    };

    async function init() {
        const defaultTracks = [
            { title: "It's GPL (Official Anthem)", src: '/audio/its-gpl-official-music.mp3', isOfficial: true },
            { title: 'You are Good Enough', src: '/audio/bgm-0.mp3' },
            { title: 'Whoopty', src: '/audio/bgm-1.mp3' },
            { title: 'Nekozilla', src: '/audio/bgm-2.mp3' },
            { title: 'Heroes Tonight', src: '/audio/bgm-3.mp3' },
            { title: 'Dreams', src: '/audio/bgm-4.mp3' },
            { title: 'Royalty', src: '/audio/bgm-5.mp3' },
            { title: 'Mortals', src: '/audio/bgm-6.mp3' },
            { title: 'On & On', src: '/audio/bgm-7.mp3' },
            { title: 'Rise Up', src: '/audio/bgm-8.mp3' },
            { title: 'Keep Up', src: '/audio/bgm-9.mp3' }
        ];

        try {
            const response = await fetch('/api/music/playlist');
            if (response.ok) {
                const data = await response.json();
                if (data.success && Array.isArray(data.playlist) && data.playlist.length > 0) {
                    playlist = data.playlist;
                } else {
                    playlist = defaultTracks;
                }
            } else {
                playlist = defaultTracks;
            }
        } catch (e) {
            console.error("Failed to load playlist:", e);
            playlist = defaultTracks;
        }

        if (currentSource === 'local') {
            if (playlist.length > 0) {
                loadLocalTrack(trackIndex % playlist.length);
                const savedTime = localStorage.getItem('musicCurrentTime');
                if (savedTime && localStorage.getItem('musicState') === 'playing') {
                    audioPlayer.currentTime = parseFloat(savedTime);
                }
            }
        } else {
            trackNameDisplay.textContent = "Loading YT Track...";
        }

        if (localStorage.getItem('musicState') === 'playing') {
            if (currentSource === 'local') {
                const playPromise = audioPlayer.play();
                if (playPromise !== undefined) {
                    playPromise.then(() => updatePlayIcon(true)).catch(() => {
                        updatePlayIcon(false);
                        localStorage.setItem('musicState', 'paused');
                    });
                }
            }
        } else {
            updatePlayIcon(false);
        }
    }

    init();
}

/**
 * ==================================================================================
 * 11. SMART AUDIO HANDLER
 * Pauses background music dynamically if user interacts with media players.
 * ==================================================================================
 */
function initializeSmartAudioHandler() {
    const backgroundAudio = document.getElementById('background-audio');
    if (!backgroundAudio) return;
    const mediaPlayers = document.querySelectorAll('iframe[src*="youtube.com"], iframe[src*="vimeo.com"], video');
    mediaPlayers.forEach(player => {
        player.addEventListener('mouseenter', () => {
            if (!backgroundAudio.paused) {
                backgroundAudio.dataset.wasPlaying = 'true';
                backgroundAudio.pause();
            }
        });
        player.addEventListener('mouseleave', () => {
            if (backgroundAudio.dataset.wasPlaying === 'true') {
                const playPromise = backgroundAudio.play();
                if (playPromise !== undefined) {
                    playPromise.catch(() => { });
                }
                backgroundAudio.dataset.wasPlaying = 'false';
            }
        });
    });
}

/**
 * ==================================================================================
 * 12. NOTIFICATIONS & PWA SERVICE WORKER BRIDGE
 * ==================================================================================
 */
function initializeNotificationsAndPWA() {
    // --- NOTIFICATION BADGE LOGIC (SMART MULTI-CHECK & DYNAMIC REFRESH) ---
    const bellLink = document.getElementById('nav-bell-link');
    const badge = document.getElementById('notification-badge');

    function renderDropdownRowBadge(elId, countVal, isDot = false) {
        const el = document.getElementById(elId);
        if (!el) return;
        el.classList.remove('is-visible', 'is-dot');
        if (countVal > 0) {
            el.textContent = countVal > 9 ? '9+' : String(countVal);
            el.classList.add('is-visible');
        } else if (isDot) {
            el.textContent = '';
            el.classList.add('is-visible', 'is-dot');
        } else {
            el.textContent = '';
        }
    }

    function calculateAndRenderBadge() {
        if (!bellLink || !badge) return;

        const userId = bellLink.dataset.userId || 'guest';
        const isGuest = !userId || userId === 'guest';
        const storageKey = (key) => `gplmods_notifications_${userId || 'guest'}_${key}`;

        const curUpdates = parseInt(bellLink.getAttribute('data-updates') || '0', 10);
        const curUpdatesDot = bellLink.getAttribute('data-updates-dot') === 'true';
        const curUploads = parseInt(bellLink.getAttribute('data-uploads') || '0', 10);
        const curModsUpd = parseInt(bellLink.getAttribute('data-modsupdates') || '0', 10);
        const curFollowing = parseInt(bellLink.getAttribute('data-following') || '0', 10);
        const curClubs = parseInt(bellLink.getAttribute('data-clubs') || '0', 10);
        const curPersonal = parseInt(bellLink.getAttribute('data-personal') || '0', 10);

        const seenUploads = parseInt(localStorage.getItem(storageKey('lastSeenUploads')) || '0', 10);
        const seenModsUpd = parseInt(localStorage.getItem(storageKey('lastSeenModsUpd')) || '0', 10);
        const unreadUploads = Math.max(0, curUploads - seenUploads);
        const unreadModsUpd = Math.max(0, curModsUpd - seenModsUpd);

        // Registered users use server truth for Announcements, Following, Clubs, Admin Messages
        let unreadUpdates = curUpdates;
        let showSiteDot = false;
        if (isGuest) {
            const seenGuestUpdates = parseInt(localStorage.getItem(storageKey('lastSeenUpdates')) || '0', 10);
            unreadUpdates = Math.max(0, curUpdates - seenGuestUpdates);
            const latestAnnId = bellLink.getAttribute('data-latest-ann-id') || '';
            const guestCheckedLatest = localStorage.getItem('gplmods_guest_latest_ann_id') || '';
            showSiteDot = Boolean(unreadUpdates === 0 && curUpdatesDot && (!latestAnnId || guestCheckedLatest !== latestAnnId));
        }

        renderDropdownRowBadge('drop-badge-updates', unreadUpdates, showSiteDot);
        renderDropdownRowBadge('drop-badge-uploads', unreadUploads, false);
        renderDropdownRowBadge('drop-badge-modsupdates', unreadModsUpd, false);
        if (!isGuest) {
            renderDropdownRowBadge('drop-badge-following', curFollowing, false);
            renderDropdownRowBadge('drop-badge-clubs', curClubs, false);
            renderDropdownRowBadge('drop-badge-personal', curPersonal, false);
        }

        const totalUnread = unreadUpdates + unreadUploads + unreadModsUpd + (isGuest ? 0 : (curPersonal + curFollowing + curClubs));

        badge.classList.remove('is-dot');
        if (totalUnread > 0) {
            badge.classList.remove('hidden');
            badge.removeAttribute('hidden');
            badge.style.setProperty('display', 'flex', 'important');
            badge.textContent = totalUnread > 9 ? '9+' : String(totalUnread);
        } else if (showSiteDot) {
            badge.classList.remove('hidden');
            badge.removeAttribute('hidden');
            badge.classList.add('is-dot');
            badge.style.setProperty('display', 'flex', 'important');
            badge.textContent = '';
        } else {
            badge.classList.add('hidden');
            badge.setAttribute('hidden', 'true');
            badge.style.setProperty('display', 'none', 'important');
            badge.textContent = '';
        }
    }

    // Expose global refresh function to be called from any page or action
    window.refreshNotificationBadge = async function (updatedCounts) {
        if (!bellLink) return;
        if (updatedCounts) {
            if (typeof updatedCounts.unreadPersonal !== 'undefined') bellLink.setAttribute('data-personal', updatedCounts.unreadPersonal);
            if (typeof updatedCounts.recentAnnouncements !== 'undefined') bellLink.setAttribute('data-updates', updatedCounts.recentAnnouncements);
            if (typeof updatedCounts.siteUpdatesDot !== 'undefined') bellLink.setAttribute('data-updates-dot', updatedCounts.siteUpdatesDot ? 'true' : 'false');
            if (typeof updatedCounts.latestAnnouncementId !== 'undefined') bellLink.setAttribute('data-latest-ann-id', updatedCounts.latestAnnouncementId || '');
            if (typeof updatedCounts.newUploads !== 'undefined') bellLink.setAttribute('data-uploads', updatedCounts.newUploads);
            if (typeof updatedCounts.newUpdates !== 'undefined') bellLink.setAttribute('data-modsupdates', updatedCounts.newUpdates);
            if (typeof updatedCounts.following !== 'undefined') bellLink.setAttribute('data-following', updatedCounts.following);
            if (typeof updatedCounts.clubs !== 'undefined') bellLink.setAttribute('data-clubs', updatedCounts.clubs);
        } else {
            // Fetch live counts from server API
            try {
                const res = await fetch('/api/notifications/counts');
                if (res.ok) {
                    const data = await res.json();
                    if (data && data.success) {
                        if (typeof data.unreadPersonal !== 'undefined') bellLink.setAttribute('data-personal', data.unreadPersonal);
                        if (typeof data.recentAnnouncements !== 'undefined') bellLink.setAttribute('data-updates', data.recentAnnouncements);
                        if (typeof data.siteUpdatesDot !== 'undefined') bellLink.setAttribute('data-updates-dot', data.siteUpdatesDot ? 'true' : 'false');
                        if (typeof data.latestAnnouncementId !== 'undefined') bellLink.setAttribute('data-latest-ann-id', data.latestAnnouncementId || '');
                        if (typeof data.newUploads !== 'undefined') bellLink.setAttribute('data-uploads', data.newUploads);
                        if (typeof data.newUpdates !== 'undefined') bellLink.setAttribute('data-modsupdates', data.newUpdates);
                        if (typeof data.following !== 'undefined') bellLink.setAttribute('data-following', data.following);
                        if (typeof data.clubs !== 'undefined') bellLink.setAttribute('data-clubs', data.clubs);
                    }
                }
            } catch (e) {
                // Silently ignore network fetch failures
            }
        }
        calculateAndRenderBadge();
    };

    calculateAndRenderBadge();

    // Re-check badge counts on page restore from bfcache or tab visibility change
    window.addEventListener('pageshow', () => calculateAndRenderBadge());

    // Live Staff Support Notification Box (visible ONLY to admin, owner, support roles)
    const staffSection = document.getElementById('staffSupportNotifSection');
    const staffList = document.getElementById('staffSupportNotifList');
    const staffBadge = document.getElementById('staffSupportLiveCountBadge');

    function renderStaffSupportItem(n) {
        const title = String(n.title || 'New Support Message').replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));
        const msg = String(n.message || n.body || '').replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));
        const href = (n.link && typeof n.link === 'string') ? n.link : '/admin/support';
        const unreadClass = n.isRead === false ? 'border-left: 3px solid #38bdf8;' : '';
        return `<a href="${href}" class="notif-popup-item staff-support-notif-row" style="border:1px solid rgba(56,189,248,0.22); ${unreadClass} background:rgba(56,189,248,0.06);">
            <div class="notif-icon-box" style="background:rgba(56,189,248,0.16); color:#38bdf8;"><i class="fas fa-headset"></i></div>
            <div class="notif-popup-text">
                <div class="notif-popup-title">${title}</div>
                <div class="notif-popup-subtitle">${msg}</div>
            </div>
        </a>`;
    }

    async function loadStaffSupportNotifications() {
        if (!staffSection || !staffList) return;
        try {
            const res = await fetch('/api/notifications/staff-support');
            if (!res.ok) return;
            const data = await res.json();
            if (!data || !data.success) return;
            if (staffBadge) {
                staffBadge.textContent = data.unreadCount > 0 ? `${data.unreadCount} New` : `${data.openTicketsCount || 0} Open`;
            }
            if (Array.isArray(data.notifications) && data.notifications.length > 0) {
                staffList.innerHTML = data.notifications.slice(0, 6).map(renderStaffSupportItem).join('');
            }
        } catch (_) {}
    }

    if (staffSection) {
        loadStaffSupportNotifications();
        const attachStaffSocket = () => {
            const sock = window.socket || window.gplSupportSocket;
            if (!sock) return false;
            if (!sock.__gplStaffNotifBound) {
                sock.__gplStaffNotifBound = true;
                sock.emit('join_staff_notifications');
                sock.on('staff_support_notification', (payload) => {
                    if (!payload) return;
                    if (staffList) {
                        const existingEmpty = document.getElementById('staffSupportEmptySub');
                        if (existingEmpty && staffList.children.length === 1) staffList.innerHTML = '';
                        staffList.insertAdjacentHTML('afterbegin', renderStaffSupportItem({ ...payload, isRead: false }));
                        while (staffList.children.length > 6) staffList.lastElementChild.remove();
                    }
                    if (bellLink) {
                        const prev = parseInt(bellLink.getAttribute('data-personal') || '0', 10) || 0;
                        bellLink.setAttribute('data-personal', String(prev + 1));
                        calculateAndRenderBadge();
                    }
                    if (staffBadge) {
                        staffBadge.textContent = 'New Alert!';
                    }
                });
            }
            return true;
        };
        if (!attachStaffSocket()) {
            setTimeout(attachStaffSocket, 900);
            setTimeout(attachStaffSocket, 2500);
        }
        if (bellLink) {
            bellLink.addEventListener('click', () => loadStaffSupportNotifications());
        }
    }

    // --- GLOBAL THEME ENGINE (DARK DEFAULT, LIGHT/OS SYNC FOR ALL, CUSTOM THEMES & PATTERNS FOR REGISTERED USERS) ---
    function initThemeEngine() {
        const root = document.documentElement;
        const isAuth = Boolean(window.__GPL_IS_AUTH__);
        const themeBtn = document.getElementById('theme-btn');
        const themeMenu = document.getElementById('theme-menu');
        const themeMeta = document.getElementById('gplThemeColorMeta');
        const themeIcon = document.getElementById('theme-btn-icon');
        const allowedThemes = ['classic-gold', 'cyber-neon', 'emerald-matrix', 'crimson-obsidian', 'royal-amethyst', 'arctic-cobalt', 'custom'];
        const allowedPatterns = ['none', 'circuit-grid', 'hex-mesh', 'dots-matrix', 'diagonal-stripes', 'carbon-weave', 'aurora-waves', 'custom-image'];
        const bgSizeMap = { auto: 'auto', cover: 'cover', contain: 'contain', 'tile-sm': '48px 48px', 'tile-md': '96px 96px', 'tile-lg': '160px 160px' };

        function hexToRgba(hex, alpha) {
            if (!/^#[0-9a-fA-F]{6}$/.test(hex || '')) return `rgba(255, 215, 0, ${alpha})`;
            const r = parseInt(hex.slice(1, 3), 16);
            const g = parseInt(hex.slice(3, 5), 16);
            const b = parseInt(hex.slice(5, 7), 16);
            return `rgba(${r}, ${g}, ${b}, ${alpha})`;
        }

        function sanitizeBgUrl(url) {
            if (!url || typeof url !== 'string') return '';
            const u = url.trim();
            if (/^https:\/\//i.test(u) || /^\/[a-zA-Z0-9_\-./]+$/.test(u) || /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(u)) {
                if (!/["'()\\<>]/.test(u)) return u;
            }
            return '';
        }

        function clearCustomCssOverrides() {
            ['--gpl-custom-accent', '--gpl-custom-accent-hover', '--gpl-custom-glow', '--background', '--surface', '--text-primary']
                .forEach(prop => root.style.removeProperty(prop));
        }

        function applyCustomThemeVars(customTheme, activeSiteTheme) {
            clearCustomCssOverrides();
            const ct = (customTheme && typeof customTheme === 'object') ? customTheme : {};
            const pat = allowedPatterns.includes(ct.bgPattern) ? ct.bgPattern : 'none';
            const sizeKey = bgSizeMap[ct.bgSize] ? ct.bgSize : 'tile-md';
            const opacityVal = Math.min(0.85, Math.max(0.03, Number(ct.bgOpacity || 0.16)));

            if (isAuth && pat !== 'none') {
                root.setAttribute('data-bg-pattern', pat);
                root.setAttribute('data-bg-size', sizeKey);
                root.style.setProperty('--gpl-custom-bg-size', bgSizeMap[sizeKey]);
                root.style.setProperty('--gpl-custom-bg-opacity', String(opacityVal));
                if (pat === 'custom-image') {
                    const safeUrl = sanitizeBgUrl(ct.bgImageUrl);
                    root.style.setProperty('--gpl-custom-bg-image', safeUrl ? `url("${safeUrl}")` : 'none');
                } else {
                    root.style.removeProperty('--gpl-custom-bg-image');
                }
            } else {
                root.removeAttribute('data-bg-pattern');
                root.removeAttribute('data-bg-size');
                root.style.removeProperty('--gpl-custom-bg-image');
            }

            if (isAuth && activeSiteTheme === 'custom') {
                if (/^#[0-9a-fA-F]{6}$/.test(ct.accentColor || '')) {
                    root.style.setProperty('--gpl-custom-accent', ct.accentColor);
                    root.style.setProperty('--gpl-custom-glow', hexToRgba(ct.accentColor, 0.42));
                }
                if (/^#[0-9a-fA-F]{6}$/.test(ct.accentHoverColor || '')) {
                    root.style.setProperty('--gpl-custom-accent-hover', ct.accentHoverColor);
                }
                if (/^#[0-9a-fA-F]{6}$/.test(ct.backgroundColor || '')) {
                    root.style.setProperty('--background', ct.backgroundColor);
                }
                if (/^#[0-9a-fA-F]{6}$/.test(ct.surfaceColor || '')) {
                    root.style.setProperty('--surface', ct.surfaceColor);
                }
                if (/^#[0-9a-fA-F]{6}$/.test(ct.textColor || '')) {
                    root.style.setProperty('--text-primary', ct.textColor);
                }
            }
        }

        function getMode() {
            return root.getAttribute('data-color-preference') || localStorage.getItem('gpl_color_mode') || 'dark';
        }
        function getTheme() {
            const t = root.getAttribute('data-site-theme') || localStorage.getItem('gpl_site_theme') || 'classic-gold';
            return isAuth && allowedThemes.includes(t) ? t : 'classic-gold';
        }
        function getCustomTheme() {
            if (window.__GPL_CUSTOM_THEME__ && typeof window.__GPL_CUSTOM_THEME__ === 'object') {
                return window.__GPL_CUSTOM_THEME__;
            }
            try {
                return JSON.parse(localStorage.getItem('gpl_custom_theme') || 'null') || {};
            } catch (e) {
                return {};
            }
        }

        function applyAppearance(prefMode, siteTheme, persistRemote = true, customThemeOverride = null) {
            const cleanPref = ['dark', 'light', 'auto'].includes(prefMode) ? prefMode : 'dark';
            const cleanTheme = (isAuth && allowedThemes.includes(siteTheme)) ? siteTheme : 'classic-gold';
            const resolvedMode = cleanPref === 'auto'
                ? ((window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark')
                : cleanPref;
            const customPayload = (customThemeOverride && typeof customThemeOverride === 'object') ? customThemeOverride : getCustomTheme();

            localStorage.setItem('gpl_color_mode', cleanPref);
            if (isAuth) {
                localStorage.setItem('gpl_site_theme', cleanTheme);
                window.__GPL_CUSTOM_THEME__ = customPayload;
                try { localStorage.setItem('gpl_custom_theme', JSON.stringify(customPayload)); } catch (e) {}
            }
            root.setAttribute('data-color-preference', cleanPref);
            root.setAttribute('data-color-mode', resolvedMode);
            root.setAttribute('data-site-theme', cleanTheme);
            applyCustomThemeVars(customPayload, cleanTheme);
            if (themeMeta) themeMeta.setAttribute('content', resolvedMode === 'light' ? '#F7F7F5' : '#0a0a0a');
            if (themeIcon) {
                themeIcon.className = cleanPref === 'light' ? 'fas fa-sun' : (cleanPref === 'auto' ? 'fas fa-adjust' : 'fas fa-palette');
            }

            document.querySelectorAll('.theme-mode-chip').forEach(btn => {
                btn.classList.toggle('active', btn.dataset.colorMode === cleanPref);
            });
            document.querySelectorAll('.theme-preset-chip').forEach(btn => {
                btn.classList.toggle('active', btn.dataset.siteTheme === cleanTheme);
            });

            if (persistRemote) {
                return fetch('/api/user/theme-preferences', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        colorMode: cleanPref,
                        siteTheme: cleanTheme,
                        customTheme: isAuth ? customPayload : undefined
                    })
                }).then(r => r.json()).catch(() => ({}));
            }
            return Promise.resolve({ success: true, colorMode: cleanPref, siteTheme: cleanTheme });
        }

        window.GPLThemeEngine = {
            applyAppearance,
            getMode,
            getTheme,
            getCustomTheme
        };

        applyAppearance(getMode(), getTheme(), false);

        if (window.matchMedia) {
            const mq = window.matchMedia('(prefers-color-scheme: light)');
            const onOsChange = () => {
                if (getMode() === 'auto') applyAppearance('auto', getTheme(), false);
            };
            if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onOsChange);
            else if (typeof mq.addListener === 'function') mq.addListener(onOsChange);
        }

        if (themeBtn && themeMenu) {
            themeBtn.addEventListener('click', (e) => {
                if (window.GPLHeaderCoordinator) window.GPLHeaderCoordinator.toggleThemeMenu(e);
            });
            themeMenu.addEventListener('click', (e) => e.stopPropagation());
            document.addEventListener('click', (e) => {
                if (!e.target.closest('.theme-dropdown-wrapper')) {
                    themeMenu.classList.remove('show');
                    themeBtn.setAttribute('aria-expanded', 'false');
                }
            });
        }

        document.querySelectorAll('.theme-mode-chip').forEach(btn => {
            btn.addEventListener('click', () => {
                applyAppearance(btn.dataset.colorMode, getTheme(), true);
            });
        });

        document.querySelectorAll('.theme-preset-chip').forEach(btn => {
            btn.addEventListener('click', () => {
                const targetTheme = btn.dataset.siteTheme;
                if (!isAuth && targetTheme !== 'classic-gold') {
                    if (window.showGplToast) {
                        window.showGplToast({
                            title: 'Registered Feature',
                            body: 'Custom site themes are available for registered members. Sign in or register for free!',
                            url: '/login'
                        });
                    } else {
                        window.location.href = '/login';
                    }
                    return;
                }
                applyAppearance(getMode(), targetTheme, true);
            });
        });
    }
    initThemeEngine();
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') {
            calculateAndRenderBadge();
        }
    });

    // Register Service Worker (Keep this outside the sequence so it always registers)
    if ('serviceWorker' in navigator) {
        window.addEventListener('load', () => {
            navigator.serviceWorker.register('/sw.js')
                .then(reg => console.log('SW registered successfully.'))
                .catch(err => console.error('SW registration failed: ', err));
        });
    }
}
/**
 * ==================================================================================
 * 13. NEWSLETTER FORM HANDLER
 * ==================================================================================
 */
function initializeNewsletter() {
    const popup = document.getElementById('newsletter-popup');
    const closeBtn = document.getElementById('newsletter-close-btn');
    const form = document.getElementById('newsletter-form');
    const emailInput = document.getElementById('newsletter-email');
    const submitBtn = document.getElementById('newsletter-submit');
    const msgDiv = document.getElementById('newsletter-msg');

    if (closeBtn && popup) {
        closeBtn.addEventListener('click', () => {
            popup.classList.remove('show');
            if (window.GPLPopupCoordinator) window.GPLPopupCoordinator.unregister('newsletter');
            localStorage.setItem('gplmods_newsletter_dismissed', new Date().getTime().toString());
        });
    }

    if (form) {
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const email = emailInput.value.trim();
            if (!email) return;

            submitBtn.disabled = true;
            submitBtn.textContent = 'Subscribing...';
            msgDiv.className = 'newsletter-msg';

            try {
                const response = await fetch('/api/subscribe', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email: email, source: 'footer_popup' })
                });

                const data = await response.json();

                if (response.ok) {
                    msgDiv.textContent = data.message;
                    msgDiv.classList.add('success');
                    submitBtn.innerHTML = '<i class="fas fa-check-circle" style="margin-right:6px;"></i> Subscribed';
                    submitBtn.classList.add('is-subscribed', 'gpl-btn-pop');
                    localStorage.setItem('gplmods_subscribed', 'true');
                    setTimeout(() => {
                        popup.classList.remove('show');
                        if (window.GPLPopupCoordinator) window.GPLPopupCoordinator.unregister('newsletter');
                    }, 3000);
                } else {
                    msgDiv.textContent = data.error || 'Failed to subscribe.';
                    msgDiv.classList.add('error');
                    submitBtn.disabled = false;
                    submitBtn.textContent = 'Subscribe Now';
                }
            } catch (err) {
                msgDiv.textContent = 'A network error occurred.';
                msgDiv.classList.add('error');
                submitBtn.disabled = false;
                submitBtn.textContent = 'Subscribe Now';
            }
        });
    }
}

/**
 * ==================================================================================
 * 14. REUSABLE SOCIAL CAROUSEL LOGIC
 * Handles the sliding animation for social icon groups (Footer, Profiles, etc.)
 * ==================================================================================
 */
function initializeSocialCarousels() {
    // Find every carousel container on the page
    const carouselContainers = document.querySelectorAll('.social-carousel-container');

    carouselContainers.forEach(container => {
        const track = container.querySelector('.social-icons-track');
        const prevBtn = container.querySelector('.social-nav-btn[title="Previous"]');
        const nextBtn = container.querySelector('.social-nav-btn[title="Next"]');
        const windowEl = container.querySelector('.social-icons-window');

        if (!track || !prevBtn || !nextBtn) return;

        const icons = track.querySelectorAll('a');
        const totalIcons = icons.length;

        const visibleIconsCount = 4;
        const iconPitch = 48; // 32px icon + 16px gap

        // If 4 or fewer icons, hide arrows and disable carousel logic
        if (totalIcons <= visibleIconsCount) {
            prevBtn.style.display = 'none';
            nextBtn.style.display = 'none';
            return;
        }

        let currentIndex = 0;
        const maxIndex = totalIcons - visibleIconsCount;

        function updateCarousel() {
            const maxTranslate = Math.max(0, track.scrollWidth - (windowEl ? windowEl.clientWidth : 176));
            const targetTranslate = Math.min(currentIndex * iconPitch, maxTranslate);
            track.style.transform = `translateX(-${targetTranslate}px)`;

            prevBtn.disabled = (currentIndex === 0);
            prevBtn.style.opacity = (currentIndex === 0) ? '0.25' : '1';

            const atEnd = (currentIndex >= maxIndex) || (targetTranslate >= maxTranslate && maxTranslate > 0);
            nextBtn.disabled = atEnd;
            nextBtn.style.opacity = atEnd ? '0.25' : '1';
        }

        nextBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            if (currentIndex < maxIndex) {
                currentIndex++;
                updateCarousel();
            }
        });

        prevBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            if (currentIndex > 0) {
                currentIndex--;
                updateCarousel();
            }
        });

        updateCarousel(); // Initialize state
    });
}
/**
 * ==================================================================================
 * 15. GLOBAL CUSTOM SELECT DROPDOWNS
 * Replaces native <select> elements with stylable divs.
 * ==================================================================================
 */
function setupCustomSelect(wrapperId, nativeSelectId) {
    const wrapper = document.getElementById(wrapperId);
    const nativeSelect = document.getElementById(nativeSelectId);
    if (!wrapper || !nativeSelect) return;

    const customSelect = wrapper.querySelector('.custom-select');
    const selectedText = wrapper.querySelector('.selected-text');
    const optionsContainer = wrapper.querySelector('.custom-options');

    // Hide the native select
    nativeSelect.style.display = 'none';

    // Set initial text
    const initialSelectedOption = nativeSelect.options[nativeSelect.selectedIndex];
    if (initialSelectedOption) {
        selectedText.textContent = initialSelectedOption.text;
    }

    // Toggle dropdown
    customSelect.addEventListener('click', (e) => {
        // Close others
        document.querySelectorAll('.custom-select-wrapper.open').forEach(w => {
            if (w !== wrapper) w.classList.remove('open');
        });
        wrapper.classList.toggle('open');
        e.stopPropagation();
    });

    // Handle selection
    optionsContainer.addEventListener('click', (e) => {
        const optionEl = e.target.closest('.custom-option');
        if (!optionEl) return;

        // Update UI
        selectedText.textContent = optionEl.textContent;
        wrapper.querySelectorAll('.custom-option').forEach(opt => opt.classList.remove('selected'));
        optionEl.classList.add('selected');
        wrapper.classList.remove('open');

        // Update the hidden native select value!
        nativeSelect.value = optionEl.getAttribute('data-value');

        // Disptach a 'change' event on the native select in case other scripts are listening to it!
        nativeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    });
}

// Close dropdowns if clicked outside
document.addEventListener('click', () => {
    document.querySelectorAll('.custom-select-wrapper.open').forEach(w => w.classList.remove('open'));
});
/**
 * ==================================================================================
 * 16. CUSTOM MULTI-LANGUAGE ENGINE (VIA DEEPL API)
 * ==================================================================================
 */
function initializeLanguageSystem() {
    const langBtn = document.getElementById('lang-btn');
    const langMenu = document.getElementById('lang-menu');

    if (!langBtn || !langMenu) return;

    // --- 1. Custom UI Logic with Header Coordinator Mutual Exclusion ---
    langBtn.addEventListener('click', (e) => {
        if (window.GPLHeaderCoordinator) {
            window.GPLHeaderCoordinator.toggleLanguage(e);
        } else {
            e.preventDefault();
            langMenu.classList.toggle('show');
        }
    });

    document.addEventListener('click', (e) => {
        if (!langBtn.contains(e.target) && !langMenu.contains(e.target)) {
            langMenu.classList.remove('show');
            langBtn.setAttribute('aria-expanded', 'false');
        }
    });

    // --- 2. Change Language ---
    const langOptions = langMenu.querySelectorAll('a');
    langOptions.forEach(opt => {
        opt.addEventListener('click', (e) => {
            e.preventDefault();
            const selectedLang = opt.getAttribute('data-lang');
            localStorage.setItem('site_language', selectedLang);
            window.location.reload(); // Reload to translate from fresh English DOM
        });
    });

    // --- 3. DOM Text Extraction & Translation Execution ---
    const currentLang = localStorage.getItem('site_language');

    // Auto-detect if no language is set
    if (!currentLang) {
        const userLangRaw = navigator.language || navigator.userLanguage;
        const userLangCode = userLangRaw.split('-')[0];
        if (userLangCode !== 'en' && Array.from(langOptions).some(a => a.dataset.lang === userLangCode)) {
            localStorage.setItem('site_language', userLangCode);
            // Translate on next tick
            setTimeout(() => executeTranslation(userLangCode), 100);
        }
    }
    // Translate if language is set and is not English
    else if (currentLang !== 'en') {
        executeTranslation(currentLang);
    }
}

async function executeTranslation(targetLang, rootElement = document.body) {
    console.log(`[DeepL] Translating to ${targetLang}...`);

    const CACHE_KEY = `gpl_lang_dict_${targetLang}`;
    let localDict = {};
    try { localDict = JSON.parse(localStorage.getItem(CACHE_KEY)) || {}; } catch (e) { }

    const walker = document.createTreeWalker(rootElement, NodeFilter.SHOW_TEXT, null, false);
    let node;
    const ignoreTags = ['SCRIPT', 'STYLE', 'NOSCRIPT', 'CODE', 'PRE'];

    const nodesToFetch = [];
    const textsToFetch = [];

    let cacheUpdated = false;

    while (node = walker.nextNode()) {
        const parentElement = node.parentElement;
        if (!parentElement) continue;

        const parentTag = parentElement.tagName;
        const text = node.nodeValue.trim();
        const isNotranslate = parentElement.closest('.notranslate') !== null;

        if (text && !ignoreTags.includes(parentTag) && !isNotranslate) {
            // Apply instantly if in cache
            if (localDict[text]) {
                node.nodeValue = node.nodeValue.replace(text, localDict[text]);
            } else {
                nodesToFetch.push(node);
                textsToFetch.push(text);
            }
        }
    }

    if (textsToFetch.length === 0) return; // Everything was cached!

    // Send missing strings to API in chunks
    const CHUNK_SIZE = 100;
    for (let i = 0; i < textsToFetch.length; i += CHUNK_SIZE) {
        const chunk = textsToFetch.slice(i, i + CHUNK_SIZE);
        const nodeChunk = nodesToFetch.slice(i, i + CHUNK_SIZE);

        try {
            const response = await fetch('/api/translate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ texts: chunk, targetLanguage: targetLang })
            });
            const data = await response.json();

            if (data.translations) {
                data.translations.forEach((translatedText, index) => {
                    const originalText = chunk[index];
                    nodeChunk[index].nodeValue = nodeChunk[index].nodeValue.replace(originalText, translatedText);
                    localDict[originalText] = translatedText;
                    cacheUpdated = true;
                });
            }
        } catch (err) {
            console.error('Translation chunk failed:', err);
        }
    }

    if (cacheUpdated) {
        try { localStorage.setItem(CACHE_KEY, JSON.stringify(localDict)); } catch (e) { console.error('Cache full', e); }
    }
}

/* ============================================================================
   CUSTOM IN-APP DIALOGS (NO BROWSER-STATIC alert/confirm/prompt) & CUSTOM SELECTS
   ============================================================================ */
(function initCustomUiFramework() {
    let activeDialogBackdrop = null;

    function ensureBackdrop() {
        if (activeDialogBackdrop && document.body.contains(activeDialogBackdrop)) {
            return activeDialogBackdrop;
        }
        const el = document.createElement('div');
        el.className = 'gpl-dialog-backdrop';
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-modal', 'true');
        document.body.appendChild(el);
        activeDialogBackdrop = el;
        return el;
    }

    function openDialog(opts) {
        return new Promise((resolve) => {
            const backdrop = ensureBackdrop();
            const isDanger = Boolean(opts.danger);
            const showCancel = opts.mode === 'confirm' || opts.mode === 'prompt';
            const showInput = opts.mode === 'prompt';

            backdrop.innerHTML = '';
            const card = document.createElement('div');
            card.className = 'gpl-dialog-card';

            const header = document.createElement('div');
            header.className = 'gpl-dialog-header';

            const icon = document.createElement('div');
            icon.className = 'gpl-dialog-icon' + (isDanger ? ' danger' : '');
            const iconI = document.createElement('i');
            iconI.className = isDanger ? 'fas fa-exclamation-triangle' : (showInput ? 'fas fa-edit' : 'fas fa-shield-alt');
            icon.appendChild(iconI);

            const titleEl = document.createElement('h3');
            titleEl.className = 'gpl-dialog-title';
            titleEl.textContent = opts.title || (opts.mode === 'confirm' ? 'Confirm Action' : (showInput ? 'Input Required' : 'Notice'));

            header.appendChild(icon);
            header.appendChild(titleEl);
            card.appendChild(header);

            const msgEl = document.createElement('p');
            msgEl.className = 'gpl-dialog-message';
            msgEl.textContent = String(opts.message || '');
            card.appendChild(msgEl);

            let inputEl = null;
            if (showInput) {
                inputEl = document.createElement('input');
                inputEl.type = 'text';
                inputEl.className = 'gpl-dialog-input';
                inputEl.value = opts.defaultValue != null ? String(opts.defaultValue) : '';
                if (opts.readOnly) inputEl.readOnly = true;
                card.appendChild(inputEl);
            }

            const actions = document.createElement('div');
            actions.className = 'gpl-dialog-actions';

            const cleanup = (result) => {
                document.removeEventListener('keydown', onKeyDown);
                backdrop.classList.remove('open');
                setTimeout(() => {
                    if (backdrop.parentNode && !backdrop.classList.contains('open')) {
                        backdrop.innerHTML = '';
                    }
                }, 180);
                resolve(result);
            };

            const onKeyDown = (e) => {
                if (e.key === 'Escape') cleanup(opts.mode === 'confirm' ? false : null);
                else if (e.key === 'Enter' && !showInput) cleanup(opts.mode === 'confirm' ? true : undefined);
            };

            if (showCancel) {
                const cancelBtn = document.createElement('button');
                cancelBtn.type = 'button';
                cancelBtn.className = 'gpl-dialog-btn gpl-dialog-btn-cancel';
                cancelBtn.textContent = opts.cancelText || 'Cancel';
                cancelBtn.onclick = () => cleanup(opts.mode === 'confirm' ? false : null);
                actions.appendChild(cancelBtn);
            }

            const okBtn = document.createElement('button');
            okBtn.type = 'button';
            okBtn.className = 'gpl-dialog-btn gpl-dialog-btn-confirm' + (isDanger ? ' danger' : '');
            okBtn.textContent = opts.confirmText || (opts.mode === 'confirm' ? 'Confirm' : 'OK');
            okBtn.onclick = () => cleanup(opts.mode === 'confirm' ? true : (showInput ? (inputEl ? inputEl.value : '') : undefined));
            actions.appendChild(okBtn);

            card.appendChild(actions);
            backdrop.appendChild(card);

            backdrop.onclick = (e) => {
                if (e.target === backdrop) cleanup(opts.mode === 'confirm' ? false : null);
            };

            document.addEventListener('keydown', onKeyDown);
            requestAnimationFrame(() => {
                backdrop.classList.add('open');
                if (inputEl) {
                    inputEl.focus();
                    inputEl.select();
                } else {
                    okBtn.focus();
                }
            });
        });
    }

    window.gplDialog = {
        alert: function (message, options = {}) {
            if (typeof window.showGplToast === 'function' && !options.modal) {
                window.showGplToast({
                    title: options.title || 'GPLMods',
                    body: String(message || '')
                });
                return Promise.resolve();
            }
            return openDialog({ mode: 'alert', message, ...options });
        },
        confirm: function (message, options = {}) {
            return openDialog({ mode: 'confirm', message, ...options });
        },
        prompt: function (message, defaultValue = '', options = {}) {
            return openDialog({ mode: 'prompt', message, defaultValue, ...options });
        }
    };

    // Route any legacy alert() calls seamlessly into GPLMods custom UI
    window.alert = function (msg) {
        window.gplDialog.alert(msg);
    };

    // Delegated declarative confirmation handler for forms & action links/buttons
    document.addEventListener('submit', function (e) {
        const form = e.target;
        if (!form || !form.getAttribute) return;
        const msg = form.getAttribute('data-gpl-confirm');
        if (!msg || form.dataset.gplConfirmed === 'true') return;
        e.preventDefault();
        e.stopImmediatePropagation();
        window.gplDialog.confirm(msg, {
            title: form.getAttribute('data-gpl-confirm-title') || 'Please Confirm',
            danger: form.getAttribute('data-gpl-confirm-danger') === 'true'
        }).then((ok) => {
            if (ok) {
                form.dataset.gplConfirmed = 'true';
                HTMLFormElement.prototype.submit.call(form);
            }
        });
    }, true);

    document.addEventListener('click', function (e) {
        const btn = e.target.closest && e.target.closest('[data-gpl-confirm]:not(form)');
        if (!btn || btn.dataset.gplConfirmed === 'true') return;
        e.preventDefault();
        e.stopImmediatePropagation();
        const msg = btn.getAttribute('data-gpl-confirm');
        window.gplDialog.confirm(msg, {
            title: btn.getAttribute('data-gpl-confirm-title') || 'Please Confirm',
            danger: btn.getAttribute('data-gpl-confirm-danger') === 'true'
        }).then((ok) => {
            if (ok) {
                btn.dataset.gplConfirmed = 'true';
                btn.click();
                setTimeout(() => { delete btn.dataset.gplConfirmed; }, 200);
            }
        });
    }, true);

    /**
     * Custom Select Dropdown Enhancer for `<select class="gpl-select">` / `[data-custom-select="true"]`
     * Eliminates static OS select menus with smooth themed dropdowns synced bi-directionally.
     */
    window.initGplCustomSelects = function (rootEl) {
        const scope = rootEl || document;
        const selects = scope.querySelectorAll('select.gpl-select, select[data-custom-select="true"]');
        selects.forEach((select) => {
            if (select.dataset.gplEnhanced === 'true') return;
            select.dataset.gplEnhanced = 'true';

            const wrap = document.createElement('div');
            wrap.className = 'gpl-cselect-wrap';

            const trigger = document.createElement('button');
            trigger.type = 'button';
            trigger.className = 'gpl-cselect-trigger';
            trigger.setAttribute('aria-haspopup', 'listbox');
            trigger.setAttribute('aria-expanded', 'false');

            const labelSpan = document.createElement('span');
            labelSpan.className = 'gpl-cselect-label';
            const chevron = document.createElement('i');
            chevron.className = 'fas fa-chevron-down gpl-cselect-chevron';
            trigger.appendChild(labelSpan);
            trigger.appendChild(chevron);

            const menu = document.createElement('div');
            menu.className = 'gpl-cselect-menu';
            menu.setAttribute('role', 'listbox');

            function syncFromSelect() {
                const selectedOpt = select.options[select.selectedIndex] || select.options[0];
                labelSpan.textContent = selectedOpt ? selectedOpt.textContent : '';
                menu.innerHTML = '';
                Array.from(select.options).forEach((opt) => {
                    const itemBtn = document.createElement('button');
                    itemBtn.type = 'button';
                    itemBtn.className = 'gpl-cselect-option' + (opt.value === select.value ? ' selected' : '');
                    itemBtn.textContent = opt.textContent;
                    itemBtn.onclick = (ev) => {
                        ev.stopPropagation();
                        select.value = opt.value;
                        select.dispatchEvent(new Event('change', { bubbles: true }));
                        select.dispatchEvent(new Event('input', { bubbles: true }));
                        wrap.classList.remove('open');
                        trigger.setAttribute('aria-expanded', 'false');
                        syncFromSelect();
                    };
                    menu.appendChild(itemBtn);
                });
            }

            trigger.addEventListener('click', (e) => {
                e.stopPropagation();
                const wasOpen = wrap.classList.contains('open');
                document.querySelectorAll('.gpl-cselect-wrap.open').forEach(w => {
                    w.classList.remove('open');
                    const t = w.querySelector('.gpl-cselect-trigger');
                    if (t) t.setAttribute('aria-expanded', 'false');
                });
                if (!wasOpen) {
                    wrap.classList.add('open');
                    trigger.setAttribute('aria-expanded', 'true');
                }
            });

            select.addEventListener('change', syncFromSelect);
            select.style.display = 'none';
            select.parentNode.insertBefore(wrap, select.nextSibling);
            wrap.appendChild(trigger);
            wrap.appendChild(menu);
            select._gplSync = syncFromSelect;
            syncFromSelect();
        });

        if (!window.__gplCustomSelectGlobalBound) {
            window.__gplCustomSelectGlobalBound = true;
            document.addEventListener('click', () => {
                document.querySelectorAll('.gpl-cselect-wrap.open').forEach(w => {
                    w.classList.remove('open');
                    const t = w.querySelector('.gpl-cselect-trigger');
                    if (t) t.setAttribute('aria-expanded', 'false');
                });
            });
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => window.initGplCustomSelects(document));
    } else {
        window.initGplCustomSelects(document);
    }
})();
