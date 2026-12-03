/**
 * GPLMods Embeddable Search Engine Widget (v1)
 * Drop into any external website:
 *   <div id="gplmods-search-widget" data-api-key="OPTIONAL_DEV_KEY"></div>
 *   <script src="https://YOUR_SITE/js/gpl-search-widget.js" defer></script>
 */
(function () {
    'use strict';

    var currentScript = document.currentScript;
    var baseOrigin = '';
    if (currentScript && currentScript.src) {
        try {
            baseOrigin = new URL(currentScript.src).origin;
        } catch (e) {
            baseOrigin = window.location.origin;
        }
    } else {
        baseOrigin = window.location.origin;
    }

    function escapeHtml(str) {
        return String(str || '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function mountWidget(container) {
        if (!container || container.getAttribute('data-gpl-mounted')) return;
        container.setAttribute('data-gpl-mounted', 'true');

        var apiKey = container.getAttribute('data-api-key') || '';
        var customOrigin = container.getAttribute('data-origin') || baseOrigin;
        var placeholder = container.getAttribute('data-placeholder') || 'Search GPLMods games, apps, guides & site pages...';

        container.innerHTML =
            '<div class="gplw-box" style="font-family:system-ui,-apple-system,sans-serif;background:#141414;color:#ffffff;border:1px solid #2e2e2e;border-radius:14px;padding:14px;max-width:680px;margin:0 auto;">' +
                '<form class="gplw-form" style="display:flex;gap:8px;align-items:center;">' +
                    '<input type="search" class="gplw-input" placeholder="' + escapeHtml(placeholder) + '" style="flex:1;padding:10px 14px;border-radius:10px;border:1px solid #3a3a3a;background:#0a0a0a;color:#fff;font-size:14px;outline:none;">' +
                    '<button type="submit" style="padding:10px 16px;border-radius:10px;border:none;background:#FFD700;color:#111;font-weight:700;font-size:14px;cursor:pointer;">Search</button>' +
                '</form>' +
                '<div class="gplw-results" style="margin-top:12px;display:flex;flex-direction:column;gap:8px;"></div>' +
                '<div style="margin-top:10px;display:flex;justify-content:space-between;align-items:center;font-size:11px;color:#999;">' +
                    '<span>Multi-Source Results: Mods + GPLMods Site</span>' +
                    '<a href="' + escapeHtml(customOrigin) + '" target="_blank" rel="noopener" style="color:#FFD700;text-decoration:none;font-weight:600;">Powered by GPLMods</a>' +
                '</div>' +
            '</div>';

        var form = container.querySelector('.gplw-form');
        var input = container.querySelector('.gplw-input');
        var resultsEl = container.querySelector('.gplw-results');

        async function runSearch(query) {
            resultsEl.innerHTML = '<div style="font-size:13px;color:#aaa;padding:8px;">Searching GPLMods...</div>';
            try {
                var headers = {};
                if (apiKey) headers['X-API-Key'] = apiKey;
                var resp = await fetch(customOrigin + '/api/search/v1?q=' + encodeURIComponent(query) + '&limit=8', { headers: headers });
                var data = await resp.json();
                var items = (data && Array.isArray(data.results)) ? data.results : [];
                if (!items.length) {
                    resultsEl.innerHTML = '<div style="font-size:13px;color:#aaa;padding:8px;">No matching results found on GPLMods.</div>';
                    return;
                }
                resultsEl.innerHTML = items.map(function (item) {
                    return '<a href="' + escapeHtml(item.url) + '" target="_blank" rel="noopener" style="display:flex;justify-content:space-between;gap:10px;align-items:flex-start;padding:10px 12px;border-radius:10px;background:#1c1c1c;border:1px solid #2d2d2d;text-decoration:none;color:#fff;">' +
                        '<div style="min-width:0;">' +
                            '<div style="font-weight:700;font-size:14px;color:#FFD700;">' + escapeHtml(item.title) + '</div>' +
                            '<div style="font-size:12px;color:#ccc;margin-top:2px;">' + escapeHtml(item.snippet || '') + '</div>' +
                        '</div>' +
                        '<span style="flex-shrink:0;font-size:10px;text-transform:uppercase;padding:3px 8px;border-radius:999px;background:#2a2a2a;color:#ddd;">' + escapeHtml(item.source || item.type) + '</span>' +
                    '</a>';
                }).join('');
            } catch (err) {
                resultsEl.innerHTML = '<div style="font-size:13px;color:#f87171;padding:8px;">Search request failed.</div>';
            }
        }

        form.addEventListener('submit', function (e) {
            e.preventDefault();
            runSearch(input.value.trim());
        });

        runSearch('');
    }

    function boot() {
        document.querySelectorAll('#gplmods-search-widget, [data-gplmods-search]').forEach(mountWidget);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
