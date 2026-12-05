/**
 * GPLMods Static Download Mirror Embed Plugin (Auto-Refreshing Local Cache Widget)
 *
 * Lightweight external integration:
 *   <div data-gplmods-embed="MOD_OR_VARIANT_ID"></div>
 *   <script src="https://YOUR_GPLMODS_DOMAIN/js/gpl-embed-widget.js" defer></script>
 *
 * Stores metadata & release snapshot locally in localStorage so pages render immediately,
 * and silently fetches fresh updates from /api/embed/mod/:id.json in the background.
 */
(function () {
    'use strict';

    var STORAGE_PREFIX = 'gplmods_embed_v1_';
    var DEFAULT_REFRESH_MS = 5 * 60 * 1000;
    var currentScript = document.currentScript;
    var defaultOrigin = window.location.origin;

    if (currentScript && currentScript.src) {
        try {
            defaultOrigin = new URL(currentScript.src).origin;
        } catch (e) {}
    }

    function escapeHtml(str) {
        return String(str || '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function readCache(key) {
        try {
            var raw = localStorage.getItem(key);
            return raw ? JSON.parse(raw) : null;
        } catch (e) {
            return null;
        }
    }

    function writeCache(key, payload) {
        try {
            localStorage.setItem(key, JSON.stringify(payload));
        } catch (e) {}
    }

    function renderCard(container, mod, origin, syncNote) {
        var mirrorUrl = mod.mirrorUrl || (origin + '/embed/mod/' + encodeURIComponent(mod.id));
        var isLight = container.getAttribute('data-theme') === 'light';
        var bg = isLight ? '#FFFFFF' : '#14171f';
        var subBg = isLight ? '#F0F0EE' : '#1d222e';
        var ink = isLight ? '#171717' : '#f3f4f6';
        var muted = isLight ? '#666666' : '#9ca3af';
        var border = isLight ? '#E2E2DF' : '#2c3344';
        var accent = isLight ? '#B8860B' : '#FFD700';
        var btnInk = isLight ? '#FFFFFF' : '#111111';

        var ratingPill = (typeof mod.averageRating === 'number' && mod.averageRating > 0)
            ? '<span style="padding:2px 8px;border-radius:999px;background:' + subBg + ';color:' + accent + ';font-weight:700;">&#9733; ' + mod.averageRating.toFixed(1) + ' (' + (mod.ratingCount || 0) + ')</span>'
            : '';
        var workingPill = (typeof mod.workingPercent === 'number')
            ? '<span style="padding:2px 8px;border-radius:999px;background:' + subBg + ';color:#22c55e;font-weight:700;">' + mod.workingPercent + '% Working</span>'
            : '';

        container.innerHTML =
            '<div style="box-sizing:border-box;font-family:system-ui,-apple-system,sans-serif;background:' + bg + ';color:' + ink + ';border:1px solid ' + border + ';border-radius:14px;padding:14px 16px;max-width:440px;width:100%;box-shadow:0 8px 24px rgba(0,0,0,0.18);">' +
                '<div style="display:flex;gap:12px;align-items:center;">' +
                    '<img src="' + escapeHtml(mod.iconUrl || (origin + '/images/default-app-icon.png')) + '" alt="' + escapeHtml(mod.name) + '" style="width:52px;height:52px;border-radius:12px;object-fit:cover;border:1px solid ' + border + ';flex-shrink:0;">' +
                    '<div style="min-width:0;flex:1;">' +
                        '<div style="font-size:15px;font-weight:800;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">' + escapeHtml(mod.name) + '</div>' +
                        '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;font-size:11px;">' +
                            '<span style="padding:2px 8px;border-radius:999px;background:' + subBg + ';border:1px solid ' + accent + ';color:' + accent + ';font-weight:700;">v' + escapeHtml(mod.version || 'Latest') + '</span>' +
                            '<span style="padding:2px 8px;border-radius:999px;background:' + subBg + ';color:' + muted + ';">' + escapeHtml((mod.category || 'mod').toUpperCase()) + '</span>' +
                            '<span style="padding:2px 8px;border-radius:999px;background:' + subBg + ';color:' + muted + ';">' + escapeHtml(mod.fileSizeFormatted || '') + '</span>' +
                            ratingPill +
                            workingPill +
                        '</div>' +
                    '</div>' +
                '</div>' +
                '<p style="font-size:12px;color:' + muted + ';margin:10px 0 12px;line-height:1.45;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;">' +
                    escapeHtml(String(mod.modDescription || mod.modFeatures || '').replace(/<[^>]+>/g, ' ').trim()) +
                '</p>' +
                '<a href="' + escapeHtml(mirrorUrl) + '" target="_blank" rel="noopener" style="box-sizing:border-box;display:flex;align-items:center;justify-content:center;gap:8px;width:100%;padding:10px 14px;border-radius:10px;background:' + accent + ';color:' + btnInk + ';text-decoration:none;font-weight:800;font-size:13px;">' +
                    'Get It on GPLMods' +
                '</a>' +
                '<div style="margin-top:9px;display:flex;justify-content:space-between;align-items:center;font-size:10px;color:' + muted + ';">' +
                    '<span>' + escapeHtml(syncNote || 'Cached locally') + '</span>' +
                    '<a href="' + escapeHtml(origin) + '" target="_blank" rel="noopener" style="color:' + accent + ';text-decoration:none;font-weight:700;">Powered by GPLMods</a>' +
                '</div>' +
            '</div>';
    }

    function syncContainer(container) {
        var modId = container.getAttribute('data-gplmods-embed');
        if (!modId) return;

        var origin = container.getAttribute('data-origin') || defaultOrigin;
        var refreshMinutes = parseFloat(container.getAttribute('data-refresh-minutes') || '5');
        var maxAgeMs = Number.isFinite(refreshMinutes) && refreshMinutes >= 0 ? refreshMinutes * 60 * 1000 : DEFAULT_REFRESH_MS;
        var cacheKey = STORAGE_PREFIX + modId;
        var cached = readCache(cacheKey);

        if (cached && cached.mod) {
            renderCard(container, cached.mod, origin, 'Instant Local Mirror (Auto-Sync)');
        }

        var isStale = !cached || !cached.cachedAt || (Date.now() - cached.cachedAt > maxAgeMs) || container.getAttribute('data-force-sync') === 'true';
        if (!isStale && cached && cached.mod) {
            return;
        }

        fetch(origin + '/api/embed/mod/' + encodeURIComponent(modId) + '.json')
            .then(function (r) { return r.json(); })
            .then(function (data) {
                if (!data || !data.success || !data.mod) return;
                writeCache(cacheKey, {
                    etag: data.etag,
                    mod: data.mod,
                    cachedAt: Date.now()
                });
                renderCard(container, data.mod, origin, 'Synced v' + (data.mod.version || 'Latest'));
            })
            .catch(function () {
                if (!cached) {
                    var fallbackMirror = origin + '/embed/mod/' + encodeURIComponent(modId);
                    container.innerHTML = '<a href="' + escapeHtml(fallbackMirror) + '" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:8px;padding:10px 16px;border-radius:10px;background:#FFD700;color:#111;font-weight:800;font-family:system-ui,sans-serif;text-decoration:none;">Get It on GPLMods</a>';
                }
            });
    }

    function initEmbeds() {
        document.querySelectorAll('[data-gplmods-embed]').forEach(syncContainer);
    }

    window.GPLEmbedWidget = { refreshAll: initEmbeds };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initEmbeds);
    } else {
        initEmbeds();
    }
})();
