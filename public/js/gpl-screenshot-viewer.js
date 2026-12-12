/**
 * GPLMods Full-Screen Protected Screenshot Gallery Viewer
 * - Click / tap any screenshot container to preview full-screen with Prev/Next navigation,
 *   thumbnail strip, keyboard arrows, and touch swipe.
 * - Prevents image downloading via long-press, right-click context menu, and drag-and-drop.
 */
(function () {
    'use strict';

    var viewerEl = null;
    var currentImages = [];
    var currentIndex = 0;
    var currentTitle = 'Screenshots';
    var touchStartX = 0;

    function injectStylesOnce() {
        if (document.getElementById('gpl-ss-viewer-styles')) return;
        var style = document.createElement('style');
        style.id = 'gpl-ss-viewer-styles';
        style.textContent = [
            '.gpl-ss-card{position:relative;display:block;overflow:hidden;border-radius:12px;border:1px solid var(--border-color,color-mix(in srgb,var(--gold,#FFD700) 28%,transparent));background:var(--surface-secondary,transparent);cursor:zoom-in;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;margin:0 0 14px 0;padding:0;line-height:0;break-inside:avoid;}',
            '.gpl-ss-gallery{column-count:auto;}',
            'html[data-color-mode="light"] .gpl-ss-card,html[data-mirror-theme="light"] .gpl-ss-card{background:var(--surface-secondary,#f0f0ee);border-color:var(--border-color,#d8d8d4);}',
            '.gpl-ss-card img,.gpl-ss-protected-img{width:100%;height:auto !important;max-width:100%;display:block;margin:0 !important;pointer-events:none;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;-webkit-user-drag:none;transition:transform 0.25s ease;}',
            '.gpl-ss-card:hover img{transform:scale(1.02);}',
            '.gpl-ss-shield{position:absolute;inset:0;z-index:2;background:transparent;display:flex;align-items:flex-end;justify-content:flex-end;padding:10px;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;}',
            '.gpl-ss-zoom-badge{width:34px;height:34px;border-radius:50%;background:rgba(10,12,18,0.75);color:var(--gold,#FFD700);border:1px solid var(--gold,#FFD700);display:inline-flex;align-items:center;justify-content:center;font-size:0.85rem;box-shadow:0 4px 12px var(--glow-gold,rgba(0,0,0,0.4));pointer-events:none;}',
            '#gplScreenshotViewer{position:fixed;inset:0;z-index:100005;background:rgba(6,8,14,0.96);backdrop-filter:blur(10px);display:none;flex-direction:column;justify-content:space-between;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;}',
            '#gplScreenshotViewer.open{display:flex;}',
            '.gpl-ssv-topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 18px;border-bottom:1px solid rgba(255,255,255,0.1);color:#fff;flex-shrink:0;}',
            '.gpl-ssv-title{font-weight:700;font-size:0.95rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
            '.gpl-ssv-counter{font-size:0.82rem;color:var(--gold,#FFD700);font-weight:700;background:color-mix(in srgb,var(--gold,#FFD700) 15%,transparent);border:1px solid var(--gold,#FFD700);padding:3px 10px;border-radius:999px;flex-shrink:0;}',
            '.gpl-ssv-close{width:38px;height:38px;border-radius:10px;border:1px solid rgba(255,255,255,0.18);background:rgba(255,255,255,0.08);color:#fff;font-size:1.3rem;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;}',
            '.gpl-ssv-stage{position:relative;flex:1;min-height:0;display:flex;align-items:center;justify-content:center;padding:16px 56px;overflow:hidden;}',
            '.gpl-ssv-img-wrap{position:relative;max-width:100%;max-height:100%;display:inline-flex;align-items:center;justify-content:center;}',
            '.gpl-ssv-img{max-width:100%;max-height:calc(100dvh - 175px);width:auto;height:auto;object-fit:contain;border-radius:12px;box-shadow:0 16px 50px rgba(0,0,0,0.7);pointer-events:none;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;-webkit-user-drag:none;}',
            '.gpl-ssv-stage-shield{position:absolute;inset:0;z-index:2;background:transparent;-webkit-touch-callout:none;}',
            '.gpl-ssv-nav{position:absolute;top:50%;transform:translateY(-50%);z-index:4;width:44px;height:44px;border-radius:50%;border:1px solid var(--gold,#FFD700);background:rgba(15,18,26,0.85);color:var(--gold,#FFD700);font-size:1.1rem;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;transition:all 0.2s;}',
            '.gpl-ssv-nav:hover{background:var(--gold,#FFD700);color:var(--accent-contrast,#111);}',
            '.gpl-ssv-prev{left:12px;}.gpl-ssv-next{right:12px;}',
            '.gpl-ssv-thumbs{display:flex;align-items:center;justify-content:center;gap:8px;padding:12px 16px;overflow-x:auto;border-top:1px solid rgba(255,255,255,0.08);flex-shrink:0;}',
            '.gpl-ssv-thumb{position:relative;width:58px;height:42px;border-radius:8px;overflow:hidden;border:2px solid transparent;opacity:0.6;cursor:pointer;flex-shrink:0;background:#161922;padding:0;}',
            '.gpl-ssv-thumb.active{border-color:var(--gold,#FFD700);opacity:1;box-shadow:0 0 12px var(--glow-gold,rgba(255,215,0,0.35));}',
            '.gpl-ssv-thumb img{width:100%;height:100%;object-fit:cover;pointer-events:none;-webkit-touch-callout:none;}',
            '@media (max-width: 640px){.gpl-ssv-stage{padding:12px 10px;}.gpl-ssv-nav{width:38px;height:38px;top:auto;bottom:14px;transform:none;}.gpl-ssv-prev{left:14px;}.gpl-ssv-next{right:14px;}}'
        ].join('');
        document.head.appendChild(style);
    }

    function stopProtectionEvent(e) {
        if (e) e.preventDefault();
        return false;
    }

    function ensureViewer() {
        injectStylesOnce();
        if (viewerEl) return viewerEl;

        var el = document.createElement('div');
        el.id = 'gplScreenshotViewer';
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-modal', 'true');
        el.innerHTML = [
            '<div class="gpl-ssv-topbar">',
            '  <div class="gpl-ssv-title" id="gplSsvTitle">Screenshots</div>',
            '  <div style="display:flex;align-items:center;gap:10px;">',
            '    <span class="gpl-ssv-counter" id="gplSsvCounter">1 / 1</span>',
            '    <button type="button" class="gpl-ssv-close" id="gplSsvClose" aria-label="Close Fullscreen">&times;</button>',
            '  </div>',
            '</div>',
            '<div class="gpl-ssv-stage" id="gplSsvStage">',
            '  <button type="button" class="gpl-ssv-nav gpl-ssv-prev" id="gplSsvPrev" aria-label="Previous Screenshot"><i class="fas fa-chevron-left"></i></button>',
            '  <div class="gpl-ssv-img-wrap">',
            '    <img id="gplSsvImage" class="gpl-ssv-img" alt="Fullscreen Screenshot" draggable="false">',
            '    <div class="gpl-ssv-stage-shield"></div>',
            '  </div>',
            '  <button type="button" class="gpl-ssv-nav gpl-ssv-next" id="gplSsvNext" aria-label="Next Screenshot"><i class="fas fa-chevron-right"></i></button>',
            '</div>',
            '<div class="gpl-ssv-thumbs" id="gplSsvThumbs"></div>'
        ].join('');

        el.addEventListener('contextmenu', stopProtectionEvent);
        el.addEventListener('dragstart', stopProtectionEvent);
        document.body.appendChild(el);

        document.getElementById('gplSsvClose').addEventListener('click', closeViewer);
        document.getElementById('gplSsvPrev').addEventListener('click', function (e) { e.stopPropagation(); stepViewer(-1); });
        document.getElementById('gplSsvNext').addEventListener('click', function (e) { e.stopPropagation(); stepViewer(1); });

        var stage = document.getElementById('gplSsvStage');
        stage.addEventListener('click', function (e) {
            if (e.target === stage) closeViewer();
        });
        stage.addEventListener('touchstart', function (e) {
            if (e.touches && e.touches.length === 1) touchStartX = e.touches[0].clientX;
        }, { passive: true });
        stage.addEventListener('touchend', function (e) {
            if (!touchStartX || !e.changedTouches || !e.changedTouches.length) return;
            var dx = e.changedTouches[0].clientX - touchStartX;
            touchStartX = 0;
            if (Math.abs(dx) > 45) stepViewer(dx < 0 ? 1 : -1);
        }, { passive: true });

        document.addEventListener('keydown', function (e) {
            if (!viewerEl || !viewerEl.classList.contains('open')) return;
            if (e.key === 'Escape') closeViewer();
            else if (e.key === 'ArrowLeft') stepViewer(-1);
            else if (e.key === 'ArrowRight') stepViewer(1);
        });

        viewerEl = el;
        return viewerEl;
    }

    function renderViewerSlide() {
        if (!currentImages.length) return;
        if (currentIndex < 0) currentIndex = currentImages.length - 1;
        if (currentIndex >= currentImages.length) currentIndex = 0;

        var imgEl = document.getElementById('gplSsvImage');
        var counterEl = document.getElementById('gplSsvCounter');
        var titleEl = document.getElementById('gplSsvTitle');
        var prevBtn = document.getElementById('gplSsvPrev');
        var nextBtn = document.getElementById('gplSsvNext');
        var thumbsEl = document.getElementById('gplSsvThumbs');

        if (imgEl) imgEl.src = currentImages[currentIndex];
        if (counterEl) counterEl.textContent = (currentIndex + 1) + ' / ' + currentImages.length;
        if (titleEl) titleEl.textContent = currentTitle || 'Screenshot Preview';

        var showNav = currentImages.length > 1;
        if (prevBtn) prevBtn.style.display = showNav ? 'inline-flex' : 'none';
        if (nextBtn) nextBtn.style.display = showNav ? 'inline-flex' : 'none';

        if (thumbsEl) {
            thumbsEl.innerHTML = '';
            currentImages.forEach(function (src, idx) {
                var btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'gpl-ssv-thumb' + (idx === currentIndex ? ' active' : '');
                btn.innerHTML = '<img src="' + String(src).replace(/"/g, '&quot;') + '" alt="Thumb ' + (idx + 1) + '" draggable="false">';
                btn.addEventListener('click', function () {
                    currentIndex = idx;
                    renderViewerSlide();
                });
                thumbsEl.appendChild(btn);
            });
            thumbsEl.style.display = showNav ? 'flex' : 'none';
        }
    }

    function stepViewer(delta) {
        currentIndex += delta;
        renderViewerSlide();
    }

    function closeViewer() {
        if (!viewerEl) return;
        viewerEl.classList.remove('open');
        document.body.style.overflow = '';
    }

    window.openGplScreenshotGallery = function (urls, startIdx, title) {
        var list = (Array.isArray(urls) ? urls : []).filter(Boolean);
        if (!list.length) return;
        ensureViewer();
        currentImages = list;
        currentIndex = Math.max(0, Math.min(list.length - 1, Number(startIdx || 0)));
        currentTitle = title || 'Screenshot Preview';
        renderViewerSlide();
        viewerEl.classList.add('open');
        document.body.style.overflow = 'hidden';
    };

    function bindContainers() {
        injectStylesOnce();
        document.querySelectorAll('.gpl-ss-gallery').forEach(function (gallery) {
            if (gallery.dataset.ssBound === 'true') return;
            gallery.dataset.ssBound = 'true';

            gallery.addEventListener('contextmenu', stopProtectionEvent);
            gallery.addEventListener('dragstart', stopProtectionEvent);

            var cards = Array.from(gallery.querySelectorAll('.gpl-ss-card'));
            var urls = cards.map(function (c) { return c.getAttribute('data-ss-src'); }).filter(Boolean);
            var title = gallery.getAttribute('data-ss-title') || document.title || 'Screenshots';

            cards.forEach(function (card, idx) {
                card.addEventListener('contextmenu', stopProtectionEvent);
                card.addEventListener('dragstart', stopProtectionEvent);
                card.addEventListener('click', function (e) {
                    e.preventDefault();
                    e.stopPropagation();
                    window.openGplScreenshotGallery(urls, idx, title);
                });
            });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', bindContainers);
    } else {
        bindContainers();
    }
    window.rebindGplScreenshotGalleries = bindContainers;
})();
