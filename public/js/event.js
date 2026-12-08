/**
 * ============================================================================
 * GPL MODS REGION-BASED EVENTS, HEADER FX, LOTTIE & CARD THEME ENGINE (event.js)
 * - Auto-activates active database events using visitor's local YYYY-MM-DD date
 * - Scopes canvas particle FX strictly inside .main-header (never fullscreen)
 * - Mounts local vector Lottie animations beside the logo event badge
 * - Skins mod cards, headers, download buttons & borders globally per event
 * - Syncs with custom textured select controls & respects prefers-reduced-motion
 * ============================================================================
 */
(function () {
    'use strict';

    const COUNTRY_STORAGE_KEY = 'gpl_event_country';
    const GLOBAL_TOGGLE_KEY = 'gpl_event_show_global';

    const COUNTRY_OPTIONS = [
        { code: 'IN', label: 'India' },
        { code: 'US', label: 'United States' },
        { code: 'GB', label: 'United Kingdom' },
        { code: 'CA', label: 'Canada' },
        { code: 'AU', label: 'Australia' },
        { code: 'DE', label: 'Germany' },
        { code: 'FR', label: 'France' },
        { code: 'JP', label: 'Japan' },
        { code: 'BR', label: 'Brazil' },
        { code: 'ID', label: 'Indonesia' },
        { code: 'GLOBAL', label: 'Global / Brand Only' }
    ];

    const EVENT_LOTTIE_MAP = {
        snow: '/animations/event-snow.json',
        spooky: '/animations/event-spooky.json',
        diya: '/animations/event-diya.json',
        fireworks: '/animations/event-fireworks.json',
        birthday: '/animations/event-birthday.json',
        confetti: '/animations/success-confetti.json',
        sparkles: '/animations/crown.json'
    };

    function getLocalDateKey() {
        const now = new Date();
        const y = now.getFullYear();
        const m = String(now.getMonth() + 1).padStart(2, '0');
        const d = String(now.getDate()).padStart(2, '0');
        return `${y}-${m}-${d}`;
    }

    function detectDefaultCountry() {
        try {
            const saved = localStorage.getItem(COUNTRY_STORAGE_KEY);
            if (saved) return saved.toUpperCase();

            const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
            if (/Calcutta|Kolkata|Asia\/Delhi|Asia\/Mumbai/i.test(tz)) return 'IN';
            if (/America\//i.test(tz)) return 'US';
            if (/Europe\/London/i.test(tz)) return 'GB';

            const lang = (navigator.language || 'en-US').split('-')[1];
            if (lang && COUNTRY_OPTIONS.some(c => c.code === lang.toUpperCase())) {
                return lang.toUpperCase();
            }
        } catch (_) {}
        return 'IN';
    }

    function isGlobalEventsEnabled() {
        return localStorage.getItem(GLOBAL_TOGGLE_KEY) === 'true';
    }

    function escapeHtml(str) {
        return String(str || '').replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));
    }

    const NOTO_CDN_BASE = 'https://fonts.gstatic.com/s/e/notoemoji/latest/';
    const emojiSpriteCache = new Map();

    function emojiToCodepointLocal(emojiStr) {
        if (window.GPLNotoEmoji && typeof window.GPLNotoEmoji.emojiToCodepoint === 'function') {
            return window.GPLNotoEmoji.emojiToCodepoint(emojiStr);
        }
        const clean = String(emojiStr || '').trim();
        if (!clean) return '';
        const parts = [];
        for (let i = 0; i < clean.length; ) {
            const cp = clean.codePointAt(i);
            i += cp > 0xFFFF ? 2 : 1;
            if (cp === 0xFE0F || cp === 0xFE0E) continue;
            parts.push(cp.toString(16).toLowerCase());
        }
        return parts.join('_');
    }

    function getAnimatedNotoUrl(emojiStr) {
        if (window.GPLNotoEmoji && typeof window.GPLNotoEmoji.getAnimatedUrl === 'function') {
            return window.GPLNotoEmoji.getAnimatedUrl(emojiStr, 'webp');
        }
        const cp = emojiToCodepointLocal(emojiStr);
        return cp ? `${NOTO_CDN_BASE}${cp}/512.webp` : '';
    }

    function splitGraphemes(text) {
        const str = String(text || '');
        if (!str) return [];
        if (typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function') {
            try {
                const seg = new Intl.Segmenter(undefined, { granularity: 'grapheme' });
                return Array.from(seg.segment(str), s => s.segment);
            } catch (_) {}
        }
        const matched = str.match(/(\p{Regional_Indicator}{2}|\p{Extended_Pictographic}(?:\uFE0F|\u200D\p{Extended_Pictographic})*|.)/gu);
        return matched || [str];
    }

    function isEmojiGrapheme(g) {
        if (!g) return false;
        try {
            return /\p{Extended_Pictographic}|\p{Regional_Indicator}{2}/u.test(g);
        } catch (_) {
            return /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(g);
        }
    }

    function extractEmojisFromText(text) {
        return splitGraphemes(text).filter(isEmojiGrapheme);
    }

    function renderTextWithAnimatedNoto(rawText) {
        const segments = splitGraphemes(rawText);
        return segments.map(seg => {
            if (!isEmojiGrapheme(seg)) {
                return escapeHtml(seg);
            }
            const url = getAnimatedNotoUrl(seg);
            if (!url) return escapeHtml(seg);
            const safeAlt = escapeHtml(seg);
            const safeUrl = escapeHtml(url);
            return `<img src="${safeUrl}" alt="${safeAlt}" title="${safeAlt}" class="gpl-event-noto-emoji" loading="lazy" decoding="async" onerror="this.replaceWith(document.createTextNode(this.alt))">`;
        }).join('');
    }

    function getEmojiSprite(glyph) {
        if (!glyph) return null;
        if (emojiSpriteCache.has(glyph)) return emojiSpriteCache.get(glyph);
        const url = getAnimatedNotoUrl(glyph);
        if (!url) return null;
        const entry = { img: new Image(), loaded: false, failed: false };
        entry.img.crossOrigin = 'anonymous';
        entry.img.onload = () => { entry.loaded = true; };
        entry.img.onerror = () => { entry.failed = true; };
        entry.img.src = url;
        emojiSpriteCache.set(glyph, entry);
        return entry;
    }

    function ensureLottieRuntimeLoaded() {
        if (window.__lottieScriptLoaded) return;
        if (typeof customElements !== 'undefined' && customElements.get('lottie-player')) {
            window.__lottieScriptLoaded = true;
            return;
        }
        window.__lottieScriptLoaded = true;
        const s = document.createElement('script');
        s.src = '/js/lottie-player.js';
        s.defer = true;
        document.body.appendChild(s);
    }

    let rafId = null;
    let resizeHandler = null;
    let visHandler = null;
    let rolloverTimer = null;
    let lastCheckedDate = getLocalDateKey();

    function destroyHeaderCanvasFx() {
        if (rafId) {
            cancelAnimationFrame(rafId);
            rafId = null;
        }
        if (resizeHandler) {
            window.removeEventListener('resize', resizeHandler);
            resizeHandler = null;
        }
        if (visHandler) {
            document.removeEventListener('visibilitychange', visHandler);
            visHandler = null;
        }
        const existingClip = document.getElementById('gpl-header-event-clip');
        if (existingClip) existingClip.remove();
        const legacyOverlay = document.getElementById('gpl-event-fx-layer');
        if (legacyOverlay) legacyOverlay.remove();
    }

    function mountHeaderScopedEffect(eventObj) {
        destroyHeaderCanvasFx();

        if (!eventObj || !eventObj.effectType || eventObj.effectType === 'none') return;
        const reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        if (reducedMotion) return;

        const headerEl = document.querySelector('.main-header, .sticky-header, header');
        if (!headerEl) return;

        const clipWrap = document.createElement('div');
        clipWrap.id = 'gpl-header-event-clip';
        clipWrap.className = 'gpl-header-fx-clip';
        clipWrap.setAttribute('aria-hidden', 'true');

        const canvas = document.createElement('canvas');
        canvas.id = 'gpl-header-event-canvas';
        canvas.style.cssText = 'width:100%;height:100%;display:block;';
        clipWrap.appendChild(canvas);

        if (headerEl.firstChild) {
            headerEl.insertBefore(clipWrap, headerEl.firstChild);
        } else {
            headerEl.appendChild(clipWrap);
        }

        const ctx = canvas.getContext('2d');
        if (!ctx) return;

        let width = headerEl.clientWidth || window.innerWidth;
        let height = headerEl.clientHeight || 72;
        const dpr = Math.min(window.devicePixelRatio || 1, 1.5);

        function updateSize() {
            width = Math.max(240, headerEl.clientWidth || window.innerWidth);
            height = Math.max(54, headerEl.clientHeight || 72);
            canvas.width = Math.floor(width * dpr);
            canvas.height = Math.floor(height * dpr);
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        }
        updateSize();
        resizeHandler = updateSize;
        window.addEventListener('resize', resizeHandler);

        const isMobile = window.innerWidth < 768;
        const particleCap = isMobile ? 16 : 30;
        const fxType = eventObj.effectType;
        const primary = eventObj.logoColor || '#FFD700';
        const secondary = eventObj.accentColor || '#ff9900';
        const customEmojis = extractEmojisFromText(`${eventObj.headerText || ''} ${eventObj.emojiDecoration || ''}`);
        customEmojis.forEach(getEmojiSprite);

        const particles = [];
        for (let i = 0; i < particleCap; i++) {
            particles.push(createParticle(true));
        }

        function pickEventGlyph(defaults) {
            const pool = customEmojis.length > 0 ? [...customEmojis, ...defaults] : defaults;
            const g = pool[Math.floor(Math.random() * pool.length)];
            getEmojiSprite(g);
            return g;
        }

        function createParticle(randomPos = false) {
            const x = Math.random() * width;
            if (fxType === 'snow') {
                return {
                    x,
                    y: randomPos ? Math.random() * height : -8,
                    r: 1.4 + Math.random() * 2.4,
                    vx: (Math.random() - 0.5) * 0.55,
                    vy: 0.45 + Math.random() * 0.75,
                    alpha: 0.45 + Math.random() * 0.5
                };
            }
            if (fxType === 'birthday') {
                const glyph = pickEventGlyph(['🎈', '🎂', '🎉']);
                return {
                    x,
                    y: randomPos ? Math.random() * height : height + 16,
                    size: isMobile ? 13 : (14 + Math.random() * 6),
                    vx: (Math.random() - 0.5) * 0.45,
                    vy: -(0.35 + Math.random() * 0.65),
                    wobble: Math.random() * Math.PI * 2,
                    glyph
                };
            }
            if (fxType === 'diya') {
                const glyph = pickEventGlyph(['🪔', '✨']);
                return {
                    x,
                    y: randomPos ? Math.random() * height : height + 14,
                    size: glyph === '🪔' ? (isMobile ? 14 : 17) : 12,
                    vx: (Math.random() - 0.5) * 0.35,
                    vy: -(0.28 + Math.random() * 0.5),
                    wobble: Math.random() * Math.PI * 2,
                    glyph
                };
            }
            if (fxType === 'spooky') {
                const glyph = pickEventGlyph(['🎃', '👻', '🕸️']);
                return {
                    x,
                    y: randomPos ? Math.random() * height : -14,
                    size: isMobile ? 13 : (14 + Math.random() * 6),
                    vx: (Math.random() - 0.5) * 0.5,
                    vy: 0.35 + Math.random() * 0.55,
                    wobble: Math.random() * Math.PI * 2,
                    glyph
                };
            }
            if (customEmojis.length > 0 && fxType === 'sparkles') {
                const glyph = pickEventGlyph(['✨']);
                return {
                    x,
                    y: randomPos ? Math.random() * height : -12,
                    size: isMobile ? 12 : (13 + Math.random() * 5),
                    vx: (Math.random() - 0.5) * 0.45,
                    vy: 0.35 + Math.random() * 0.55,
                    wobble: Math.random() * Math.PI * 2,
                    glyph
                };
            }
            if (fxType === 'fireworks') {
                return {
                    cx: width * (0.08 + Math.random() * 0.84),
                    cy: height * (0.22 + Math.random() * 0.56),
                    radius: 0,
                    maxRadius: 16 + Math.random() * 24,
                    spokes: 8 + Math.floor(Math.random() * 5),
                    color: Math.random() < 0.5 ? primary : secondary,
                    speed: 0.65 + Math.random() * 0.6,
                    alpha: 1,
                    wait: randomPos ? Math.floor(Math.random() * 60) : 0
                };
            }
            const palette = [primary, secondary, '#ffffff', '#38bdf8', '#4ade80'];
            return {
                x,
                y: randomPos ? Math.random() * height : -8,
                w: 4 + Math.random() * 4,
                h: 3 + Math.random() * 4,
                vx: (Math.random() - 0.5) * 0.9,
                vy: 0.55 + Math.random() * 0.9,
                rot: Math.random() * Math.PI,
                vRot: (Math.random() - 0.5) * 0.1,
                color: palette[Math.floor(Math.random() * palette.length)]
            };
        }

        let paused = document.visibilityState === 'hidden';
        visHandler = () => {
            paused = document.visibilityState === 'hidden';
            if (!paused && !rafId) loop();
        };
        document.addEventListener('visibilitychange', visHandler);

        let frameCount = 0;
        function loop() {
            if (paused) {
                rafId = null;
                return;
            }
            frameCount++;
            if (!isMobile || frameCount % 2 === 0) {
                ctx.clearRect(0, 0, width, height);

                for (let i = 0; i < particles.length; i++) {
                    const p = particles[i];
                    if (fxType === 'snow') {
                        p.x += p.vx;
                        p.y += p.vy;
                        if (p.y > height + 8) particles[i] = createParticle(false);
                        ctx.beginPath();
                        ctx.fillStyle = `rgba(224, 242, 254, ${p.alpha})`;
                        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
                        ctx.fill();
                    } else if (fxType === 'birthday' || fxType === 'diya' || fxType === 'spooky' || p.glyph) {
                        p.wobble += 0.035;
                        p.x += p.vx + Math.sin(p.wobble) * 0.35;
                        p.y += p.vy;
                        if ((p.vy < 0 && p.y < -18) || (p.vy > 0 && p.y > height + 18)) {
                            particles[i] = createParticle(false);
                        }
                        const sprite = getEmojiSprite(p.glyph);
                        ctx.globalAlpha = 0.9;
                        if (sprite && sprite.loaded && !sprite.failed) {
                            ctx.drawImage(sprite.img, p.x, p.y - p.size * 0.8, p.size, p.size);
                        } else {
                            ctx.font = `${Math.round(p.size)}px sans-serif`;
                            ctx.fillText(p.glyph, p.x, p.y);
                        }
                        ctx.globalAlpha = 1;
                    } else if (fxType === 'fireworks') {
                        if (p.wait > 0) {
                            p.wait--;
                            continue;
                        }
                        p.radius += p.speed;
                        p.alpha = Math.max(0, 1 - p.radius / p.maxRadius);
                        if (p.alpha <= 0.03) {
                            particles[i] = createParticle(false);
                            particles[i].wait = Math.floor(Math.random() * 40);
                            continue;
                        }
                        for (let s = 0; s < p.spokes; s++) {
                            const angle = (Math.PI * 2 * s) / p.spokes;
                            const px = p.cx + Math.cos(angle) * p.radius;
                            const py = p.cy + Math.sin(angle) * p.radius;
                            ctx.beginPath();
                            ctx.fillStyle = p.color;
                            ctx.globalAlpha = p.alpha;
                            ctx.arc(px, py, 1.8, 0, Math.PI * 2);
                            ctx.fill();
                        }
                        ctx.globalAlpha = 1;
                    } else {
                        p.x += p.vx;
                        p.y += p.vy;
                        p.rot += p.vRot;
                        if (p.y > height + 10) particles[i] = createParticle(false);
                        ctx.save();
                        ctx.translate(p.x, p.y);
                        ctx.rotate(p.rot);
                        ctx.fillStyle = p.color;
                        ctx.globalAlpha = 0.8;
                        ctx.fillRect(-p.w / 2, -p.h / 2, p.w, p.h);
                        ctx.restore();
                    }
                }
            }
            rafId = requestAnimationFrame(loop);
        }
        loop();
    }

    function applyEventToHeaderAndSite(activeEvent, allActiveEvents) {
        const root = document.documentElement;
        const logoLink = document.querySelector('.main-header .logo, .sticky-header .logo');
        const suffixEl = document.getElementById('gpl-logo-event-suffix');

        if (!activeEvent) {
            root.removeAttribute('data-active-event');
            root.style.removeProperty('--event-logo-color');
            root.style.removeProperty('--event-accent-color');
            if (logoLink) {
                logoLink.classList.remove('gpl-event-logo-active');
                logoLink.style.removeProperty('--event-logo-color');
                logoLink.style.removeProperty('--event-accent-color');
            }
            if (suffixEl) {
                suffixEl.style.display = 'none';
                suffixEl.innerHTML = '';
            }
            destroyHeaderCanvasFx();
            return;
        }

        const fxType = activeEvent.effectType || 'sparkles';
        const primary = activeEvent.logoColor || '#FFD700';
        const secondary = activeEvent.accentColor || '#ff9900';

        // Apply global site-wide event styling hooks (mod cards, borders, buttons, headers)
        root.setAttribute('data-active-event', fxType);
        root.style.setProperty('--event-logo-color', primary);
        root.style.setProperty('--event-accent-color', secondary);

        if (logoLink) {
            logoLink.classList.add('gpl-event-logo-active');
            logoLink.style.setProperty('--event-logo-color', primary);
            logoLink.style.setProperty('--event-accent-color', secondary);
        }

        if (suffixEl) {
            const label = activeEvent.headerText || `${activeEvent.emojiDecoration ? activeEvent.emojiDecoration + ' ' : ''}${activeEvent.title}`;
            const lottieSrc = EVENT_LOTTIE_MAP[fxType] || '';
            const lottieMarkup = lottieSrc
                ? `<lottie-player src="${escapeHtml(lottieSrc)}" background="transparent" speed="1" class="gpl-event-lottie" loop autoplay aria-hidden="true"></lottie-player>`
                : '';
            suffixEl.innerHTML = `<span class="gpl-event-pill" data-event-fx="${escapeHtml(fxType)}">${lottieMarkup}<span class="gpl-event-label-text">${renderTextWithAnimatedNoto(label)}</span></span>`;
            suffixEl.style.display = 'inline-flex';
            suffixEl.style.setProperty('--event-pill-color', primary);
            suffixEl.style.setProperty('--event-pill-accent', secondary);
            if (Array.isArray(allActiveEvents) && allActiveEvents.length > 1) {
                suffixEl.title = allActiveEvents.map(e => e.headerText || e.title).join(' | ');
            }
            if (lottieSrc) ensureLottieRuntimeLoaded();
        }

        mountHeaderScopedEffect(activeEvent);
    }

    async function loadActiveEvents() {
        const country = detectDefaultCountry();
        const showGlobal = isGlobalEventsEnabled();
        const localDate = getLocalDateKey();

        const countrySelect = document.getElementById('gpl-event-country-select');
        if (countrySelect) {
            countrySelect.value = country;
            if (typeof countrySelect._gplSync === 'function') countrySelect._gplSync();
        }

        const globalBtn = document.getElementById('gpl-event-global-toggle');
        if (globalBtn) {
            globalBtn.setAttribute('aria-pressed', showGlobal ? 'true' : 'false');
            globalBtn.classList.toggle('active', showGlobal);
            const stateSpan = globalBtn.querySelector('.event-global-state');
            if (stateSpan) stateSpan.textContent = showGlobal ? 'ON (All Countries)' : 'OFF';
        }

        try {
            const url = `/api/events/active?country=${encodeURIComponent(country)}&showGlobal=${showGlobal ? '1' : '0'}&date=${encodeURIComponent(localDate)}`;
            const res = await fetch(url, { cache: 'no-store' });
            if (!res.ok) return;
            const data = await res.json();
            if (!data || !data.success) return;

            const events = Array.isArray(data.events) ? data.events : [];
            const active = events[0] || null;
            applyEventToHeaderAndSite(active, events);

            const statusEl = document.getElementById('gpl-event-active-summary');
            if (statusEl) {
                if (active) {
                    statusEl.textContent = `Active (${country}${showGlobal ? ' + Global' : ''}): ${events.map(e => e.headerText || e.title).join(', ')}`;
                } else {
                    statusEl.textContent = `No active events today for ${country}${showGlobal ? ' + Global' : ''}.`;
                }
            }
        } catch (err) {
            console.warn('[Event Engine] Failed to load active events:', err.message);
        }
    }

    function bindEventRegionControls() {
        const countrySelect = document.getElementById('gpl-event-country-select');
        if (countrySelect) {
            if (!countrySelect.options.length) {
                COUNTRY_OPTIONS.forEach(c => {
                    const opt = document.createElement('option');
                    opt.value = c.code;
                    opt.textContent = `${c.label} (${c.code})`;
                    countrySelect.appendChild(opt);
                });
            }
            countrySelect.value = detectDefaultCountry();
            if (typeof window.initGplCustomSelects === 'function') {
                window.initGplCustomSelects(countrySelect.parentNode);
            }
            if (typeof countrySelect._gplSync === 'function') countrySelect._gplSync();
            countrySelect.addEventListener('change', (e) => {
                localStorage.setItem(COUNTRY_STORAGE_KEY, String(e.target.value || 'IN').toUpperCase());
                loadActiveEvents();
            });
        }

        const globalBtn = document.getElementById('gpl-event-global-toggle');
        if (globalBtn) {
            globalBtn.addEventListener('click', () => {
                const next = !isGlobalEventsEnabled();
                localStorage.setItem(GLOBAL_TOGGLE_KEY, next ? 'true' : 'false');
                loadActiveEvents();
            });
        }
    }

    window.GplEvents = {
        reload: loadActiveEvents,
        renderTextWithAnimatedNoto,
        setCountry(code) {
            localStorage.setItem(COUNTRY_STORAGE_KEY, String(code || 'IN').toUpperCase());
            loadActiveEvents();
        },
        setShowGlobal(enabled) {
            localStorage.setItem(GLOBAL_TOGGLE_KEY, enabled ? 'true' : 'false');
            loadActiveEvents();
        },
        previewEffect(ev) {
            applyEventToHeaderAndSite(ev, [ev]);
        },
        clearEffect() {
            applyEventToHeaderAndSite(null, []);
        }
    };

    // Live cross-tab & socket event updates when events are saved/deleted in Admin
    try {
        if (typeof BroadcastChannel !== 'undefined') {
            const evChannel = new BroadcastChannel('gpl_events_sync');
            evChannel.onmessage = (msg) => {
                if (msg && msg.data && msg.data.type === 'reload') loadActiveEvents();
            };
        }
        window.addEventListener('storage', (e) => {
            if (e && e.key === 'gpl_event_refresh_ping') loadActiveEvents();
        });
        window.addEventListener('gpl:events-updated', () => loadActiveEvents());
    } catch (_) {}

    function attachSocketEventListener() {
        try {
            if (window.socket && typeof window.socket.on === 'function' && !window.__gplEventSocketBound) {
                window.__gplEventSocketBound = true;
                window.socket.on('siteEventUpdated', () => loadActiveEvents());
            }
        } catch (_) {}
    }

    document.addEventListener('DOMContentLoaded', () => {
        bindEventRegionControls();
        loadActiveEvents();
        attachSocketEventListener();
        setTimeout(attachSocketEventListener, 1200);
        if (!rolloverTimer) {
            rolloverTimer = setInterval(() => {
                const current = getLocalDateKey();
                if (current !== lastCheckedDate) {
                    lastCheckedDate = current;
                    loadActiveEvents();
                }
            }, 60 * 1000);
        }
    });
})();
