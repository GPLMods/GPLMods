/**
 * ============================================================================
 * GPL MODS REGION-BASED EVENTS & ANIMATED HEADER ENGINE (event.js)
 * - Loads active database-backed seasonal/brand events for selected country
 * - Global Events button ("All Countries") is DISABLED by default
 * - Updates logo color, post-logo event text badge, and optimized canvas FX
 * - Respects prefers-reduced-motion & pauses cleanly when backgrounded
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
        // Strictly disabled by default as requested
        return localStorage.getItem(GLOBAL_TOGGLE_KEY) === 'true';
    }

    function escapeHtml(str) {
        return String(str || '').replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));
    }

    let rafId = null;
    let resizeHandler = null;
    let visHandler = null;

    function destroyCanvasFx() {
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
        const existing = document.getElementById('gpl-event-fx-layer');
        if (existing) existing.remove();
    }

    function mountOptimizedEffect(eventObj) {
        destroyCanvasFx();

        if (!eventObj || !eventObj.effectType || eventObj.effectType === 'none') return;
        const reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        if (reducedMotion) return;

        const container = document.createElement('div');
        container.id = 'gpl-event-fx-layer';
        container.setAttribute('aria-hidden', 'true');
        container.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:1100;overflow:hidden;';

        const canvas = document.createElement('canvas');
        canvas.style.cssText = 'width:100%;height:100%;display:block;';
        container.appendChild(canvas);
        document.body.appendChild(container);

        const ctx = canvas.getContext('2d');
        if (!ctx) return;

        let width = window.innerWidth;
        let height = window.innerHeight;
        const dpr = Math.min(window.devicePixelRatio || 1, 1.5);

        function updateSize() {
            width = window.innerWidth;
            height = window.innerHeight;
            canvas.width = Math.floor(width * dpr);
            canvas.height = Math.floor(height * dpr);
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        }
        updateSize();
        resizeHandler = updateSize;
        window.addEventListener('resize', resizeHandler);

        const isMobile = width < 768;
        const particleCap = isMobile ? 18 : 34;
        const fxType = eventObj.effectType;
        const primary = eventObj.logoColor || '#FFD700';
        const secondary = eventObj.accentColor || '#ff9900';

        const particles = [];
        for (let i = 0; i < particleCap; i++) {
            particles.push(createParticle(true));
        }

        function createParticle(randomY = false) {
            const x = Math.random() * width;
            if (fxType === 'snow') {
                return {
                    x,
                    y: randomY ? Math.random() * height : -12,
                    r: 1.5 + Math.random() * 3.2,
                    vx: (Math.random() - 0.5) * 0.65,
                    vy: 0.7 + Math.random() * 1.4,
                    alpha: 0.45 + Math.random() * 0.45
                };
            }
            if (fxType === 'birthday') {
                const glyph = Math.random() < 0.35 ? '🎈' : (Math.random() < 0.65 ? '🎂' : '✨');
                return {
                    x,
                    y: randomY ? Math.random() * height : height + 24,
                    size: 14 + Math.random() * 10,
                    vx: (Math.random() - 0.5) * 0.6,
                    vy: -(0.8 + Math.random() * 1.3),
                    wobble: Math.random() * Math.PI * 2,
                    glyph
                };
            }
            if (fxType === 'diya') {
                const glyph = Math.random() < 0.48 ? '🪔' : '✨';
                return {
                    x,
                    y: randomY ? Math.random() * height : height + 20,
                    size: glyph === '🪔' ? (16 + Math.random() * 8) : (10 + Math.random() * 7),
                    vx: (Math.random() - 0.5) * 0.45,
                    vy: -(0.55 + Math.random() * 0.9),
                    wobble: Math.random() * Math.PI * 2,
                    glyph
                };
            }
            if (fxType === 'spooky') {
                const glyph = Math.random() < 0.5 ? '🎃' : '🕸️';
                return {
                    x,
                    y: randomY ? Math.random() * height : -20,
                    size: 14 + Math.random() * 8,
                    vx: (Math.random() - 0.5) * 0.7,
                    vy: 0.6 + Math.random() * 1.1,
                    wobble: Math.random() * Math.PI * 2,
                    glyph
                };
            }
            if (fxType === 'fireworks') {
                return {
                    cx: width * (0.12 + Math.random() * 0.76),
                    cy: height * (0.1 + Math.random() * 0.38),
                    radius: 0,
                    maxRadius: 34 + Math.random() * 55,
                    spokes: 10 + Math.floor(Math.random() * 6),
                    color: Math.random() < 0.5 ? primary : secondary,
                    speed: 0.9 + Math.random() * 0.9,
                    alpha: 1,
                    wait: randomY ? Math.floor(Math.random() * 90) : 0
                };
            }
            // confetti / sparkles
            const palette = [primary, secondary, '#ffffff', '#38bdf8', '#4ade80'];
            return {
                x,
                y: randomY ? Math.random() * height : -10,
                w: 5 + Math.random() * 5,
                h: 4 + Math.random() * 5,
                vx: (Math.random() - 0.5) * 1.2,
                vy: 1.1 + Math.random() * 1.6,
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
            // Throttle slightly to smooth 30fps on mobile to keep scrolling responsive
            if (!isMobile || frameCount % 2 === 0) {
                ctx.clearRect(0, 0, width, height);

                for (let i = 0; i < particles.length; i++) {
                    const p = particles[i];
                    if (fxType === 'snow') {
                        p.x += p.vx;
                        p.y += p.vy;
                        if (p.y > height + 10) particles[i] = createParticle(false);
                        ctx.beginPath();
                        ctx.fillStyle = `rgba(255, 255, 255, ${p.alpha})`;
                        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
                        ctx.fill();
                    } else if (fxType === 'birthday' || fxType === 'diya' || fxType === 'spooky') {
                        p.wobble += 0.03;
                        p.x += p.vx + Math.sin(p.wobble) * 0.35;
                        p.y += p.vy;
                        if ((p.vy < 0 && p.y < -30) || (p.vy > 0 && p.y > height + 30)) {
                            particles[i] = createParticle(false);
                        }
                        ctx.font = `${Math.round(p.size)}px sans-serif`;
                        ctx.globalAlpha = 0.85;
                        ctx.fillText(p.glyph, p.x, p.y);
                        ctx.globalAlpha = 1;
                    } else if (fxType === 'fireworks') {
                        if (p.wait > 0) {
                            p.wait--;
                            continue;
                        }
                        p.radius += p.speed;
                        p.alpha = Math.max(0, 1 - p.radius / p.maxRadius);
                        if (p.alpha <= 0.02) {
                            particles[i] = createParticle(false);
                            particles[i].wait = Math.floor(Math.random() * 45);
                            continue;
                        }
                        for (let s = 0; s < p.spokes; s++) {
                            const angle = (Math.PI * 2 * s) / p.spokes;
                            const px = p.cx + Math.cos(angle) * p.radius;
                            const py = p.cy + Math.sin(angle) * p.radius;
                            ctx.beginPath();
                            ctx.fillStyle = p.color;
                            ctx.globalAlpha = p.alpha;
                            ctx.arc(px, py, 2.2, 0, Math.PI * 2);
                            ctx.fill();
                        }
                        ctx.globalAlpha = 1;
                    } else {
                        p.x += p.vx;
                        p.y += p.vy;
                        p.rot += p.vRot;
                        if (p.y > height + 15) particles[i] = createParticle(false);
                        ctx.save();
                        ctx.translate(p.x, p.y);
                        ctx.rotate(p.rot);
                        ctx.fillStyle = p.color;
                        ctx.globalAlpha = 0.82;
                        ctx.fillRect(-p.w / 2, -p.h / 2, p.w, p.h);
                        ctx.restore();
                    }
                }
            }
            rafId = requestAnimationFrame(loop);
        }
        loop();
    }

    function applyEventToHeader(activeEvent, allActiveEvents) {
        const logoLink = document.querySelector('.sticky-header .logo');
        const suffixEl = document.getElementById('gpl-logo-event-suffix');

        if (!activeEvent) {
            if (logoLink) {
                logoLink.classList.remove('gpl-event-logo-active');
                logoLink.style.removeProperty('--event-logo-color');
                logoLink.style.removeProperty('--event-accent-color');
            }
            if (suffixEl) {
                suffixEl.style.display = 'none';
                suffixEl.innerHTML = '';
            }
            destroyCanvasFx();
            return;
        }

        if (logoLink) {
            logoLink.classList.add('gpl-event-logo-active');
            logoLink.style.setProperty('--event-logo-color', activeEvent.logoColor || '#FFD700');
            logoLink.style.setProperty('--event-accent-color', activeEvent.accentColor || '#ff9900');
        }

        if (suffixEl) {
            const label = activeEvent.headerText || `${activeEvent.emojiDecoration ? activeEvent.emojiDecoration + ' ' : ''}${activeEvent.title}`;
            suffixEl.innerHTML = `<span class="gpl-event-pill">${escapeHtml(label)}</span>`;
            suffixEl.style.display = 'inline-flex';
            suffixEl.style.setProperty('--event-pill-color', activeEvent.logoColor || '#FFD700');
            suffixEl.style.setProperty('--event-pill-accent', activeEvent.accentColor || '#ff9900');
            if (Array.isArray(allActiveEvents) && allActiveEvents.length > 1) {
                suffixEl.title = allActiveEvents.map(e => e.headerText || e.title).join(' | ');
            }
        }

        mountOptimizedEffect(activeEvent);
    }

    async function loadActiveEvents() {
        const country = detectDefaultCountry();
        const showGlobal = isGlobalEventsEnabled();

        // Sync UI controls inside theme/region panel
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
            const url = `/api/events/active?country=${encodeURIComponent(country)}&showGlobal=${showGlobal ? '1' : '0'}`;
            const res = await fetch(url);
            if (!res.ok) return;
            const data = await res.json();
            if (!data || !data.success) return;

            const events = Array.isArray(data.events) ? data.events : [];
            const active = events[0] || null;
            applyEventToHeader(active, events);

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
        setCountry(code) {
            localStorage.setItem(COUNTRY_STORAGE_KEY, String(code || 'IN').toUpperCase());
            loadActiveEvents();
        },
        setShowGlobal(enabled) {
            localStorage.setItem(GLOBAL_TOGGLE_KEY, enabled ? 'true' : 'false');
            loadActiveEvents();
        },
        previewEffect: mountOptimizedEffect,
        clearEffect: destroyCanvasFx
    };

    document.addEventListener('DOMContentLoaded', () => {
        bindEventRegionControls();
        loadActiveEvents();
    });
})();
