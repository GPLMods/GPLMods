/**
 * GPLMods Custom Textured Color Picker Engine
 * Replaces flat browser <input type="color"> pickers with the Club-style
 * textured swatches grid + collapsible 2D Saturation/Value spectrum pad,
 * rainbow Hue slider, hex editor, and native EyeDropper support.
 */
(function (root) {
    'use strict';

    const DEFAULT_PALETTE = [
        '#FFD700', '#FFB700', '#FF9933', '#FB923C',
        '#EF4444', '#F43F5E', '#EC4899', '#A855F7',
        '#6366F1', '#3B82F6', '#38BDF8', '#22C55E',
        '#10B981', '#14B8A6', '#FFFFFF', '#0A0A0A'
    ];

    const INSTANCES = new Map();
    let stylesInjected = false;

    function injectStyles() {
        if (stylesInjected || document.getElementById('gpl-textured-cp-styles')) {
            stylesInjected = true;
            return;
        }
        const style = document.createElement('style');
        style.id = 'gpl-textured-cp-styles';
        style.textContent = `
            .gpl-tcp-shell {
                background: linear-gradient(145deg, rgba(20, 22, 30, 0.96), rgba(11, 12, 17, 0.99));
                background-image: repeating-linear-gradient(-45deg, rgba(255,255,255,0.015) 0px, rgba(255,255,255,0.015) 6px, transparent 6px, transparent 12px);
                border: 1px solid rgba(255, 215, 0, 0.24);
                border-radius: 12px;
                padding: 10px 12px;
                box-shadow: inset 0 1px 1px rgba(255,255,255,0.06), 0 6px 18px rgba(0,0,0,0.35);
                transition: border-color 0.2s ease, box-shadow 0.2s ease;
                box-sizing: border-box;
                width: 100%;
            }
            .gpl-tcp-shell.open {
                border-color: var(--gold, #FFD700);
                box-shadow: 0 0 16px rgba(255, 215, 0, 0.16), inset 0 1px 1px rgba(255,255,255,0.08);
            }
            html[data-color-mode="light"] .gpl-tcp-shell {
                background: linear-gradient(145deg, #ffffff, #f3f2ed);
                border-color: rgba(184, 134, 11, 0.35);
                box-shadow: inset 0 1px 0 rgba(255,255,255,0.9), 0 4px 12px rgba(0,0,0,0.06);
            }
            .gpl-tcp-head {
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 8px;
                margin-bottom: 8px;
            }
            .gpl-tcp-label {
                font-size: 0.78rem;
                font-weight: 700;
                color: var(--text-secondary, var(--silver, #bbb));
                display: inline-flex;
                align-items: center;
                gap: 6px;
            }
            .gpl-tcp-bar {
                display: flex;
                align-items: center;
                gap: 8px;
                background: rgba(8, 9, 13, 0.85);
                border: 1px solid rgba(255, 255, 255, 0.12);
                border-radius: 9px;
                padding: 6px 9px;
                box-shadow: inset 0 2px 5px rgba(0,0,0,0.45);
            }
            html[data-color-mode="light"] .gpl-tcp-bar {
                background: #ffffff;
                border-color: #d6d3cb;
                box-shadow: inset 0 1px 3px rgba(0,0,0,0.06);
            }
            .gpl-tcp-dot {
                width: 24px;
                height: 24px;
                border-radius: 7px;
                flex-shrink: 0;
                border: 1.5px solid rgba(255,255,255,0.28);
                box-shadow: 0 2px 6px rgba(0,0,0,0.35);
                cursor: pointer;
                transition: transform 0.15s ease;
            }
            .gpl-tcp-dot:hover { transform: scale(1.06); }
            .gpl-tcp-hex-wrap {
                display: flex;
                align-items: center;
                gap: 3px;
                flex: 1;
                min-width: 0;
            }
            .gpl-tcp-hash {
                color: #888;
                font-family: monospace;
                font-weight: 700;
                font-size: 0.84rem;
                user-select: none;
            }
            .gpl-tcp-hex-input {
                width: 100%;
                min-width: 0;
                background: transparent;
                border: none;
                outline: none;
                color: var(--text-primary, #fff);
                font-family: 'Poppins', monospace;
                font-size: 0.84rem;
                font-weight: 700;
                text-transform: uppercase;
                padding: 0;
            }
            html[data-color-mode="light"] .gpl-tcp-hex-input {
                color: #171717;
            }
            .gpl-tcp-toggle-btn {
                display: inline-flex;
                align-items: center;
                gap: 5px;
                padding: 5px 9px;
                border-radius: 7px;
                border: 1px solid rgba(255, 215, 0, 0.35);
                background: linear-gradient(145deg, rgba(255, 215, 0, 0.16), rgba(255, 215, 0, 0.05));
                color: var(--gold, #FFD700);
                font-size: 0.72rem;
                font-weight: 700;
                cursor: pointer;
                flex-shrink: 0;
                transition: all 0.18s ease;
            }
            .gpl-tcp-toggle-btn:hover {
                background: rgba(255, 215, 0, 0.24);
                transform: translateY(-1px);
            }
            html[data-color-mode="light"] .gpl-tcp-toggle-btn {
                color: #9a6e00;
                border-color: rgba(184, 134, 11, 0.45);
            }
            .gpl-tcp-drawer {
                display: none;
                margin-top: 10px;
                padding: 11px;
                border-radius: 10px;
                background: #0d0e14;
                border: 1px solid #282a36;
                box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.5);
            }
            .gpl-tcp-shell.open .gpl-tcp-drawer {
                display: block;
            }
            html[data-color-mode="light"] .gpl-tcp-drawer {
                background: #f5f4f0;
                border-color: #dad7cf;
                box-shadow: inset 0 1px 4px rgba(0, 0, 0, 0.08);
            }
            .gpl-tcp-swatches {
                display: grid;
                grid-template-columns: repeat(auto-fill, minmax(24px, 1fr));
                gap: 6px;
                margin-bottom: 10px;
            }
            .gpl-tcp-swatch {
                width: 24px;
                height: 24px;
                border-radius: 6px;
                border: 1.5px solid rgba(255,255,255,0.16);
                cursor: pointer;
                padding: 0;
                display: inline-flex;
                align-items: center;
                justify-content: center;
                transition: transform 0.14s ease, box-shadow 0.14s ease;
            }
            .gpl-tcp-swatch:hover { transform: scale(1.12); box-shadow: 0 3px 8px rgba(0,0,0,0.45); }
            .gpl-tcp-swatch.selected {
                border-color: #ffffff !important;
                box-shadow: 0 0 0 2px rgba(255, 215, 0, 0.8), 0 0 10px rgba(255,255,255,0.45);
                transform: scale(1.1);
            }
            .gpl-tcp-spectrum {
                position: relative;
                width: 100%;
                height: 112px;
                border-radius: 8px;
                overflow: hidden;
                cursor: crosshair;
                touch-action: none;
                user-select: none;
                -webkit-user-select: none;
                border: 1px solid rgba(255, 255, 255, 0.14);
                box-shadow: inset 0 2px 8px rgba(0, 0, 0, 0.55);
                background-color: hsl(51, 100%, 50%);
            }
            .gpl-tcp-spec-white {
                position: absolute;
                inset: 0;
                background: linear-gradient(to right, #ffffff 0%, rgba(255, 255, 255, 0) 100%);
                pointer-events: none;
            }
            .gpl-tcp-spec-black {
                position: absolute;
                inset: 0;
                background: linear-gradient(to bottom, transparent 0%, #000000 100%);
                pointer-events: none;
            }
            .gpl-tcp-handle {
                position: absolute;
                width: 15px;
                height: 15px;
                border-radius: 50%;
                border: 2px solid #ffffff;
                box-shadow: 0 0 5px rgba(0, 0, 0, 0.9);
                transform: translate(-50%, -50%);
                pointer-events: none;
            }
            .gpl-tcp-hue {
                position: relative;
                width: 100%;
                height: 13px;
                border-radius: 7px;
                margin-top: 9px;
                cursor: pointer;
                touch-action: none;
                user-select: none;
                -webkit-user-select: none;
                border: 1px solid rgba(255, 255, 255, 0.16);
                box-shadow: inset 0 1px 3px rgba(0, 0, 0, 0.55);
                background: linear-gradient(to right, #ff0000 0%, #ffff00 17%, #00ff00 33%, #00ffff 50%, #0000ff 67%, #ff00ff 83%, #ff0000 100%);
            }
            .gpl-tcp-hue-handle {
                position: absolute;
                top: 50%;
                width: 16px;
                height: 16px;
                border-radius: 50%;
                border: 2px solid #ffffff;
                background: #ffffff;
                box-shadow: 0 0 5px rgba(0, 0, 0, 0.9);
                transform: translate(-50%, -50%);
                pointer-events: none;
            }
            .gpl-tcp-foot {
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 8px;
                margin-top: 9px;
            }
            .gpl-tcp-mini-btn {
                padding: 4px 10px;
                border-radius: 6px;
                border: 1px solid rgba(255,255,255,0.16);
                background: rgba(255,255,255,0.06);
                color: var(--silver, #cbd5e1);
                font-size: 0.72rem;
                font-weight: 600;
                cursor: pointer;
                display: inline-flex;
                align-items: center;
                gap: 5px;
            }
            .gpl-tcp-mini-btn:hover { border-color: var(--gold, #FFD700); color: var(--gold, #FFD700); }
            html[data-color-mode="light"] .gpl-tcp-mini-btn {
                color: #334155;
                background: #e5e5e0;
                border-color: #d4d4cd;
            }
        `;
        document.head.appendChild(style);
        stylesInjected = true;
    }

    function normalizeHex(val, fallback) {
        let hex = String(val || '').trim();
        if (hex && !hex.startsWith('#')) hex = '#' + hex;
        if (/^#[0-9a-fA-F]{3}$/.test(hex)) {
            hex = '#' + hex[1] + hex[1] + hex[2] + hex[2] + hex[3] + hex[3];
        }
        if (!/^#[0-9a-fA-F]{6}$/.test(hex)) return (fallback || '#FFD700').toUpperCase();
        return hex.toUpperCase();
    }

    function hexToRgb(hex) {
        const clean = normalizeHex(hex).slice(1);
        return {
            r: parseInt(clean.slice(0, 2), 16),
            g: parseInt(clean.slice(2, 4), 16),
            b: parseInt(clean.slice(4, 6), 16)
        };
    }

    function rgbToHex(r, g, b) {
        return ('#' + [r, g, b].map(v => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('')).toUpperCase();
    }

    function hexToHsv(hex) {
        const { r, g, b } = hexToRgb(hex);
        const rn = r / 255, gn = g / 255, bn = b / 255;
        const max = Math.max(rn, gn, bn), min = Math.min(rn, gn, bn);
        const d = max - min;
        let h = 0;
        if (d !== 0) {
            if (max === rn) h = ((gn - bn) / d) % 6;
            else if (max === gn) h = (bn - rn) / d + 2;
            else h = (rn - gn) / d + 4;
            h = Math.round(h * 60);
            if (h < 0) h += 360;
        }
        const s = max === 0 ? 0 : d / max;
        return { h, s, v: max };
    }

    function hsvToHex(h, s, v) {
        const f = (n, k = (n + h / 60) % 6) => v - v * s * Math.max(Math.min(k, 4 - k, 1), 0);
        return rgbToHex(f(5) * 255, f(3) * 255, f(1) * 255);
    }

    function createPickerForInput(inputEl, opts) {
        if (!inputEl) return null;
        if (INSTANCES.has(inputEl.id)) return INSTANCES.get(inputEl.id);

        injectStyles();

        const options = opts || {};
        const defaultHex = normalizeHex(inputEl.value || options.defaultColor || '#FFD700');
        inputEl.type = 'hidden';
        inputEl.value = defaultHex;

        const mountTarget = options.mountEl || inputEl.parentElement;
        const shell = document.createElement('div');
        shell.className = 'gpl-tcp-shell';
        shell.setAttribute('data-cp-for', inputEl.id);

        let state = hexToHsv(defaultHex);

        const swatchesHtml = DEFAULT_PALETTE.map(c =>
            `<button type="button" class="gpl-tcp-swatch" data-color="${c}" style="background:${c};" title="${c}"></button>`
        ).join('');

        const hasEyeDropper = typeof root.EyeDropper === 'function';

        shell.innerHTML = `
            <div class="gpl-tcp-bar">
                <button type="button" class="gpl-tcp-dot" title="Toggle Color Spectrum" style="background:${defaultHex};"></button>
                <div class="gpl-tcp-hex-wrap">
                    <span class="gpl-tcp-hash">#</span>
                    <input type="text" class="gpl-tcp-hex-input" maxlength="6" value="${defaultHex.slice(1)}" aria-label="Hex Color">
                </div>
                <button type="button" class="gpl-tcp-toggle-btn" title="Open Custom Color Picker">
                    <i class="fas fa-sliders-h"></i><span>Pick</span>
                </button>
            </div>
            <div class="gpl-tcp-drawer">
                <div class="gpl-tcp-swatches">${swatchesHtml}</div>
                <div class="gpl-tcp-spectrum">
                    <div class="gpl-tcp-spec-white"></div>
                    <div class="gpl-tcp-spec-black"></div>
                    <div class="gpl-tcp-handle"></div>
                </div>
                <div class="gpl-tcp-hue">
                    <div class="gpl-tcp-hue-handle"></div>
                </div>
                <div class="gpl-tcp-foot">
                    ${hasEyeDropper ? '<button type="button" class="gpl-tcp-mini-btn gpl-tcp-eye"><i class="fas fa-eye-dropper"></i> Eyedropper</button>' : '<span style="font-size:0.7rem;color:#888;">Drag pad or select swatch</span>'}
                    <button type="button" class="gpl-tcp-mini-btn gpl-tcp-done"><i class="fas fa-check"></i> Done</button>
                </div>
            </div>
        `;

        if (options.mountEl) {
            mountTarget.appendChild(shell);
        } else {
            inputEl.insertAdjacentElement('afterend', shell);
        }

        const dotEl = shell.querySelector('.gpl-tcp-dot');
        const hexInput = shell.querySelector('.gpl-tcp-hex-input');
        const toggleBtn = shell.querySelector('.gpl-tcp-toggle-btn');
        const specPad = shell.querySelector('.gpl-tcp-spectrum');
        const specHandle = shell.querySelector('.gpl-tcp-handle');
        const hueTrack = shell.querySelector('.gpl-tcp-hue');
        const hueHandle = shell.querySelector('.gpl-tcp-hue-handle');
        const eyeBtn = shell.querySelector('.gpl-tcp-eye');
        const doneBtn = shell.querySelector('.gpl-tcp-done');
        const swatchBtns = shell.querySelectorAll('.gpl-tcp-swatch');

        function renderVisuals(hex) {
            const norm = normalizeHex(hex, defaultHex);
            dotEl.style.background = norm;
            if (document.activeElement !== hexInput) {
                hexInput.value = norm.slice(1);
            }
            specPad.style.backgroundColor = `hsl(${state.h}, 100%, 50%)`;
            specHandle.style.left = `${(state.s * 100).toFixed(2)}%`;
            specHandle.style.top = `${((1 - state.v) * 100).toFixed(2)}%`;
            hueHandle.style.left = `${((state.h / 360) * 100).toFixed(2)}%`;
            swatchBtns.forEach(btn => {
                btn.classList.toggle('selected', normalizeHex(btn.dataset.color) === norm);
            });
            // Sync legacy studio dots/hex spans if present
            if (options.dotId) {
                const legacyDot = document.getElementById(options.dotId);
                if (legacyDot) legacyDot.style.background = norm;
            }
            if (options.hexId) {
                const legacyHex = document.getElementById(options.hexId);
                if (legacyHex) legacyHex.textContent = norm;
            }
        }

        function emitChange(hex) {
            const norm = normalizeHex(hex, defaultHex);
            inputEl.value = norm;
            renderVisuals(norm);
            inputEl.dispatchEvent(new Event('input', { bubbles: true }));
            inputEl.dispatchEvent(new Event('change', { bubbles: true }));
        }

        function syncFromInput() {
            const norm = normalizeHex(inputEl.value, defaultHex);
            inputEl.value = norm;
            state = hexToHsv(norm);
            renderVisuals(norm);
        }

        function toggleDrawer(forceOpen) {
            const willOpen = typeof forceOpen === 'boolean' ? forceOpen : !shell.classList.contains('open');
            document.querySelectorAll('.gpl-tcp-shell.open').forEach(el => {
                if (el !== shell) el.classList.remove('open');
            });
            shell.classList.toggle('open', willOpen);
            if (willOpen) renderVisuals(inputEl.value);
        }

        dotEl.addEventListener('click', (e) => { e.preventDefault(); toggleDrawer(); });
        toggleBtn.addEventListener('click', (e) => { e.preventDefault(); toggleDrawer(); });
        doneBtn.addEventListener('click', (e) => { e.preventDefault(); toggleDrawer(false); });

        swatchBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                const hex = normalizeHex(btn.dataset.color);
                state = hexToHsv(hex);
                emitChange(hex);
            });
        });

        hexInput.addEventListener('input', () => {
            const clean = hexInput.value.replace(/[^0-9a-fA-F]/g, '').slice(0, 6);
            hexInput.value = clean.toUpperCase();
            if (clean.length === 6) {
                const hex = '#' + clean.toUpperCase();
                state = hexToHsv(hex);
                emitChange(hex);
            }
        });
        hexInput.addEventListener('blur', () => {
            hexInput.value = normalizeHex(inputEl.value).slice(1);
        });

        let dragPad = false;
        let dragHue = false;

        function handlePadMove(clientX, clientY) {
            const rect = specPad.getBoundingClientRect();
            if (!rect.width || !rect.height) return;
            const x = Math.max(0, Math.min(rect.width, clientX - rect.left));
            const y = Math.max(0, Math.min(rect.height, clientY - rect.top));
            state.s = x / rect.width;
            state.v = 1 - (y / rect.height);
            emitChange(hsvToHex(state.h, state.s, state.v));
        }

        function handleHueMove(clientX) {
            const rect = hueTrack.getBoundingClientRect();
            if (!rect.width) return;
            const x = Math.max(0, Math.min(rect.width, clientX - rect.left));
            state.h = Math.round((x / rect.width) * 360) % 360;
            emitChange(hsvToHex(state.h, state.s, state.v));
        }

        specPad.addEventListener('mousedown', (e) => { dragPad = true; handlePadMove(e.clientX, e.clientY); });
        specPad.addEventListener('touchstart', (e) => {
            dragPad = true;
            if (e.touches && e.touches[0]) handlePadMove(e.touches[0].clientX, e.touches[0].clientY);
        }, { passive: true });

        hueTrack.addEventListener('mousedown', (e) => { dragHue = true; handleHueMove(e.clientX); });
        hueTrack.addEventListener('touchstart', (e) => {
            dragHue = true;
            if (e.touches && e.touches[0]) handleHueMove(e.touches[0].clientX);
        }, { passive: true });

        window.addEventListener('mousemove', (e) => {
            if (dragPad) handlePadMove(e.clientX, e.clientY);
            if (dragHue) handleHueMove(e.clientX);
        });
        window.addEventListener('touchmove', (e) => {
            if ((dragPad || dragHue) && e.touches && e.touches[0]) {
                if (e.cancelable) e.preventDefault();
                if (dragPad) handlePadMove(e.touches[0].clientX, e.touches[0].clientY);
                if (dragHue) handleHueMove(e.touches[0].clientX);
            }
        }, { passive: false });
        window.addEventListener('mouseup', () => { dragPad = false; dragHue = false; });
        window.addEventListener('touchend', () => { dragPad = false; dragHue = false; });

        if (eyeBtn && hasEyeDropper) {
            eyeBtn.addEventListener('click', async () => {
                try {
                    const dropper = new root.EyeDropper();
                    const res = await dropper.open();
                    if (res && res.sRGBHex) {
                        const hex = normalizeHex(res.sRGBHex);
                        state = hexToHsv(hex);
                        emitChange(hex);
                    }
                } catch (e) {}
            });
        }

        syncFromInput();
        const api = { syncFromInput, setValue: (hex) => { inputEl.value = normalizeHex(hex); syncFromInput(); } };
        INSTANCES.set(inputEl.id, api);
        return api;
    }

    function autoInit() {
        document.querySelectorAll('[data-gpl-color-picker="true"]').forEach(input => {
            createPickerForInput(input, {
                dotId: input.dataset.dotId || '',
                hexId: input.dataset.hexId || '',
                defaultColor: input.dataset.defaultColor || ''
            });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', autoInit);
    } else {
        autoInit();
    }

    root.GPLColorPicker = {
        attach: createPickerForInput,
        initAll: autoInit,
        sync: function (id) {
            const inst = INSTANCES.get(id);
            if (inst) inst.syncFromInput();
        },
        syncAll: function () {
            INSTANCES.forEach(inst => inst.syncFromInput());
        }
    };
})(window);
