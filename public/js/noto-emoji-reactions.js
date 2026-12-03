/**
 * GPLMods Google Fonts Animated Noto Emoji Reactions Engine
 * Uses official Google Fonts Animated Noto Emoji CDN endpoints:
 *   https://fonts.gstatic.com/s/e/notoemoji/latest/<codepoint>/512.webp
 *   https://fonts.gstatic.com/s/e/notoemoji/latest/<codepoint>/lottie.json
 * Source repository: https://github.com/googlefonts/noto-emoji
 */
(function (global) {
    'use strict';

    var CDN_BASE = 'https://fonts.gstatic.com/s/e/notoemoji/latest/';

    var REACTION_PRESETS = [
        { emoji: '👍', code: '1f44d', label: 'Thumbs Up' },
        { emoji: '❤️', code: '2764', label: 'Heart' },
        { emoji: '🔥', code: '1f525', label: 'Fire' },
        { emoji: '😂', code: '1f602', label: 'Laugh' },
        { emoji: '😮', code: '1f62e', label: 'Wow' },
        { emoji: '🎉', code: '1f389', label: 'Celebrate' },
        { emoji: '👏', code: '1f44f', label: 'Clap' },
        { emoji: '🚀', code: '1f680', label: 'Rocket' },
        { emoji: '🤩', code: '1f929', label: 'Star Struck' },
        { emoji: '😢', code: '1f622', label: 'Sad' },
        { emoji: '🙏', code: '1f64f', label: 'Thankful' },
        { emoji: '💯', code: '1f4af', label: '100' }
    ];

    function emojiToCodepoint(emojiStr) {
        if (!emojiStr || typeof emojiStr !== 'string') return '';
        var clean = emojiStr.trim();
        var preset = REACTION_PRESETS.find(function (p) { return p.emoji === clean; });
        if (preset) return preset.code;

        var parts = [];
        for (var i = 0; i < clean.length; ) {
            var cp = clean.codePointAt(i);
            i += cp > 0xFFFF ? 2 : 1;
            if (cp === 0xFE0F || cp === 0xFE0E) continue;
            parts.push(cp.toString(16).toLowerCase());
        }
        return parts.join('_');
    }

    function getAnimatedUrl(emojiStr, format) {
        var cp = emojiToCodepoint(emojiStr);
        if (!cp) return '';
        var ext = format === 'lottie' ? 'lottie.json' : (format === 'gif' ? '512.gif' : '512.webp');
        return CDN_BASE + cp + '/' + ext;
    }

    function createAnimatedEmojiNode(emojiStr, sizePx) {
        var size = Number(sizePx || 22);
        var url = getAnimatedUrl(emojiStr, 'webp');
        var wrap = document.createElement('span');
        wrap.className = 'gpl-noto-emoji-wrap';
        wrap.setAttribute('data-emoji', emojiStr || '');
        wrap.style.cssText = 'display:inline-flex;align-items:center;justify-content:center;width:' + size + 'px;height:' + size + 'px;line-height:1;vertical-align:middle;flex-shrink:0;';

        if (!url) {
            wrap.textContent = emojiStr || '';
            return wrap;
        }

        var img = document.createElement('img');
        img.className = 'gpl-noto-anim-img';
        img.src = url;
        img.alt = emojiStr || 'reaction';
        img.loading = 'lazy';
        img.decoding = 'async';
        img.width = size;
        img.height = size;
        img.style.cssText = 'width:' + size + 'px;height:' + size + 'px;object-fit:contain;display:block;pointer-events:none;';
        img.onerror = function () {
            wrap.textContent = emojiStr || '';
        };
        wrap.appendChild(img);
        return wrap;
    }

    function renderAnimatedEmojiHtml(emojiStr, sizePx) {
        var node = createAnimatedEmojiNode(emojiStr, sizePx);
        return node.outerHTML;
    }

    /**
     * Upgrades any container holding static reaction emojis (.gpl-static-emoji / [data-noto-emoji])
     * into animated Google Fonts Noto Emoji nodes cleanly without losing text labels or counters.
     */
    function upgradeStaticEmojis(root) {
        var scope = root || document;
        var nodes = scope.querySelectorAll('[data-noto-emoji], .gpl-static-emoji');
        nodes.forEach(function (el) {
            if (el.getAttribute('data-noto-upgraded') === 'true') return;
            var emoji = el.getAttribute('data-noto-emoji') || el.textContent.trim();
            if (!emoji) return;
            var size = parseInt(el.getAttribute('data-noto-size') || '20', 10);
            el.setAttribute('data-noto-upgraded', 'true');
            el.textContent = '';
            el.appendChild(createAnimatedEmojiNode(emoji, size));
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () { upgradeStaticEmojis(document); });
    } else {
        upgradeStaticEmojis(document);
    }

    global.GPLNotoEmoji = {
        CDN_BASE: CDN_BASE,
        REACTION_PRESETS: REACTION_PRESETS,
        emojiToCodepoint: emojiToCodepoint,
        getAnimatedUrl: getAnimatedUrl,
        createAnimatedEmojiNode: createAnimatedEmojiNode,
        renderAnimatedEmojiHtml: renderAnimatedEmojiHtml,
        upgradeStaticEmojis: upgradeStaticEmojis
    };
})(window);
