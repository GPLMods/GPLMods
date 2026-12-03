/**
 * Shared weighted search scoring & relevance helper for GPL Mods.
 * Scores mods across exact matches, prefix matches, multi-token coverage,
 * developer/tags/category metadata, and popularity signals.
 */

const SYNONYM_MAP = {
    mcpe: ['minecraft', 'pocket', 'bedrock'],
    minecraft: ['mcpe', 'bedrock', 'pocket'],
    yt: ['youtube', 'revanced'],
    youtube: ['yt', 'revanced', 'music'],
    ipa: ['ios', 'ios-jailed', 'sideload'],
    deb: ['ios', 'ios-jailbroken', 'tweak', 'cydia', 'sileo'],
    apk: ['android', 'mod'],
    wp: ['wordpress', 'plugin', 'theme'],
    win: ['windows', 'pc', 'exe'],
    pc: ['windows', 'exe']
};

function escapeSearchRegex(str) {
    return String(str || '').replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&');
}

function tokenizeSearchQuery(rawQuery) {
    const cleaned = String(rawQuery || '').toLowerCase().trim();
    if (!cleaned) return [];
    const tokens = cleaned
        .split(/[\s\-_./:+]+/)
        .map(t => t.trim())
        .filter(t => t.length >= 2);
    return Array.from(new Set(tokens));
}

function expandTokensWithSynonyms(tokens) {
    const expanded = new Set(tokens);
    tokens.forEach(tok => {
        const syns = SYNONYM_MAP[tok];
        if (Array.isArray(syns)) {
            syns.forEach(s => expanded.add(s));
        }
    });
    return Array.from(expanded);
}

/**
 * Computes a deterministic relevance score for a File document against rawQuery.
 */
function scoreModSearchResult(file, rawQuery) {
    if (!file) return 0;
    const q = String(rawQuery || '').toLowerCase().trim();
    const tokens = tokenizeSearchQuery(q);
    const expanded = expandTokensWithSynonyms(tokens);

    const name = String(file.name || '').toLowerCase().trim();
    const slug = String(file.slug || '').toLowerCase().trim();
    const dev = String(file.developer || '').toLowerCase().trim();
    const category = String(file.category || '').toLowerCase().trim();
    const origApk = String(file.originalApkName || '').toLowerCase().trim();
    const packageId = String(file.packageId || file.iosPackageId || '').toLowerCase().trim();
    const tags = Array.isArray(file.tags) ? file.tags.map(t => String(t).toLowerCase()) : [];
    const platforms = Array.isArray(file.platforms) ? file.platforms.map(p => String(p).toLowerCase()) : [];
    const desc = String(file.modDescription || file.officialDescription || '').toLowerCase();
    const features = String(file.modFeatures || '').toLowerCase();

    let score = 0;

    // 1. Phrase / exact matching on title & slug
    if (name === q || slug === q) score += 1200;
    else if (name.startsWith(q) || slug.startsWith(q)) score += 720;
    else if (name.includes(q)) score += 480;
    else if (slug.includes(q.replace(/\s+/g, '-'))) score += 420;

    if (origApk && origApk.includes(q)) score += 260;
    if (dev && dev === q) score += 340;
    else if (dev && dev.includes(q)) score += 200;

    if (packageId && packageId.includes(q)) score += 240;

    // 2. Per-token matching (weighted heavily toward title/tags/developer)
    let matchedCoreTokens = 0;
    for (const tok of tokens) {
        let matched = false;
        if (name.includes(tok)) {
            score += name.startsWith(tok) ? 180 : 140;
            matched = true;
        }
        if (slug.includes(tok)) {
            score += 90;
            matched = true;
        }
        if (tags.some(t => t === tok)) {
            score += 130;
            matched = true;
        } else if (tags.some(t => t.includes(tok))) {
            score += 80;
            matched = true;
        }
        if (dev.includes(tok)) {
            score += 95;
            matched = true;
        }
        if (category.includes(tok) || platforms.some(p => p.includes(tok))) {
            score += 55;
            matched = true;
        }
        if (origApk.includes(tok) || packageId.includes(tok)) {
            score += 75;
            matched = true;
        }
        if (features.includes(tok)) {
            score += 45;
            matched = true;
        }
        if (desc.includes(tok)) {
            score += 28;
            matched = true;
        }
        if (matched) matchedCoreTokens++;
    }

    // All-tokens coverage bonus
    if (tokens.length > 1 && matchedCoreTokens === tokens.length) {
        score += 260;
    } else if (tokens.length > 0) {
        score += (matchedCoreTokens / tokens.length) * 110;
    }

    // Synonym bonus
    for (const syn of expanded) {
        if (tokens.includes(syn)) continue;
        if (name.includes(syn) || category.includes(syn) || tags.some(t => t.includes(syn))) {
            score += 40;
        }
    }

    // Quality & Popularity tie-breakers
    if (file.certification === 'certified') score += 25;
    if (file.isEditorsChoice) score += 20;
    if (!file.isVariant) score += 15;
    score += Math.min(80, Math.log10((file.downloads || 0) + 1) * 18);
    score += (Number(file.averageRating) || 0) * 5;

    return score;
}

/**
 * Builds an inclusive MongoDB search filter capturing exact phrase, all-token AND,
 * and relaxed multi-token OR matches for ranking.
 */
function buildModSearchFilter(rawQuery, baseConstraints = {}) {
    const q = String(rawQuery || '').trim();
    const queryEscaped = escapeSearchRegex(q);
    const queryRegex = new RegExp(queryEscaped, 'i');
    const tokens = tokenizeSearchQuery(q);
    const expanded = expandTokensWithSynonyms(tokens);

    const phraseOrConditions = [
        { name: { $regex: queryRegex } },
        { slug: { $regex: new RegExp(escapeSearchRegex(q.replace(/\s+/g, '-')), 'i') } },
        { tags: { $regex: queryRegex } },
        { developer: { $regex: queryRegex } },
        { modFeatures: { $regex: queryRegex } },
        { modDescription: { $regex: queryRegex } },
        { originalApkName: { $regex: queryRegex } },
        { packageId: { $regex: queryRegex } },
        { iosPackageId: { $regex: queryRegex } }
    ];

    const perTokenOr = expanded.slice(0, 8).map(t => {
        const tr = new RegExp(escapeSearchRegex(t), 'i');
        return {
            $or: [
                { name: { $regex: tr } },
                { slug: { $regex: tr } },
                { tags: { $regex: tr } },
                { developer: { $regex: tr } },
                { category: { $regex: tr } },
                { platforms: { $regex: tr } },
                { modFeatures: { $regex: tr } },
                { originalApkName: { $regex: tr } },
                { modDescription: { $regex: tr } }
            ]
        };
    });

    return {
        ...baseConstraints,
        $or: [
            ...phraseOrConditions,
            ...perTokenOr
        ]
    };
}

module.exports = {
    escapeSearchRegex,
    tokenizeSearchQuery,
    expandTokensWithSynonyms,
    scoreModSearchResult,
    buildModSearchFilter
};
