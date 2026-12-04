const express = require('express');
const router = express.Router();
const File = require('../models/file');
const User = require('../models/user');
const DocPage = require('../models/docPage');
const Club = require('../models/club');
const Request = require('../models/request');
const StaticPage = require('../models/staticPage');
const { scoreModSearchResult, buildModSearchFilter } = require('../utils/searchScorer');
const { resolveApiKeyApp, getRequestBaseUrl } = require('../utils/apiAuthHelper');

/**
 * Curated directory of official GPLMods site sections so search consumers
 * receive official GPLMods platform links alongside database mods & community content.
 */
const OFFICIAL_SITE_DIRECTORY = [
    { title: 'GPLMods Home — Curated Mods Hub', path: '/', description: 'Discover verified Android APKs, iOS IPAs & DEBs, Windows mods, and WordPress GPL releases.', keywords: ['home', 'gplmods', 'mods', 'apps', 'games', 'download'] },
    { title: 'All Categories & Platforms', path: '/categories', description: 'Browse every category across Android, iOS Jailed/Jailbroken, Windows PC, and WordPress.', keywords: ['categories', 'platforms', 'android', 'ios', 'windows', 'wordpress'] },
    { title: 'Android Modded APKs', path: '/category/android', description: 'Safe, VirusTotal-scanned Android modded APKs and unlocked apps.', keywords: ['android', 'apk', 'mobile', 'mod'] },
    { title: 'iOS Jailed (IPA Sideload)', path: '/category/ios-jailed', description: 'Modded IPA files ready for AltStore, Sideloadly, TrollStore, and Signulous.', keywords: ['ios', 'ipa', 'altstore', 'trollstore', 'sideload'] },
    { title: 'iOS Jailbroken (DEB Tweaks)', path: '/category/ios-jailbroken', description: 'Rootless and rootful Cydia / Sileo / Zebra DEB packages and tweaks.', keywords: ['ios', 'jailbreak', 'deb', 'cydia', 'sileo'] },
    { title: 'Windows PC Mods & Tools', path: '/category/windows', description: 'Desktop utilities, game mods, and software tools for Windows.', keywords: ['windows', 'pc', 'exe', 'software'] },
    { title: 'GPL Developer Membership & Plans', path: '/membership', description: 'Upgrade to GPL Lite, GPL Plus, or GPL Developer for Ad-Free downloads and full OAuth/GPL2Go/Search APIs.', keywords: ['membership', 'plus', 'lite', 'developer', 'api', 'pricing', 'vip'] },
    { title: 'GPLMods Documentation & Knowledge Base', path: '/docs', description: 'Official installation tutorials, troubleshooting guides, and API documentation.', keywords: ['docs', 'documentation', 'guide', 'help', 'tutorial'] },
    { title: 'Community Clubs & Groups', path: '/clubs', description: 'Join creator clubs, chat channels, and release announcements.', keywords: ['clubs', 'community', 'groups', 'chat'] },
    { title: 'Mod Requests & Forums', path: '/requests', description: 'Request new mods, updates, or vote on upcoming community releases.', keywords: ['requests', 'forum', 'mod request', 'vote'] },
    { title: 'TrustSpot Ratings & Service Reviews', path: '/reviews', description: 'Read verified user ratings and service reviews of GPLMods.', keywords: ['trustspot', 'reviews', 'rating', 'feedback', 'trust'] },
    { title: 'GPL Developer API Portal', path: '/developer/api', description: 'Manage Account OAuth apps, GPL2Go CLI tokens, Search Engine API keys, and Download Embeds.', keywords: ['developer', 'api', 'oauth', 'gpl2go', 'sdk', 'embed'] },
    { title: 'Contributor 6-Month Free Developer Offer', path: '/offers', description: 'Upload at least 1 live mod to claim 6 Months Free GPL Developer API, or get Developer API included via Partnership.', keywords: ['offers', 'contributor', 'free developer', '6 months', 'partnership'] },
    { title: 'Upload & Share a Mod', path: '/upload', description: 'Submit new Android, iOS, Windows, or WordPress releases to GPLMods.', keywords: ['upload', 'submit', 'publish', 'creator'] },
    { title: 'Support Center', path: '/support', description: 'Open a live support ticket or contact the GPLMods support & DMCA team.', keywords: ['support', 'ticket', 'contact', 'dmca', 'help'] }
];

function setSearchCorsHeaders(req, res, next) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-API-Key, Authorization');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
}

router.use(['/api/search/v1', '/opensearch.xml'], setSearchCorsHeaders);

function scoreDirectoryMatch(entry, tokens, rawQ) {
    const t = entry.title.toLowerCase();
    const d = entry.description.toLowerCase();
    const p = entry.path.toLowerCase();
    let score = 0;
    if (t.includes(rawQ)) score += 300;
    if (p.includes(rawQ)) score += 180;
    if (d.includes(rawQ)) score += 120;
    for (const tok of tokens) {
        if (t.includes(tok)) score += 90;
        if (entry.keywords.some(k => k.includes(tok))) score += 75;
        if (d.includes(tok)) score += 35;
    }
    return score;
}

/**
 * GET /api/search/v1
 * Embeddable unified search engine endpoint returning multiple result types
 * (mods, GPLMods official site pages, static pages, docs, clubs, requests, creators).
 */
router.get('/api/search/v1', async (req, res) => {
    try {
        const rawQ = String(req.query.q || '').trim();
        const limit = Math.min(30, Math.max(1, parseInt(req.query.limit, 10) || 12));
        const scopeParam = String(req.query.types || 'all').toLowerCase();
        const requestedTypes = scopeParam === 'all'
            ? new Set(['mods', 'site', 'docs', 'clubs', 'requests', 'creators'])
            : new Set(scopeParam.split(',').map(s => s.trim()).filter(Boolean));

        const baseUrl = getRequestBaseUrl(req);
        const apiApp = await resolveApiKeyApp(req);

        if (!rawQ) {
            return res.json({
                success: true,
                query: '',
                total: OFFICIAL_SITE_DIRECTORY.slice(0, 6).length,
                attributedApp: apiApp ? apiApp.name : null,
                attribution: {
                    name: 'GPLMods Search Engine',
                    url: baseUrl
                },
                categories: {
                    mods: [],
                    sitePages: OFFICIAL_SITE_DIRECTORY.slice(0, 6).map(item => ({
                        type: 'site',
                        title: item.title,
                        description: item.description,
                        url: `${baseUrl}${item.path}`,
                        path: item.path
                    })),
                    docs: [],
                    clubs: [],
                    requests: [],
                    creators: []
                },
                results: OFFICIAL_SITE_DIRECTORY.slice(0, 6).map(item => ({
                    type: 'site',
                    title: item.title,
                    snippet: item.description,
                    url: `${baseUrl}${item.path}`,
                    source: 'GPLMods Official',
                    score: 100
                }))
            });
        }

        const safeRegex = new RegExp(rawQ.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&'), 'i');
        const tokens = rawQ.toLowerCase().split(/[\s\-_./:+]+/).map(s => s.trim()).filter(s => s.length >= 2);
        const modSearchFilter = buildModSearchFilter ? buildModSearchFilter(rawQ) : { $or: [{ name: safeRegex }, { modDescription: safeRegex }, { tags: safeRegex }] };

        const [rawMods, rawDocs, rawStaticPages, rawClubs, rawRequests, rawCreators] = await Promise.all([
            requestedTypes.has('mods')
                ? File.find({ status: 'live', isDmcaHidden: { $ne: true }, ...modSearchFilter })
                    .select('name slug version category platforms developer tags modDescription iconKey downloads averageRating createdAt')
                    .limit(40)
                    .lean()
                : Promise.resolve([]),
            requestedTypes.has('docs')
                ? DocPage.find({ isPublished: { $ne: false }, $or: [{ title: safeRegex }, { content: safeRegex }] })
                    .select('title slug assignedPlatform content')
                    .limit(6)
                    .lean()
                : Promise.resolve([]),
            requestedTypes.has('site')
                ? StaticPage.find({ $or: [{ title: safeRegex }, { content: safeRegex }] })
                    .select('title slug')
                    .limit(5)
                    .lean()
                : Promise.resolve([]),
            requestedTypes.has('clubs')
                ? Club.find({ $or: [{ name: safeRegex }, { description: safeRegex }, { tags: safeRegex }] })
                    .select('name slug description iconUrl memberCount')
                    .limit(6)
                    .lean()
                : Promise.resolve([]),
            requestedTypes.has('requests')
                ? Request.find({ $or: [{ appName: safeRegex }, { modFeaturesRequested: safeRegex }] })
                    .select('appName platform status requestedVersion')
                    .limit(6)
                    .lean()
                : Promise.resolve([]),
            requestedTypes.has('creators')
                ? User.find({ isBanned: { $ne: true }, $or: [{ username: safeRegex }, { bio: safeRegex }] })
                    .select('username role isVerifiedAccount bio')
                    .limit(5)
                    .lean()
                : Promise.resolve([])
        ]);

        const mods = rawMods
            .map(m => {
                const relevance = typeof scoreModSearchResult === 'function' ? scoreModSearchResult(m, rawQ) : 100;
                const modPath = `/mods/${encodeURIComponent(m.category || 'android')}/${encodeURIComponent(m.slug || String(m._id))}`;
                return {
                    type: 'mod',
                    id: String(m._id),
                    title: m.name,
                    version: m.version,
                    category: m.category,
                    platforms: m.platforms || [],
                    developer: m.developer || '',
                    downloads: Number(m.downloads || 0),
                    rating: Number(m.averageRating || 0),
                    snippet: String(m.modDescription || '').replace(/<[^>]+>/g, ' ').trim().slice(0, 160),
                    icon: m.iconKey && m.iconKey.startsWith('/') ? `${baseUrl}${m.iconKey}` : `${baseUrl}/file-preview/${m.iconKey || ''}`,
                    url: `${baseUrl}${modPath}`,
                    embedUrl: `${baseUrl}/embed/mod/${String(m._id)}`,
                    source: 'GPLMods Library',
                    score: relevance
                };
            })
            .sort((a, b) => b.score - a.score)
            .slice(0, limit);

        const sitePages = requestedTypes.has('site')
            ? [
                ...OFFICIAL_SITE_DIRECTORY
                    .map(entry => ({
                        type: 'site',
                        title: entry.title,
                        snippet: entry.description,
                        url: `${baseUrl}${entry.path}`,
                        path: entry.path,
                        source: 'GPLMods Site',
                        score: scoreDirectoryMatch(entry, tokens, rawQ.toLowerCase())
                    }))
                    .filter(item => item.score > 0),
                ...rawStaticPages.map(sp => ({
                    type: 'site',
                    title: `${sp.title} — GPLMods`,
                    snippet: `GPLMods official page: ${sp.title}`,
                    url: `${baseUrl}/${sp.slug}`,
                    path: `/${sp.slug}`,
                    source: 'GPLMods Site',
                    score: 160
                }))
            ].sort((a, b) => b.score - a.score).slice(0, 6)
            : [];

        const docs = rawDocs.map(d => ({
            type: 'doc',
            title: d.title,
            snippet: String(d.content || '').replace(/<[^>]+>/g, ' ').trim().slice(0, 150),
            url: `${baseUrl}/docs/${encodeURIComponent(d.slug)}`,
            source: 'GPLMods Docs',
            score: 190
        }));

        const clubs = rawClubs.map(c => ({
            type: 'club',
            title: c.name,
            snippet: String(c.description || 'Community Club on GPLMods').slice(0, 140),
            url: `${baseUrl}/clubs/${encodeURIComponent(c.slug)}`,
            source: 'GPLMods Clubs',
            score: 145
        }));

        const requests = rawRequests.map(r => ({
            type: 'request',
            title: `Request: ${r.appName} (${r.platform})`,
            snippet: `Status: ${r.status}${r.requestedVersion ? ' • v' + r.requestedVersion : ''}`,
            url: `${baseUrl}/requests`,
            source: 'GPLMods Requests',
            score: 120
        }));

        const creators = rawCreators.map(u => ({
            type: 'creator',
            title: `@${u.username}${u.isVerifiedAccount ? ' ✓' : ''}`,
            snippet: u.bio || `GPLMods ${u.role || 'member'} profile`,
            url: `${baseUrl}/user/${encodeURIComponent(u.username)}`,
            source: 'GPLMods Creators',
            score: 130
        }));

        const combined = [...mods, ...sitePages, ...docs, ...clubs, ...requests, ...creators]
            .sort((a, b) => b.score - a.score)
            .slice(0, limit);

        return res.json({
            success: true,
            query: rawQ,
            total: combined.length,
            attributedApp: apiApp ? apiApp.name : null,
            attribution: {
                name: 'Powered by GPLMods Search Engine',
                url: baseUrl
            },
            categories: {
                mods,
                sitePages,
                docs,
                clubs,
                requests,
                creators
            },
            results: combined
        });
    } catch (err) {
        console.error('[Search Engine API Error]:', err);
        return res.status(500).json({ success: false, error: 'Search query failed.' });
    }
});

/**
 * GET /opensearch.xml
 * Allows browsers and external tools to integrate GPLMods as a searchable engine.
 */
router.get('/opensearch.xml', (req, res) => {
    const baseUrl = getRequestBaseUrl(req);
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">
  <ShortName>GPLMods</ShortName>
  <Description>Search verified Mods, Guides, Clubs &amp; Official Pages on GPLMods</Description>
  <InputEncoding>UTF-8</InputEncoding>
  <Image width="64" height="64" type="image/png">${baseUrl}/images/icon-192x192.png</Image>
  <Url type="text/html" template="${baseUrl}/search?q={searchTerms}"/>
  <Url type="application/json" rel="suggestions" template="${baseUrl}/api/search/v1?q={searchTerms}"/>
</OpenSearchDescription>`;
    res.setHeader('Content-Type', 'application/opensearchdescription+xml; charset=utf-8');
    res.send(xml);
});

module.exports = router;
