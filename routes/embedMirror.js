const express = require('express');
const crypto = require('crypto');
const mongoose = require('mongoose');
const router = express.Router();
const File = require('../models/file');
const { createIpBoundToken, detectCloudProviderName, normalizeClientIp } = require('../utils/downloadSecurity');
const { getRequestBaseUrl } = require('../utils/apiAuthHelper');

function formatBytesReadable(bytes) {
    const b = Number(bytes || 0);
    if (!b || b <= 0) return 'External / Stream';
    if (b >= 1024 * 1024 * 1024) return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    return `${Math.round(b / 1024)} KB`;
}

function getMirrorClientIp(req) {
    if (req.app && typeof req.app.locals.getClientIp === 'function') {
        return req.app.locals.getClientIp(req);
    }
    return normalizeClientIp(
        req.headers['cf-connecting-ip'] ||
        (req.headers['x-forwarded-for'] ? String(req.headers['x-forwarded-for']).split(',')[0] : '') ||
        req.ip ||
        '127.0.0.1'
    );
}

async function resolveAssetUrl(req, key, fallback = '/images/default-app-icon.png') {
    if (!key) return fallback;
    if (String(key).startsWith('http://') || String(key).startsWith('https://') || String(key).startsWith('/')) {
        return String(key);
    }
    if (req.app && typeof req.app.locals.resolveImageUrl === 'function') {
        try {
            return await req.app.locals.resolveImageUrl(key);
        } catch (e) {
            return `/file-preview/${key}`;
        }
    }
    return `/file-preview/${key}`;
}

async function resolveModAndVariants(identifier, categoryParam = null, variantParam = null) {
    let targetDoc = null;

    if (variantParam && mongoose.Types.ObjectId.isValid(variantParam)) {
        targetDoc = await File.findOne({ _id: variantParam, status: 'live', isDmcaHidden: { $ne: true } }).lean();
    }

    if (!targetDoc && identifier) {
        if (mongoose.Types.ObjectId.isValid(identifier)) {
            targetDoc = await File.findOne({ _id: identifier, status: 'live', isDmcaHidden: { $ne: true } }).lean();
        } else {
            const query = { slug: String(identifier).toLowerCase(), status: 'live', isDmcaHidden: { $ne: true }, isVariant: { $ne: true } };
            if (categoryParam) query.category = String(categoryParam).toLowerCase();
            targetDoc = await File.findOne(query).lean();
        }
    }

    if (!targetDoc) return null;

    const masterId = targetDoc.isVariant && targetDoc.masterFile ? targetDoc.masterFile : targetDoc._id;
    const masterDoc = String(targetDoc._id) === String(masterId)
        ? targetDoc
        : await File.findOne({ _id: masterId, status: 'live', isDmcaHidden: { $ne: true } }).lean();

    const siblingVariants = await File.find({
        masterFile: masterId,
        isVariant: true,
        status: 'live',
        isDmcaHidden: { $ne: true }
    })
        .select('_id name version category slug iconKey platforms fileSize updatedAt')
        .sort({ createdAt: 1 })
        .lean();

    return {
        targetDoc,
        masterDoc: masterDoc || targetDoc,
        siblingVariants
    };
}

function buildMirrorLinks(targetDoc, clientIp, baseUrl) {
    const fileId = String(targetDoc._id);
    const displayName = targetDoc.name || 'Mod Release';
    const hasB2File = Boolean(targetDoc.fileKey && targetDoc.fileKey !== 'external-link');
    const hasExplicitExternal = Boolean(targetDoc.externalDownloadUrl && String(targetDoc.externalDownloadUrl).trim() !== '');

    let primaryUrl = '';
    let primaryKind = 'direct-b2';
    let providerName = 'GPLCloud';

    if (targetDoc.isMultiPart) {
        primaryUrl = `${baseUrl}/mods/${encodeURIComponent(fileId)}/parts`;
        primaryKind = 'parts';
        providerName = 'Multi-Part Mirror';
    } else if (hasExplicitExternal || (!hasB2File && targetDoc.directDownloadUrl)) {
        const rawCloud = targetDoc.externalDownloadUrl || targetDoc.directDownloadUrl;
        providerName = detectCloudProviderName(rawCloud, hasExplicitExternal ? 'External Distributor Site' : 'Cloud Mirror');
        const t = createIpBoundToken({
            kind: 'leave',
            u: rawCloud,
            n: displayName,
            p: providerName
        }, clientIp);
        primaryUrl = `${baseUrl}/leave?t=${encodeURIComponent(t)}`;
        primaryKind = 'masked-cloud';
    } else {
        primaryUrl = `${baseUrl}/download-file/${encodeURIComponent(fileId)}`;
        primaryKind = 'direct-b2';
        providerName = 'GPLCloud';
    }

    const mirrors = (Array.isArray(targetDoc.alternativeLinks) ? targetDoc.alternativeLinks : [])
        .filter(m => m && m.url)
        .map(m => {
            const prov = detectCloudProviderName(m.url, m.providerName || 'Cloud Mirror');
            const token = createIpBoundToken({
                kind: 'leave',
                u: m.url,
                n: `${displayName} - ${prov}`,
                p: prov
            }, clientIp);
            return {
                providerName: prov,
                url: `${baseUrl}/leave?t=${encodeURIComponent(token)}`
            };
        });

    const debBuilds = [];
    if (String(targetDoc.category || '').toLowerCase() === 'ios-jailbroken' && Array.isArray(targetDoc.debArchBuilds) && targetDoc.debArchBuilds.length > 0) {
        const archLabels = { arm: 'arm (Rootful)', arm64: 'arm64 (Rootless)', arm64e: 'arm64e (RootHide)' };
        targetDoc.debArchBuilds.forEach(b => {
            if (!b || !b.arch) return;
            const rawExt = b.externalDownloadUrl || b.directDownloadUrl || '';
            let dlUrl = '';
            let srcLabel = 'GPLCloud';
            if (rawExt) {
                srcLabel = detectCloudProviderName(rawExt, 'Cloud Mirror');
                const t = createIpBoundToken({
                    kind: 'leave',
                    u: rawExt,
                    n: `${displayName} [${archLabels[b.arch] || b.arch}]`,
                    p: srcLabel
                }, clientIp);
                dlUrl = `${baseUrl}/leave?t=${encodeURIComponent(t)}`;
            } else if (b.fileKey && b.fileKey !== 'external-link') {
                dlUrl = `${baseUrl}/download-file/${encodeURIComponent(fileId)}?arch=${encodeURIComponent(b.arch)}`;
            } else if (hasB2File) {
                dlUrl = `${baseUrl}/download-file/${encodeURIComponent(fileId)}`;
            }
            if (dlUrl) {
                debBuilds.push({
                    arch: b.arch,
                    label: archLabels[b.arch] || b.label || b.arch,
                    url: dlUrl,
                    providerName: srcLabel,
                    sizeFormatted: formatBytesReadable(b.fileSize || targetDoc.fileSize)
                });
            }
        });
    }

    return { primaryUrl, primaryKind, providerName, mirrors, debBuilds };
}

function buildRatingAndWorkingMetrics(targetDoc, masterDoc) {
    const yes = Number(targetDoc.workingVoteCount ?? masterDoc.workingVoteCount ?? targetDoc.workingYes ?? 0);
    const no = Number(targetDoc.notWorkingVoteCount ?? masterDoc.notWorkingVoteCount ?? targetDoc.workingNo ?? 0);
    const totalVotes = yes + no;
    const workingPercent = totalVotes > 0 ? Math.round((yes / totalVotes) * 100) : null;
    const averageRating = Number(targetDoc.averageRating ?? masterDoc.averageRating ?? 0);
    const ratingCount = Number(targetDoc.ratingCount ?? masterDoc.ratingCount ?? 0);
    return {
        workingYes: yes,
        workingNo: no,
        totalVotes,
        workingPercent,
        averageRating: Number.isFinite(averageRating) ? averageRating : 0,
        ratingCount: Number.isFinite(ratingCount) ? ratingCount : 0
    };
}

/**
 * Enable CORS for embed JSON snapshots used by external website JS plugins
 */
router.use('/api/embed', (req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, If-None-Match');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
});

/**
 * GET /api/embed/mod/:id.json
 * Lightweight JSON payload for static widget local caching + auto-refresh updates.
 */
router.get('/api/embed/mod/:id.json', async (req, res) => {
    try {
        const bundle = await resolveModAndVariants(req.params.id);
        if (!bundle) {
            return res.status(404).json({ success: false, error: 'Mod not found or unavailable.' });
        }

        const { targetDoc, masterDoc, siblingVariants } = bundle;
        const baseUrl = getRequestBaseUrl(req);
        const clientIp = getMirrorClientIp(req);

        const [iconUrl, screenshotUrls] = await Promise.all([
            resolveAssetUrl(req, targetDoc.iconKey || masterDoc.iconKey),
            Promise.all((Array.isArray(targetDoc.screenshotKeys) && targetDoc.screenshotKeys.length
                ? targetDoc.screenshotKeys
                : (masterDoc.screenshotKeys || [])
            ).slice(0, 8).map(k => resolveAssetUrl(req, k)))
        ]);

        const links = buildMirrorLinks(targetDoc, clientIp, baseUrl);
        const metrics = buildRatingAndWorkingMetrics(targetDoc, masterDoc);
        const mainPageUrl = `${baseUrl}/mods/${encodeURIComponent(masterDoc.category || 'android')}/${encodeURIComponent(masterDoc.slug || String(masterDoc._id))}${targetDoc.isVariant ? '/' + encodeURIComponent(String(targetDoc._id)) : ''}`;
        const mirrorUrl = `${baseUrl}/embed/mod/${encodeURIComponent(String(targetDoc._id))}`;

        const snapshotPayload = {
            id: String(targetDoc._id),
            masterId: String(masterDoc._id),
            isVariant: Boolean(targetDoc.isVariant),
            name: targetDoc.name || masterDoc.name,
            version: targetDoc.version || masterDoc.version || 'Latest',
            category: targetDoc.category || masterDoc.category,
            platforms: targetDoc.platforms || masterDoc.platforms || [],
            developer: targetDoc.developer || masterDoc.developer || 'GPL Community',
            certification: targetDoc.certification || 'none',
            fileSizeFormatted: formatBytesReadable(targetDoc.fileSize),
            downloads: Number(targetDoc.downloads || 0),
            averageRating: metrics.averageRating,
            ratingCount: metrics.ratingCount,
            workingPercent: metrics.workingPercent,
            workingYes: metrics.workingYes,
            workingNo: metrics.workingNo,
            modDescription: targetDoc.modDescription || masterDoc.modDescription || '',
            modFeatures: targetDoc.modFeatures || masterDoc.modFeatures || '',
            officialDescription: targetDoc.officialDescription || masterDoc.officialDescription || '',
            whatsNew: targetDoc.whatsNew || '',
            importantNote: targetDoc.importantNote || '',
            iconUrl: iconUrl.startsWith('/') ? `${baseUrl}${iconUrl}` : iconUrl,
            screenshots: screenshotUrls.map(u => (u.startsWith('/') ? `${baseUrl}${u}` : u)),
            mirrorUrl,
            mainPageUrl,
            download: links,
            variants: siblingVariants.map(v => ({
                id: String(v._id),
                name: v.name || masterDoc.name,
                version: v.version || 'Variant',
                fileSizeFormatted: formatBytesReadable(v.fileSize),
                mirrorUrl: `${baseUrl}/embed/mod/${encodeURIComponent(String(v._id))}`
            })),
            updatedAt: targetDoc.updatedAt || targetDoc.createdAt || new Date()
        };

        const versionHash = crypto
            .createHash('sha1')
            .update(JSON.stringify({
                v: snapshotPayload.version,
                u: snapshotPayload.updatedAt,
                d: snapshotPayload.modDescription,
                f: snapshotPayload.modFeatures,
                w: snapshotPayload.whatsNew
            }))
            .digest('hex')
            .slice(0, 12);

        res.set('Cache-Control', 'private, no-store');
        return res.json({
            success: true,
            etag: versionHash,
            fetchedAt: new Date().toISOString(),
            poweredBy: {
                name: 'GPLMods',
                tagline: 'This download is powered by GPLMods — Visit our main site to download more amazing mods.',
                url: baseUrl
            },
            mod: snapshotPayload
        });
    } catch (err) {
        console.error('[Embed JSON API Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to load embed snapshot.' });
    }
});

async function renderEmbedMirrorHandler(req, res) {
    try {
        const bundle = await resolveModAndVariants(
            req.params.id || req.params.slug,
            req.params.category || null,
            req.params.variantId || req.query.variant || null
        );
        if (!bundle) {
            return res.status(404).render('pages/error', {
                errorCode: '404',
                errorTitle: 'Mirror <span>Not Found</span>',
                errorMessage: 'This embedded download mirror is unavailable or has been removed.'
            });
        }

        const { targetDoc, masterDoc, siblingVariants } = bundle;
        const baseUrl = getRequestBaseUrl(req);
        const clientIp = getMirrorClientIp(req);

        const [iconUrl, screenshotUrls] = await Promise.all([
            resolveAssetUrl(req, targetDoc.iconKey || masterDoc.iconKey),
            Promise.all((Array.isArray(targetDoc.screenshotKeys) && targetDoc.screenshotKeys.length
                ? targetDoc.screenshotKeys
                : (masterDoc.screenshotKeys || [])
            ).slice(0, 10).map(k => resolveAssetUrl(req, k)))
        ]);

        const links = buildMirrorLinks(targetDoc, clientIp, baseUrl);
        const metrics = buildRatingAndWorkingMetrics(targetDoc, masterDoc);
        const mainPageUrl = `${baseUrl}/mods/${encodeURIComponent(masterDoc.category || 'android')}/${encodeURIComponent(masterDoc.slug || String(masterDoc._id))}${targetDoc.isVariant ? '/' + encodeURIComponent(String(targetDoc._id)) : ''}`;

        res.set('Cache-Control', 'public, max-age=120, stale-while-revalidate=600');
        res.set('Referrer-Policy', 'no-referrer-when-downgrade');
        return res.render('pages/embed-mirror', {
            baseUrl,
            mainPageUrl,
            targetDoc,
            masterDoc,
            siblingVariants,
            iconUrl,
            screenshotUrls,
            links,
            metrics,
            fileSizeFormatted: formatBytesReadable(targetDoc.fileSize)
        });
    } catch (err) {
        console.error('[Embed Mirror Page Error]:', err);
        return res.status(500).send('Unable to render static download mirror.');
    }
}

router.get('/embed/mod/:id', renderEmbedMirrorHandler);
router.get('/embed/:category/:slug', renderEmbedMirrorHandler);
router.get('/embed/:category/:slug/:variantId', renderEmbedMirrorHandler);

module.exports = router;
