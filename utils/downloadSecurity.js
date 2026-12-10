const crypto = require('crypto');
const axios = require('axios');
const MaskedLink = require('../models/maskedLink');

const TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // Strict 24-hour window

function getSigningSecret() {
    return process.env.DOWNLOAD_TOKEN_SECRET || process.env.SESSION_SECRET || 'gplmods-ip24h-secret-key-v1';
}

function getEncryptionKey() {
    return crypto.createHash('sha256').update(getSigningSecret()).digest();
}

function normalizeClientIp(ip = '') {
    let clean = String(ip || '').split(',')[0].trim();
    if (clean.startsWith('::ffff:')) clean = clean.replace('::ffff:', '');
    if (clean === '::1') clean = '127.0.0.1';
    return clean || '127.0.0.1';
}

/**
 * Extracts only the friendly Cloud Provider Name without exposing any raw URL or folder path.
 */
function detectCloudProviderName(url = '', explicitProvider = '') {
    const rawExplicit = String(explicitProvider || '').trim();
    const u = String(url || '').toLowerCase();

    if (/gplcloud/i.test(rawExplicit) || u.includes('backblazeb2.com')) return 'GPLCloud';
    if (/external\s*distributor\s*site/i.test(rawExplicit)) return 'External Distributor Site';

    if (u.includes('drive.proton.me') || u.includes('proton.me/drive') || /proton\s*drive/i.test(rawExplicit)) return 'Proton Drive';
    if (u.includes('drive.google.com') || u.includes('docs.google.com') || /google\s*drive/i.test(rawExplicit)) return 'Google Drive';
    if (u.includes('mega.nz') || u.includes('mega.co.nz') || u.includes('mega.io') || /\bmega\b/i.test(rawExplicit)) return 'Mega';
    if (u.includes('mediafire.com') || /mediafire/i.test(rawExplicit)) return 'MediaFire';
    if (u.includes('dropbox.com') || u.includes('dropboxusercontent') || /dropbox/i.test(rawExplicit)) return 'Dropbox';
    if (/(?:^|\/\/|\.)box\.com/i.test(u) || /\bbox\b/i.test(rawExplicit)) return 'Box';
    if (u.includes('1fichier.com') || /1fichier/i.test(rawExplicit)) return '1Fichier';
    if (u.includes('disk.yandex') || u.includes('yadi.sk') || /yandex/i.test(rawExplicit)) return 'Yandex Disk';
    if (u.includes('onedrive') || u.includes('1drv.ms') || /onedrive/i.test(rawExplicit)) return 'OneDrive';
    if (u.includes('pixeldrain.com') || /pixeldrain/i.test(rawExplicit)) return 'Pixeldrain';
    if (u.includes('gofile.io') || /gofile/i.test(rawExplicit)) return 'Gofile';
    if (u.includes('krakenfiles.com') || /kraken/i.test(rawExplicit)) return 'KrakenFiles';
    if (u.includes('github.com') || /github/i.test(rawExplicit)) return 'GitHub Releases';
    if (u.includes('bit.ly') || u.includes('bitly.com')) return 'Verified Cloud Mirror';

    return rawExplicit || 'Cloud Storage Mirror';
}

/**
 * Encrypts & signs a JSON payload bound strictly to clientIp for 24 hours.
 */
function createIpBoundToken(payload = {}, clientIp = '', ttlMs = TOKEN_TTL_MS) {
    const normalizedIp = normalizeClientIp(clientIp);
    const now = Date.now();
    const envelope = {
        ...payload,
        ipHash: crypto.createHash('sha256').update(normalizedIp).digest('hex').slice(0, 24),
        iat: now,
        exp: now + ttlMs
    };

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', getEncryptionKey(), iv);
    const serialized = JSON.stringify(envelope);
    const encrypted = Buffer.concat([cipher.update(serialized, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    return Buffer.concat([iv, tag, encrypted]).toString('base64url');
}

/**
 * Verifies AES-GCM encrypted token against current client IP and 24-hour expiration.
 */
function verifyIpBoundToken(token, clientIp = '') {
    if (!token || typeof token !== 'string') {
        return { valid: false, reason: 'Missing download security token.' };
    }
    try {
        const buf = Buffer.from(token, 'base64url');
        if (buf.length < 29) {
            return { valid: false, reason: 'Malformed download token.' };
        }
        const iv = buf.subarray(0, 12);
        const tag = buf.subarray(12, 28);
        const ciphertext = buf.subarray(28);

        const decipher = crypto.createDecipheriv('aes-256-gcm', getEncryptionKey(), iv);
        decipher.setAuthTag(tag);
        const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
        const data = JSON.parse(plain);

        if (!data || !data.exp || Date.now() > Number(data.exp)) {
            return { valid: false, expired: true, reason: 'This 24-hour download link has expired. Please reload the mod page to generate a fresh link.' };
        }

        const reqIpHash = crypto.createHash('sha256').update(normalizeClientIp(clientIp)).digest('hex').slice(0, 24);
        if (data.ipHash !== reqIpHash) {
            return { valid: false, ipMismatch: true, reason: 'This download link is locked to another IP address and cannot be shared. Please visit the mod page directly.' };
        }

        return { valid: true, data };
    } catch (_) {
        return { valid: false, reason: 'Invalid or tampered download link.' };
    }
}

/**
 * Shortens external cloud URLs using Bitly API v4 (caching Bitlinks in MongoDB to preserve quota).
 * Never exposes original cloud URLs when BITLY_ACCESS_TOKEN is present.
 */
async function shortenWithBitly(longUrl, explicitProvider = '') {
    if (!longUrl || typeof longUrl !== 'string') return null;
    const trimmed = longUrl.trim();
    if (!/^https?:\/\//i.test(trimmed)) return trimmed;

    // Already a Bitlink
    if (/^https?:\/\/(bit\.ly|j\.mp|bitly\.com)\//i.test(trimmed)) {
        return trimmed;
    }

    const urlHash = crypto.createHash('sha256').update(trimmed).digest('hex');
    const providerName = detectCloudProviderName(trimmed, explicitProvider);

    try {
        if (MaskedLink.db && MaskedLink.db.readyState === 1) {
            const cached = await MaskedLink.findOne({ urlHash }).lean();
            if (cached && cached.bitlyUrl) {
                return cached.bitlyUrl;
            }
        }
    } catch (_) {}

    const bitlyToken = process.env.BITLY_ACCESS_TOKEN || process.env.BITLY_API_KEY || '';
    if (!bitlyToken) {
        return trimmed;
    }

    try {
        const body = {
            long_url: trimmed,
            domain: process.env.BITLY_CUSTOM_DOMAIN || 'bit.ly'
        };
        if (process.env.BITLY_GROUP_GUID) {
            body.group_guid = process.env.BITLY_GROUP_GUID;
        }
        const resp = await axios.post('https://api-ssl.bitly.com/v4/shorten', body, {
            headers: {
                Authorization: `Bearer ${bitlyToken}`,
                'Content-Type': 'application/json'
            },
            timeout: 7000
        });
        const shortUrl = resp?.data?.link;
        if (shortUrl) {
            try {
                if (MaskedLink.db && MaskedLink.db.readyState === 1) {
                    await MaskedLink.findOneAndUpdate(
                        { urlHash },
                        { $setOnInsert: { urlHash, bitlyUrl: shortUrl, providerName } },
                        { upsert: true }
                    );
                }
            } catch (_) {}
            return shortUrl;
        }
    } catch (err) {
        console.warn('[Bitly Shorten Notice]:', err.response?.data?.message || err.message);
    }

    return trimmed;
}

module.exports = {
    TOKEN_TTL_MS,
    normalizeClientIp,
    detectCloudProviderName,
    createIpBoundToken,
    verifyIpBoundToken,
    shortenWithBitly
};
