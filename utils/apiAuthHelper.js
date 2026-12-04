const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/user');
const ApiClientApp = require('../models/apiClientApp');
const OAuthToken = require('../models/oauthToken');

const API_TOKEN_SECRET = process.env.API_TOKEN_SECRET || process.env.SESSION_SECRET || 'gplmods_dev_api_fallback_secret_key';

function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value || '')).digest('hex');
}

function generateRandomToken(prefix = 'gpl', bytes = 24) {
    return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

/**
 * Checks whether the user currently holds Developer API access.
 * Strictly granted ONLY to:
 * - active non-expired 'developer' / 'GPLDeveloper' membership holders,
 * - verified Partners ('distributor' role, whose partnership includes Developer API features),
 * - or site 'owner'.
 */
function hasDeveloperAccess(user) {
    if (!user || user.isBanned) return false;
    const role = String(user.role || '').toLowerCase();
    if (role === 'owner' || role === 'distributor') return true;
    const mem = String(user.membership || '').toLowerCase();
    if (mem !== 'developer' && mem !== 'gpldeveloper') return false;
    const plan = String(user.membershipPlan || '').toLowerCase();
    if (plan.includes('lifetime') || !user.membershipExpiresAt) return true;
    return new Date(user.membershipExpiresAt).getTime() > Date.now();
}

/**
 * Middleware for browser session & API routes requiring Developer Membership, Distributor Partnership, or Owner.
 */
function requireDeveloperSession(req, res, next) {
    if (!req.isAuthenticated || !req.isAuthenticated() || !req.user) {
        if (req.originalUrl.startsWith('/api/')) {
            return res.status(401).json({ success: false, error: 'Authentication required.' });
        }
        if (req.session) req.session.returnTo = req.originalUrl;
        return res.redirect('/login?error=' + encodeURIComponent('Sign in to access the Developer API Portal.'));
    }
    if (!hasDeveloperAccess(req.user)) {
        if (req.originalUrl.startsWith('/api/')) {
            return res.status(403).json({
                success: false,
                error: 'Developer Membership or Partnership required. Upgrade on /membership or claim 6 months free on /offers.'
            });
        }
        return res.status(403).render('pages/developer-locked', {
            pageTitle: 'Developer Membership Required | GPL Mods',
            currentMembership: req.user.membership || 'free',
            currentRole: req.user.role || 'member'
        });
    }
    next();
}

/**
 * Authenticates a user by email or username + password for OAuth / GPL2Go login endpoints.
 */
async function authenticateCredentials(identifier, password) {
    const cleanId = String(identifier || '').trim();
    const rawPass = String(password || '');
    if (!cleanId || !rawPass) return null;

    const lowerId = cleanId.toLowerCase();
    const user = await User.findOne({
        $or: [{ email: lowerId }, { username: cleanId }]
    });
    if (!user || user.isBanned || !user.password) return null;

    const ok = await bcrypt.compare(rawPass, user.password);
    return ok ? user : null;
}

function signAccessJwt(payload, expiresInSeconds = 3600) {
    return jwt.sign(payload, API_TOKEN_SECRET, { expiresIn: expiresInSeconds });
}

function verifyAccessJwt(token) {
    try {
        return jwt.verify(String(token || ''), API_TOKEN_SECRET);
    } catch (e) {
        return null;
    }
}

function extractBearerToken(req) {
    const auth = String(req.headers.authorization || '').trim();
    if (/^Bearer\s+/i.test(auth)) {
        return auth.replace(/^Bearer\s+/i, '').trim();
    }
    if (req.query && typeof req.query.access_token === 'string' && req.query.access_token.trim()) {
        return req.query.access_token.trim();
    }
    return '';
}

/**
 * Resolves and validates a Bearer access/gpl2go token from either DB OAuthToken or signed JWT fallback.
 */
async function authenticateBearerRequest(req, requiredTypes = ['access_token', 'gpl2go_token']) {
    const rawToken = extractBearerToken(req);
    if (!rawToken) return null;

    const hash = sha256Hex(rawToken);
    const record = await OAuthToken.findOne({
        tokenHash: hash,
        tokenType: { $in: requiredTypes },
        revoked: false,
        expiresAt: { $gt: new Date() }
    });

    if (record) {
        const user = await User.findById(record.user);
        if (!user || user.isBanned) return null;
        return {
            user,
            scopes: Array.isArray(record.scopes) ? record.scopes : ['profile', 'membership'],
            clientId: record.clientId,
            tokenRecord: record
        };
    }

    // Signed JWT fallback (if issued statelessly for short sessions)
    const jwtPayload = verifyAccessJwt(rawToken);
    if (jwtPayload && jwtPayload.sub && requiredTypes.includes(jwtPayload.tokenType || 'access_token')) {
        const user = await User.findById(jwtPayload.sub);
        if (!user || user.isBanned) return null;
        return {
            user,
            scopes: Array.isArray(jwtPayload.scopes) ? jwtPayload.scopes : ['profile', 'membership'],
            clientId: jwtPayload.clientId || 'first_party_gpl',
            tokenRecord: null
        };
    }

    return null;
}

/**
 * Validates optional or required x-api-key header against ApiClientApp and increments usage metrics.
 */
async function resolveApiKeyApp(req) {
    const rawKey = String(req.headers['x-api-key'] || (req.query && req.query.api_key) || '').trim();
    if (!rawKey) return null;
    const appDoc = await ApiClientApp.findOne({
        apiKeyHash: sha256Hex(rawKey),
        isActive: true
    }).populate('owner');

    if (!appDoc || !appDoc.owner || !hasDeveloperAccess(appDoc.owner)) {
        return null;
    }

    ApiClientApp.updateOne(
        { _id: appDoc._id },
        { $inc: { requestCount: 1 }, $set: { lastUsedAt: new Date() } }
    ).catch(() => {});

    return appDoc;
}

/**
 * Builds public-safe user payload for Account SSO / OAuth /userinfo responses.
 */
function buildPublicUserPayload(user, scopes = ['profile', 'membership'], baseUrl = '') {
    const scopeSet = new Set(Array.isArray(scopes) ? scopes : ['profile', 'membership']);
    const data = {
        sub: String(user._id),
        id: String(user._id),
        username: user.username,
        role: user.role || 'member',
        cardId: user.cardId || null,
        isVerifiedAccount: Boolean(user.isVerifiedAccount),
        verifiedBadgeText: user.verifiedBadgeText || '',
        profileImage: user.profileImageKey
            ? (user.profileImageKey.startsWith('http') || user.profileImageKey.startsWith('/') ? user.profileImageKey : `${baseUrl}/file-preview/${user.profileImageKey}`)
            : `${baseUrl}/images/default-avatar.png`,
        bio: user.bio || '',
        country: user.country || '',
        createdAt: user.createdAt
    };

    if (scopeSet.has('membership') || scopeSet.has('full')) {
        data.membership = {
            tier: user.membership || 'free',
            plan: user.membershipPlan || null,
            expiresAt: user.membershipExpiresAt || null,
            hasDeveloperAccess: hasDeveloperAccess(user),
            isAdFree: ['plus', 'premium', 'developer', 'GPLPlus', 'GPLDeveloper'].includes(user.membership) || ['owner', 'admin', 'support', 'distributor'].includes(user.role)
        };
    }

    if (scopeSet.has('email') || scopeSet.has('full')) {
        data.email = user.email;
        data.isEmailVerified = Boolean(user.isVerified);
    }

    if (scopeSet.has('stats') || scopeSet.has('full')) {
        data.forumPoints = Number(user.forumPoints || 0);
        data.followersCount = Array.isArray(user.followers) ? user.followers.length : 0;
        data.followingCount = Array.isArray(user.following) ? user.following.length : 0;
        data.themePreferences = user.themePreferences || null;
    }

    return data;
}

function getRequestBaseUrl(req) {
    return process.env.BASE_URL || `${req.protocol}://${req.get('host')}`;
}

module.exports = {
    sha256Hex,
    generateRandomToken,
    hasDeveloperAccess,
    requireDeveloperSession,
    authenticateCredentials,
    signAccessJwt,
    verifyAccessJwt,
    extractBearerToken,
    authenticateBearerRequest,
    resolveApiKeyApp,
    buildPublicUserPayload,
    getRequestBaseUrl
};
