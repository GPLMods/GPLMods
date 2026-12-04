const express = require('express');
const router = express.Router();
const ApiClientApp = require('../models/apiClientApp');
const OAuthToken = require('../models/oauthToken');
const User = require('../models/user');
const {
    sha256Hex,
    generateRandomToken,
    hasDeveloperAccess,
    requireDeveloperSession,
    authenticateCredentials,
    authenticateBearerRequest,
    resolveApiKeyApp,
    buildPublicUserPayload,
    getRequestBaseUrl
} = require('../utils/apiAuthHelper');

/**
 * Enable CORS for cross-app OAuth token exchange and Account SSO userinfo calls.
 */
function setApiCorsHeaders(req, res, next) {
    const origin = req.headers.origin;
    if (origin) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
    } else {
        res.setHeader('Access-Control-Allow-Origin', '*');
    }
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
}

router.use(['/oauth/token', '/api/account/v1'], setApiCorsHeaders);

function validateRedirectUri(appDoc, requestedUri) {
    const uri = String(requestedUri || '').trim();
    if (!uri) return false;
    try {
        const parsed = new URL(uri);
        if (!['http:', 'https:'].includes(parsed.protocol)) return false;
    } catch (e) {
        return false;
    }
    if (!appDoc.redirectUris || appDoc.redirectUris.length === 0) return false;
    return appDoc.redirectUris.includes(uri);
}

/**
 * GET /oauth/authorize
 * Renders interactive GPLMods SSO authorization screen for external apps.
 */
router.get('/oauth/authorize', async (req, res) => {
    try {
        const { client_id, redirect_uri, response_type = 'code', scope = 'profile membership email', state = '' } = req.query;

        if (!req.isAuthenticated || !req.isAuthenticated() || !req.user) {
            if (req.session) req.session.returnTo = req.originalUrl;
            return res.redirect('/login?message=' + encodeURIComponent('Sign in with your GPLMods account to continue authorization.'));
        }

        if (response_type !== 'code') {
            return res.status(400).render('pages/oauth-authorize', {
                error: 'Unsupported response_type. Only "code" is supported.',
                app: null,
                client_id,
                redirect_uri,
                scopeList: [],
                state
            });
        }

        const appDoc = await ApiClientApp.findOne({ clientId: String(client_id || ''), isActive: true }).populate('owner', 'username role isVerifiedAccount');
        if (!appDoc) {
            return res.status(404).render('pages/oauth-authorize', {
                error: 'OAuth application not found or disabled.',
                app: null,
                client_id,
                redirect_uri,
                scopeList: [],
                state
            });
        }

        if (!validateRedirectUri(appDoc, redirect_uri)) {
            return res.status(400).render('pages/oauth-authorize', {
                error: 'Invalid redirect_uri: does not match registered callbacks for this app.',
                app: null,
                client_id,
                redirect_uri,
                scopeList: [],
                state
            });
        }

        const requestedScopes = String(scope || 'profile membership')
            .split(/[\s,]+/)
            .map(s => s.trim().toLowerCase())
            .filter(Boolean);

        const scopeDescriptions = {
            profile: 'Public username, avatar, verified status, and GPLMods ID Card info',
            membership: 'Current membership tier (Free, Lite, Plus, Developer), expiration & ad-free privileges',
            email: 'Verified email address associated with your GPLMods account',
            stats: 'Forum points, followers/following count, and appearance theme preferences'
        };

        const scopeList = Array.from(new Set(requestedScopes)).map(s => ({
            key: s,
            label: scopeDescriptions[s] || `Read ${s} data`
        }));

        return res.render('pages/oauth-authorize', {
            error: null,
            app: appDoc,
            client_id: appDoc.clientId,
            redirect_uri,
            scope: requestedScopes.join(' '),
            scopeList,
            state,
            user: req.user
        });
    } catch (err) {
        console.error('[OAuth Authorize Error]:', err);
        return res.status(500).send('Unable to load OAuth authorization screen.');
    }
});

/**
 * POST /oauth/authorize
 * Issues a single-use short-lived authorization code upon explicit user consent.
 */
router.post('/oauth/authorize', async (req, res) => {
    try {
        if (!req.isAuthenticated || !req.isAuthenticated() || !req.user) {
            return res.status(401).json({ error: 'Authentication required.' });
        }

        const { client_id, redirect_uri, scope = 'profile membership', state = '', decision = 'allow' } = req.body || {};
        const appDoc = await ApiClientApp.findOne({ clientId: String(client_id || ''), isActive: true });
        if (!appDoc || !validateRedirectUri(appDoc, redirect_uri)) {
            return res.status(400).send('Invalid OAuth client or redirect_uri.');
        }

        const redirectTarget = new URL(String(redirect_uri));
        if (decision !== 'allow') {
            redirectTarget.searchParams.set('error', 'access_denied');
            if (state) redirectTarget.searchParams.set('state', String(state));
            return res.redirect(redirectTarget.toString());
        }

        const rawCode = generateRandomToken('gplcode', 20);
        const scopes = String(scope || 'profile membership')
            .split(/[\s,]+/)
            .map(s => s.trim().toLowerCase())
            .filter(Boolean);

        await new OAuthToken({
            tokenType: 'auth_code',
            tokenHash: sha256Hex(rawCode),
            user: req.user._id,
            clientId: appDoc.clientId,
            scopes: scopes.length ? scopes : ['profile', 'membership'],
            redirectUri: String(redirect_uri),
            expiresAt: new Date(Date.now() + 5 * 60 * 1000)
        }).save();

        redirectTarget.searchParams.set('code', rawCode);
        if (state) redirectTarget.searchParams.set('state', String(state));
        return res.redirect(redirectTarget.toString());
    } catch (err) {
        console.error('[OAuth Consent Submit Error]:', err);
        return res.status(500).send('Failed to authorize application.');
    }
});

/**
 * POST /oauth/token
 * Exchanges an authorization_code or refresh_token for Bearer access + refresh tokens and user membership payload.
 */
router.post('/oauth/token', async (req, res) => {
    try {
        const { grant_type, code, refresh_token, client_id, client_secret, redirect_uri } = req.body || {};

        const appDoc = await ApiClientApp.findOne({ clientId: String(client_id || ''), isActive: true }).populate('owner');
        if (!appDoc || !appDoc.owner || !hasDeveloperAccess(appDoc.owner)) {
            return res.status(401).json({ error: 'invalid_client', error_description: 'Client not found or developer membership inactive.' });
        }
        if (sha256Hex(client_secret) !== appDoc.clientSecretHash) {
            return res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client_secret.' });
        }

        if (grant_type === 'authorization_code') {
            if (!code) {
                return res.status(400).json({ error: 'invalid_request', error_description: 'Authorization code is required.' });
            }
            const codeRecord = await OAuthToken.findOne({
                tokenHash: sha256Hex(code),
                tokenType: 'auth_code',
                clientId: appDoc.clientId,
                consumed: false,
                revoked: false,
                expiresAt: { $gt: new Date() }
            });
            if (!codeRecord || (redirect_uri && codeRecord.redirectUri !== String(redirect_uri))) {
                return res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid, expired, or already used authorization code.' });
            }

            codeRecord.consumed = true;
            await codeRecord.save();

            const user = await User.findById(codeRecord.user);
            if (!user || user.isBanned) {
                return res.status(403).json({ error: 'access_denied', error_description: 'Account unavailable.' });
            }

            const accessToken = generateRandomToken('gpl_at', 28);
            const newRefreshToken = generateRandomToken('gpl_rt', 32);

            await OAuthToken.insertMany([
                {
                    tokenType: 'access_token',
                    tokenHash: sha256Hex(accessToken),
                    user: user._id,
                    clientId: appDoc.clientId,
                    scopes: codeRecord.scopes,
                    expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000)
                },
                {
                    tokenType: 'refresh_token',
                    tokenHash: sha256Hex(newRefreshToken),
                    user: user._id,
                    clientId: appDoc.clientId,
                    scopes: codeRecord.scopes,
                    expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
                }
            ]);

            ApiClientApp.updateOne({ _id: appDoc._id }, { $inc: { requestCount: 1 }, $set: { lastUsedAt: new Date() } }).catch(() => {});

            return res.json({
                token_type: 'Bearer',
                access_token: accessToken,
                refresh_token: newRefreshToken,
                expires_in: 86400,
                scope: codeRecord.scopes.join(' '),
                user: buildPublicUserPayload(user, codeRecord.scopes, getRequestBaseUrl(req))
            });
        }

        if (grant_type === 'refresh_token') {
            if (!refresh_token) {
                return res.status(400).json({ error: 'invalid_request', error_description: 'refresh_token is required.' });
            }
            const rtRecord = await OAuthToken.findOne({
                tokenHash: sha256Hex(refresh_token),
                tokenType: 'refresh_token',
                clientId: appDoc.clientId,
                revoked: false,
                expiresAt: { $gt: new Date() }
            });
            if (!rtRecord) {
                return res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid or expired refresh_token.' });
            }
            const user = await User.findById(rtRecord.user);
            if (!user || user.isBanned) {
                return res.status(403).json({ error: 'access_denied', error_description: 'Account unavailable.' });
            }

            const accessToken = generateRandomToken('gpl_at', 28);
            await new OAuthToken({
                tokenType: 'access_token',
                tokenHash: sha256Hex(accessToken),
                user: user._id,
                clientId: appDoc.clientId,
                scopes: rtRecord.scopes,
                expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000)
            }).save();

            return res.json({
                token_type: 'Bearer',
                access_token: accessToken,
                expires_in: 86400,
                scope: rtRecord.scopes.join(' '),
                user: buildPublicUserPayload(user, rtRecord.scopes, getRequestBaseUrl(req))
            });
        }

        return res.status(400).json({ error: 'unsupported_grant_type' });
    } catch (err) {
        console.error('[OAuth Token Exchange Error]:', err);
        return res.status(500).json({ error: 'server_error' });
    }
});

/**
 * POST /api/account/v1/login
 * Allows developer-owned external apps (authenticated via x-api-key) or registered client apps
 * to sign a user in directly and receive a Bearer token + full membership profile payload.
 */
router.post('/api/account/v1/login', async (req, res) => {
    try {
        const apiApp = await resolveApiKeyApp(req);
        if (!apiApp) {
            return res.status(401).json({
                success: false,
                error: 'Valid Developer x-api-key required. Create an app key on /developer/api (GPL Developer membership).'
            });
        }

        const { identifier, email, username, password, scopes } = req.body || {};
        const loginId = identifier || email || username;
        const user = await authenticateCredentials(loginId, password);
        if (!user) {
            return res.status(401).json({ success: false, error: 'Invalid GPLMods credentials or suspended account.' });
        }

        const requestedScopes = Array.isArray(scopes)
            ? scopes
            : String(scopes || 'profile membership email stats').split(/[\s,]+/).filter(Boolean);

        const accessToken = generateRandomToken('gpl_at', 28);
        await new OAuthToken({
            tokenType: 'access_token',
            tokenHash: sha256Hex(accessToken),
            user: user._id,
            clientId: apiApp.clientId,
            scopes: requestedScopes,
            expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
        }).save();

        return res.json({
            success: true,
            token_type: 'Bearer',
            access_token: accessToken,
            expires_in: 7 * 86400,
            user: buildPublicUserPayload(user, requestedScopes, getRequestBaseUrl(req))
        });
    } catch (err) {
        console.error('[Account API Login Error]:', err);
        return res.status(500).json({ success: false, error: 'Account login failed.' });
    }
});

/**
 * GET /api/account/v1/userinfo
 * Returns authenticated user profile, role, membership tier/expiry, card ID, and stats.
 */
router.get('/api/account/v1/userinfo', async (req, res) => {
    try {
        const authCtx = await authenticateBearerRequest(req, ['access_token', 'gpl2go_token']);
        if (!authCtx) {
            return res.status(401).json({ success: false, error: 'Missing, invalid, or expired Bearer token.' });
        }

        return res.json({
            success: true,
            clientId: authCtx.clientId,
            scopes: authCtx.scopes,
            user: buildPublicUserPayload(authCtx.user, authCtx.scopes, getRequestBaseUrl(req))
        });
    } catch (err) {
        console.error('[Account API Userinfo Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to retrieve account info.' });
    }
});

/**
 * Developer Portal App Management (requires active GPL Developer / Admin / Owner session)
 */
router.get('/api/account/v1/apps', requireDeveloperSession, async (req, res) => {
    try {
        const apps = await ApiClientApp.find({ owner: req.user._id })
            .select('-clientSecretHash -apiKeyHash')
            .sort({ createdAt: -1 })
            .lean();
        return res.json({ success: true, apps });
    } catch (err) {
        console.error('[List Dev Apps Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to list developer applications.' });
    }
});

router.post('/api/account/v1/apps', requireDeveloperSession, async (req, res) => {
    try {
        const { name, description = '', redirectUris = [], allowedOrigins = [] } = req.body || {};
        const cleanName = String(name || '').trim().slice(0, 80);
        if (!cleanName) {
            return res.status(400).json({ success: false, error: 'Application name is required.' });
        }

        const existingCount = await ApiClientApp.countDocuments({ owner: req.user._id });
        if (existingCount >= 10 && !['owner', 'admin'].includes(req.user.role)) {
            return res.status(400).json({ success: false, error: 'Maximum of 10 developer apps reached per account.' });
        }

        const cleanRedirects = (Array.isArray(redirectUris) ? redirectUris : String(redirectUris || '').split(/[\n,]+/))
            .map(u => String(u).trim())
            .filter(u => {
                try {
                    const p = new URL(u);
                    return ['http:', 'https:'].includes(p.protocol);
                } catch (e) {
                    return false;
                }
            });

        const cleanOrigins = (Array.isArray(allowedOrigins) ? allowedOrigins : String(allowedOrigins || '').split(/[\n,]+/))
            .map(u => String(u).trim())
            .filter(Boolean);

        const clientId = generateRandomToken('gplapp', 10);
        const clientSecret = generateRandomToken('gplsec', 20);
        const apiKey = generateRandomToken('gplkey', 20);

        const appDoc = await new ApiClientApp({
            owner: req.user._id,
            name: cleanName,
            description: String(description || '').trim().slice(0, 300),
            clientId,
            clientSecretHash: sha256Hex(clientSecret),
            apiKeyPrefix: apiKey.slice(0, 14),
            apiKeyHash: sha256Hex(apiKey),
            redirectUris: cleanRedirects.length ? cleanRedirects : [`${getRequestBaseUrl(req)}/oauth/callback`],
            allowedOrigins: cleanOrigins
        }).save();

        return res.status(201).json({
            success: true,
            app: {
                _id: appDoc._id,
                name: appDoc.name,
                description: appDoc.description,
                clientId: appDoc.clientId,
                redirectUris: appDoc.redirectUris,
                createdAt: appDoc.createdAt
            },
            credentials: {
                clientId,
                clientSecret,
                apiKey,
                notice: 'Save clientSecret and apiKey now — for security they will not be shown again.'
            }
        });
    } catch (err) {
        console.error('[Create Dev App Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to create developer application.' });
    }
});

router.delete('/api/account/v1/apps/:id', requireDeveloperSession, async (req, res) => {
    try {
        const deleted = await ApiClientApp.findOneAndDelete({
            _id: req.params.id,
            owner: req.user._id
        });
        if (!deleted) {
            return res.status(404).json({ success: false, error: 'Application not found.' });
        }
        await OAuthToken.deleteMany({ clientId: deleted.clientId });
        return res.json({ success: true });
    } catch (err) {
        console.error('[Delete Dev App Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to delete developer application.' });
    }
});

/**
 * GET /offers & /developer/offer
 * Displays Contributor 6-Month Free Developer API grant and Distributor Partnership inclusion.
 */
async function renderDeveloperOffersPage(req, res) {
    try {
        let liveModCount = 0;
        if (req.user && req.user.username) {
            const File = require('../models/file');
            liveModCount = await File.countDocuments({
                uploader: req.user.username,
                status: 'live',
                isDmcaHidden: { $ne: true }
            });
        }
        return res.render('pages/developer-offer', {
            pageTitle: 'Contributor & Developer Offers | GPL Mods',
            liveModCount
        });
    } catch (err) {
        console.error('[Developer Offers Error]:', err);
        return res.status(500).render('pages/error', {
            errorCode: '500',
            errorTitle: 'Offers <span>Error</span>',
            errorMessage: 'Unable to load developer offers right now.'
        });
    }
}

router.get('/offers', renderDeveloperOffersPage);
router.get('/developer/offer', renderDeveloperOffersPage);

/**
 * POST /offers/claim-contributor-developer
 * One-time 180-day GPL Developer Membership grant for contributors with >= 1 live approved mod.
 */
router.post('/offers/claim-contributor-developer', async (req, res) => {
    try {
        if (!req.isAuthenticated || !req.isAuthenticated() || !req.user) {
            return res.status(401).json({ success: false, error: 'Please sign in first.' });
        }
        const userDoc = await User.findById(req.user._id);
        if (!userDoc || userDoc.isBanned) {
            return res.status(403).json({ success: false, error: 'Account unavailable.' });
        }
        if (userDoc.contributorDevOfferClaimed) {
            return res.status(400).json({ success: false, error: 'Contributor 6-month Developer API offer has already been claimed on this account.' });
        }
        const role = String(userDoc.role || '').toLowerCase();
        if (role === 'distributor' || role === 'owner') {
            return res.status(400).json({ success: false, error: 'Developer API access is already included with your role.' });
        }

        const File = require('../models/file');
        const liveModCount = await File.countDocuments({
            uploader: userDoc.username,
            status: 'live',
            isDmcaHidden: { $ne: true }
        });

        if (liveModCount < 1) {
            return res.status(403).json({
                success: false,
                error: 'Upload at least 1 live approved mod on GPLMods to unlock 6 months of free GPL Developer API.'
            });
        }

        const grantDaysMs = 180 * 24 * 60 * 60 * 1000;
        const baseTime = (userDoc.membershipExpiresAt && new Date(userDoc.membershipExpiresAt).getTime() > Date.now() && String(userDoc.membership || '').toLowerCase() === 'developer')
            ? new Date(userDoc.membershipExpiresAt).getTime()
            : Date.now();

        userDoc.membership = 'developer';
        userDoc.membershipPlan = 'contributor_offer_6months';
        userDoc.membershipExpiresAt = new Date(baseTime + grantDaysMs);
        userDoc.contributorDevOfferClaimed = true;
        userDoc.contributorDevOfferClaimedAt = new Date();
        await userDoc.save();

        req.user.membership = userDoc.membership;
        req.user.membershipPlan = userDoc.membershipPlan;
        req.user.membershipExpiresAt = userDoc.membershipExpiresAt;
        req.user.contributorDevOfferClaimed = true;

        return res.json({
            success: true,
            redirectUrl: '/developer/api?claimed=1',
            expiresAt: userDoc.membershipExpiresAt
        });
    } catch (err) {
        console.error('[Claim Contributor Dev Offer Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to activate contributor offer.' });
    }
});

module.exports = router;
