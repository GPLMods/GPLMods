const express = require('express');
const router = express.Router();
const File = require('../models/file');

function slugifyLocal(text) {
    return String(text || '')
        .toLowerCase()
        .trim()
        .replace(/\s+/g, '-')
        .replace(/[^\w-]+/g, '')
        .replace(/--+/g, '-')
        .replace(/^-+|-+$/g, '');
}
const OAuthToken = require('../models/oauthToken');
const ApiClientApp = require('../models/apiClientApp');
const {
    sha256Hex,
    generateRandomToken,
    hasDeveloperAccess,
    authenticateCredentials,
    authenticateBearerRequest,
    buildPublicUserPayload,
    getRequestBaseUrl
} = require('../utils/apiAuthHelper');

/**
 * Enable CORS for local / desktop GPL2Go tooling
 */
router.use('/api/gpl2go', (req, res, next) => {
    const origin = req.headers.origin;
    res.setHeader('Access-Control-Allow-Origin', origin || '*');
    if (origin) res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
});

async function requireGpl2GoAuth(req, res, next) {
    try {
        const authCtx = await authenticateBearerRequest(req, ['gpl2go_token', 'access_token']);
        if (!authCtx) {
            return res.status(401).json({
                success: false,
                error: 'Valid GPL2Go Bearer token required. Sign in via POST /api/gpl2go/auth/login.'
            });
        }
        if (!hasDeveloperAccess(authCtx.user)) {
            return res.status(403).json({
                success: false,
                error: 'Active GPL Developer Membership (or Admin/Owner role) required for GPL2Go API.'
            });
        }
        req.gplUser = authCtx.user;
        req.gplAuth = authCtx;
        next();
    } catch (err) {
        console.error('[GPL2Go Auth Error]:', err);
        return res.status(500).json({ success: false, error: 'Authentication verification failed.' });
    }
}

/**
 * POST /api/gpl2go/auth/login
 * Logs in with main GPLMods account credentials and returns a local GPL2Go CLI Bearer token.
 */
router.post('/api/gpl2go/auth/login', async (req, res) => {
    try {
        const { identifier, email, username, password } = req.body || {};
        const user = await authenticateCredentials(identifier || email || username, password);
        if (!user) {
            return res.status(401).json({ success: false, error: 'Invalid main account email/username or password.' });
        }
        if (!hasDeveloperAccess(user)) {
            return res.status(403).json({
                success: false,
                error: 'GPL Developer Membership is required to use GPL2Go API.'
            });
        }

        const rawToken = generateRandomToken('gpl2go', 30);
        await new OAuthToken({
            tokenType: 'gpl2go_token',
            tokenHash: sha256Hex(rawToken),
            user: user._id,
            clientId: 'gpl2go_local_cli',
            scopes: ['profile', 'membership', 'email', 'mods:write'],
            expiresAt: new Date(Date.now() + 14 * 24 * 60 * 60 * 1000)
        }).save();

        return res.json({
            success: true,
            token_type: 'Bearer',
            access_token: rawToken,
            expires_in: 14 * 86400,
            user: buildPublicUserPayload(user, ['profile', 'membership', 'email'], getRequestBaseUrl(req))
        });
    } catch (err) {
        console.error('[GPL2Go Login Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to sign in to GPL2Go.' });
    }
});

/**
 * GET /api/gpl2go/mods
 * Lists mods created/managed by the authenticated user (or all mods for owner/admin).
 */
router.get('/api/gpl2go/mods', requireGpl2GoAuth, async (req, res) => {
    try {
        const isStaff = ['owner', 'admin'].includes(String(req.gplUser.role || '').toLowerCase());
        const page = Math.max(1, parseInt(req.query.page, 10) || 1);
        const limit = Math.min(50, Math.max(1, parseInt(req.query.limit, 10) || 20));
        const q = String(req.query.q || '').trim();
        const status = String(req.query.status || '').trim();
        const category = String(req.query.category || '').trim();

        const filter = {};
        if (!isStaff || String(req.query.mine || '') === '1') {
            filter.uploader = req.gplUser.username;
        }
        if (status && ['processing', 'pending', 'live', 'rejected', 'draft'].includes(status)) {
            filter.status = status;
        }
        if (category && ['windows', 'android', 'ios-jailed', 'ios-jailbroken', 'wordpress', 'n/a'].includes(category)) {
            filter.category = category;
        }
        if (q) {
            const safeRegex = new RegExp(q.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&'), 'i');
            filter.$or = [{ name: safeRegex }, { slug: safeRegex }, { developer: safeRegex }];
        }

        const [mods, total] = await Promise.all([
            File.find(filter)
                .select('name slug version category platforms uploader developer status downloads views createdAt updatedAt externalDownloadUrl iconKey')
                .sort({ updatedAt: -1 })
                .skip((page - 1) * limit)
                .limit(limit)
                .lean(),
            File.countDocuments(filter)
        ]);

        return res.json({
            success: true,
            page,
            limit,
            total,
            mods
        });
    } catch (err) {
        console.error('[GPL2Go List Mods Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to list mods.' });
    }
});

/**
 * GET /api/gpl2go/mods/:id
 * Retrieves full metadata for a single mod owned by the authenticated user (or admin/owner).
 */
router.get('/api/gpl2go/mods/:id', requireGpl2GoAuth, async (req, res) => {
    try {
        const mod = await File.findById(req.params.id).lean();
        if (!mod) return res.status(404).json({ success: false, error: 'Mod not found.' });

        const isStaff = ['owner', 'admin'].includes(String(req.gplUser.role || '').toLowerCase());
        const isOwner = String(mod.uploader || '').toLowerCase() === String(req.gplUser.username || '').toLowerCase();
        if (!isStaff && !isOwner) {
            return res.status(403).json({ success: false, error: 'You do not have permission to view this mod.' });
        }

        return res.json({ success: true, mod });
    } catch (err) {
        console.error('[GPL2Go View Mod Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to fetch mod details.' });
    }
});

/**
 * POST /api/gpl2go/mods
 * Creates/uploads a new mod entry locally via JSON (draft or pending review; staff can set live).
 */
router.post('/api/gpl2go/mods', requireGpl2GoAuth, async (req, res) => {
    try {
        const b = req.body || {};
        const name = String(b.name || '').trim();
        const version = String(b.version || '').trim();
        const modDescription = String(b.modDescription || b.description || '').trim();
        const modFeatures = String(b.modFeatures || b.features || 'Unlocked via GPL2Go Upload').trim();
        const category = ['windows', 'android', 'ios-jailed', 'ios-jailbroken', 'wordpress', 'n/a'].includes(b.category)
            ? b.category
            : 'android';

        if (!name || !version || !modDescription) {
            return res.status(400).json({
                success: false,
                error: 'Required fields missing: name, version, and modDescription are required.'
            });
        }

        const isStaff = ['owner', 'admin'].includes(String(req.gplUser.role || '').toLowerCase());
        const requestedStatus = ['draft', 'pending', 'live'].includes(b.status) ? b.status : 'pending';
        const finalStatus = (!isStaff && requestedStatus === 'live') ? 'pending' : requestedStatus;

        const baseSlug = slugifyLocal(name) || `mod-${Date.now()}`;
        const existingSlug = await File.findOne({ slug: baseSlug, category }).select('_id').lean();
        const slug = existingSlug ? `${baseSlug}-${Date.now().toString(36).slice(-4)}` : baseSlug;

        const platforms = Array.isArray(b.platforms) && b.platforms.length
            ? b.platforms.map(String)
            : [category.split('-')[0] || 'android'];

        const created = await new File({
            name,
            slug,
            version,
            modDescription,
            modFeatures,
            officialDescription: String(b.officialDescription || '').trim(),
            whatsNew: String(b.whatsNew || '').trim(),
            importantNote: String(b.importantNote || '').trim(),
            category,
            platforms,
            tags: Array.isArray(b.tags) ? b.tags.map(t => String(t).trim()).filter(Boolean) : [],
            developer: String(b.developer || req.gplUser.username || 'N/A').trim(),
            iconKey: String(b.iconKey || '/images/default-app-icon.png').trim(),
            screenshotKeys: Array.isArray(b.screenshotKeys) && b.screenshotKeys.length
                ? b.screenshotKeys.map(String)
                : ['/images/default-app-icon.png'],
            fileKey: b.fileKey ? String(b.fileKey).trim() : '',
            externalDownloadUrl: b.externalDownloadUrl ? String(b.externalDownloadUrl).trim() : 'https://gplmods.webredirect.org/',
            uploader: req.gplUser.username,
            status: finalStatus
        }).save();

        return res.status(201).json({
            success: true,
            message: `Mod created with status "${created.status}".`,
            mod: created
        });
    } catch (err) {
        console.error('[GPL2Go Create Mod Error]:', err);
        return res.status(500).json({ success: false, error: err.message || 'Failed to upload mod via GPL2Go.' });
    }
});

/**
 * PATCH /api/gpl2go/mods/:id
 * Edits editable metadata fields of an owned mod (or any mod for owner/admin).
 */
router.patch('/api/gpl2go/mods/:id', requireGpl2GoAuth, async (req, res) => {
    try {
        const mod = await File.findById(req.params.id);
        if (!mod) return res.status(404).json({ success: false, error: 'Mod not found.' });

        const isStaff = ['owner', 'admin'].includes(String(req.gplUser.role || '').toLowerCase());
        const isOwner = String(mod.uploader || '').toLowerCase() === String(req.gplUser.username || '').toLowerCase();
        if (!isStaff && !isOwner) {
            return res.status(403).json({ success: false, error: 'Permission denied: you can only edit your own mods.' });
        }

        const editableFields = [
            'name', 'version', 'modDescription', 'modFeatures', 'officialDescription',
            'whatsNew', 'importantNote', 'externalDownloadUrl', 'developer', 'iconKey',
            'screenshotKeys', 'tags', 'platforms', 'minOsVersion'
        ];

        const b = req.body || {};
        editableFields.forEach(field => {
            if (b[field] !== undefined) {
                mod[field] = b[field];
            }
        });

        if (b.status !== undefined && ['draft', 'pending', 'live'].includes(b.status)) {
            if (isStaff || b.status !== 'live') {
                mod.status = b.status;
            }
        }

        await mod.save();
        return res.json({ success: true, message: 'Mod updated successfully.', mod });
    } catch (err) {
        console.error('[GPL2Go Edit Mod Error]:', err);
        return res.status(500).json({ success: false, error: err.message || 'Failed to update mod.' });
    }
});

/**
 * DELETE /api/gpl2go/mods/:id
 * Deletes an owned mod (or any mod for owner/admin).
 */
router.delete('/api/gpl2go/mods/:id', requireGpl2GoAuth, async (req, res) => {
    try {
        const mod = await File.findById(req.params.id);
        if (!mod) return res.status(404).json({ success: false, error: 'Mod not found.' });

        const isStaff = ['owner', 'admin'].includes(String(req.gplUser.role || '').toLowerCase());
        const isOwner = String(mod.uploader || '').toLowerCase() === String(req.gplUser.username || '').toLowerCase();
        if (!isStaff && !isOwner) {
            return res.status(403).json({ success: false, error: 'Permission denied: you can only delete your own mods.' });
        }

        await File.deleteOne({ _id: mod._id });
        return res.json({ success: true, deletedId: String(mod._id), name: mod.name });
    } catch (err) {
        console.error('[GPL2Go Delete Mod Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to delete mod.' });
    }
});

/**
 * GET /api/gpl2go/env-secrets
 * Strictly authenticated main-account endpoint for GPL2Go CLI / local integration:
 * - If authenticated user role === 'owner': returns owner infrastructure DB & cloud env variables
 *   when `?scope=infrastructure` or default.
 * - For 'developer' / 'admin' tier users: NEVER leaks root DB/cloud credentials; returns ONLY their
 *   own scoped API workspace config, storage namespace, and owned Developer App summaries.
 */
router.get('/api/gpl2go/env-secrets', requireGpl2GoAuth, async (req, res) => {
    try {
        const role = String(req.gplUser.role || '').toLowerCase();
        const isSiteOwner = role === 'owner';
        const baseUrl = getRequestBaseUrl(req);

        const apps = await ApiClientApp.find({ owner: req.gplUser._id })
            .select('name clientId apiKeyPrefix redirectUris isActive createdAt')
            .lean();

        const scopedConfig = {
            apiBaseUrl: baseUrl,
            oauthAuthorizeUrl: `${baseUrl}/oauth/authorize`,
            oauthTokenUrl: `${baseUrl}/oauth/token`,
            searchApiUrl: `${baseUrl}/api/search/v1`,
            gpl2goApiUrl: `${baseUrl}/api/gpl2go`,
            scopedStorageNamespace: `gpl2go/users/${String(req.gplUser._id)}`,
            accountTier: isSiteOwner ? 'owner' : (req.gplUser.membership || role),
            registeredApps: apps
        };

        if (req.query.scope === 'infrastructure' && !isSiteOwner) {
            return res.status(403).json({
                success: false,
                error: 'Forbidden: global database and root cloud infrastructure secrets are restricted strictly to the site Owner account.'
            });
        }

        if (isSiteOwner) {
            scopedConfig.infrastructureEnv = {
                BASE_URL: baseUrl,
                MONGO_URI: process.env.MONGO_URI || '',
                B2_ENDPOINT: process.env.B2_ENDPOINT || '',
                B2_REGION: process.env.B2_REGION || '',
                B2_BUCKET_NAME: process.env.B2_BUCKET_NAME || process.env.B2_BUCKET || '',
                B2_KEY_ID: process.env.B2_APPLICATION_KEY_ID || process.env.B2_KEY_ID || '',
                B2_APP_KEY: process.env.B2_APPLICATION_KEY || '',
                CLOUDFLARE_ZONE_ID: process.env.CLOUDFLARE_ZONE_ID || '',
                BITLY_ACCESS_TOKEN_CONFIGURED: Boolean(process.env.BITLY_ACCESS_TOKEN)
            };
        }

        return res.json({
            success: true,
            accessScope: isSiteOwner ? 'owner-infrastructure-and-scoped' : 'developer-scoped',
            config: scopedConfig
        });
    } catch (err) {
        console.error('[GPL2Go Env Secrets Error]:', err);
        return res.status(500).json({ success: false, error: 'Failed to retrieve environment configuration.' });
    }
});

/**
 * GET /api/gpl2go/package
 * Generates and downloads a self-contained local Node.js CLI client (`gpl2go-cli.mjs`)
 * so users can run GPL2Go commands locally from their computer.
 */
router.get('/api/gpl2go/package', (req, res) => {
    const baseUrl = getRequestBaseUrl(req);
    const cliSource = `#!/usr/bin/env node
/**
 * GPL2Go Local Mod Management CLI (Generated by GPLMods)
 * Zero external dependencies — requires Node.js 18+
 *
 * Usage:
 *   node gpl2go-cli.mjs login <emailOrUsername> <password>
 *   node gpl2go-cli.mjs list
 *   node gpl2go-cli.mjs view <modId>
 *   node gpl2go-cli.mjs upload <jsonFileOrName>
 *   node gpl2go-cli.mjs edit <modId> <field=value...>
 *   node gpl2go-cli.mjs delete <modId>
 *   node gpl2go-cli.mjs env
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const BASE_URL = process.env.GPL2GO_URL || ${JSON.stringify(baseUrl)};
const TOKEN_FILE = path.join(os.homedir(), '.gpl2go-session.json');

function loadToken() {
  try {
    return JSON.parse(fs.readFileSync(TOKEN_FILE, 'utf8')).access_token || '';
  } catch {
    return '';
  }
}

async function api(method, endpoint, body) {
  const token = loadToken();
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = 'Bearer ' + token;
  const res = await fetch(BASE_URL + endpoint, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    console.error('Error (' + res.status + '):', data.error || res.statusText);
    process.exit(1);
  }
  return data;
}

const [, , cmd, arg1, ...rest] = process.argv;

if (cmd === 'login') {
  if (!arg1 || !rest[0]) {
    console.error('Usage: node gpl2go-cli.mjs login <emailOrUsername> <password>');
    process.exit(1);
  }
  const out = await api('POST', '/api/gpl2go/auth/login', { identifier: arg1, password: rest[0] });
  fs.writeFileSync(TOKEN_FILE, JSON.stringify({ access_token: out.access_token, user: out.user }, null, 2));
  console.log('Logged in as', out.user.username, '(' + out.user.membership.tier + '). Session saved to', TOKEN_FILE);
} else if (cmd === 'list') {
  console.log(JSON.stringify(await api('GET', '/api/gpl2go/mods?limit=25'), null, 2));
} else if (cmd === 'view' && arg1) {
  console.log(JSON.stringify(await api('GET', '/api/gpl2go/mods/' + encodeURIComponent(arg1)), null, 2));
} else if (cmd === 'upload' && arg1) {
  const payload = fs.existsSync(arg1)
    ? JSON.parse(fs.readFileSync(arg1, 'utf8'))
    : { name: arg1, version: rest[0] || '1.0.0', modDescription: rest[1] || 'Uploaded via GPL2Go CLI', category: rest[2] || 'android' };
  console.log(JSON.stringify(await api('POST', '/api/gpl2go/mods', payload), null, 2));
} else if (cmd === 'edit' && arg1) {
  const patch = {};
  for (const pair of rest) {
    const idx = pair.indexOf('=');
    if (idx > 0) patch[pair.slice(0, idx)] = pair.slice(idx + 1);
  }
  console.log(JSON.stringify(await api('PATCH', '/api/gpl2go/mods/' + encodeURIComponent(arg1), patch), null, 2));
} else if (cmd === 'delete' && arg1) {
  console.log(JSON.stringify(await api('DELETE', '/api/gpl2go/mods/' + encodeURIComponent(arg1)), null, 2));
} else if (cmd === 'env') {
  console.log(JSON.stringify(await api('GET', '/api/gpl2go/env-secrets'), null, 2));
} else {
  console.log('GPL2Go Local CLI — Commands: login, list, view, upload, edit, delete, env');
}
`;
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="gpl2go-cli.mjs"');
    res.send(cliSource);
});

module.exports = router;
