// config/admin.js
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const axios = require('axios');
const { S3Client, DeleteObjectCommand } = require('@aws-sdk/client-s3');
const { componentLoader, Components } = require('../components/loader');

// Import all models (via categorized barrel / root entry points)
const User = require('../models/user');
const File = require('../models/file');
const Review = require('../models/review');
const Report = require('../models/report');
const Dmca = require('../models/dmca');
const Announcement = require('../models/announcement');
const UnbanRequest = require('../models/unbanRequest');
const Request = require('../models/request');
const DistributorApplication = require('../models/distributorApplication');
const UserNotification = require('../models/userNotification');
const SupportTicket = require('../models/supportTicket');
const AutomatedCampaign = require('../models/automatedCampaign');
const SiteState = require('../models/siteState'); 
const Subscriber = require('../models/subscriber');
const NewsletterCampaign = require('../models/newsletterCampaign');
const DocCategory = require('../models/docCategory');
const DocPage = require('../models/docPage');
const License = require('../models/content/license');
const Issue = require('../models/issue');
const Reply = require('../models/reply');
const PointHistory = require('../models/pointHistory');
const ApiLimit = require('../models/system/apiLimit');
const TranslationCache = require('../models/translationCache');
const IosDns = require('../models/iosDns');
const IosCert = require('../models/iosCert');
const VpnCache = require('../models/vpnCache');
const SourceCode = require('../models/sourceCode');
const StaticPage = require('../models/staticPage');
const AIKnowledge = require('../models/aiKnowledge');
const SiteEvent = require('../models/siteEvent');
const SiteReview = require('../models/siteReview');
const MailboxMessage = require('../models/mailboxMessage');
const EmailLog = require('../models/emailLog');
const ModTemplate = require('../models/modTemplate');
const Club = require('../models/community/club');
const ClubChannel = require('../models/community/clubChannel');
const ClubRole = require('../models/community/clubRole');
const ClubMember = require('../models/community/clubMember');
const ClubMessage = require('../models/community/clubMessage');
const ClubJoinRequest = require('../models/community/clubJoinRequest');

function extractVTId(input) {
    if (!input) return "";
    let cleanInput = input.trim();
    if (cleanInput.startsWith('http://') || cleanInput.startsWith('https://')) {
        try {
            const urlObj = new URL(cleanInput);
            const pathParts = urlObj.pathname.split('/').filter(p => p !== '');
            const fileIndex = pathParts.indexOf('file');
            const analysisIndex = pathParts.indexOf('file-analysis');
            if (fileIndex !== -1 && pathParts.length > fileIndex + 1) return pathParts[fileIndex + 1];
            else if (analysisIndex !== -1 && pathParts.length > analysisIndex + 1) return pathParts[analysisIndex + 1];
            const hashMatch = cleanInput.match(/[a-fA-F0-9]{64}/);
            if (hashMatch) return hashMatch[0];
        } catch (e) { console.error("Invalid VT URL:", e); }
    }
    return cleanInput;
}

const s3ClientAdmin = new S3Client({
    endpoint: `https://${process.env.B2_ENDPOINT}`,
    region: process.env.B2_REGION,
    credentials: {
        accessKeyId: process.env.B2_ACCESS_KEY_ID,
        secretAccessKey: process.env.B2_SECRET_ACCESS_KEY,
    }
});

const purgeCloudflareDnsCache = async () => {
    const workerUrl = process.env.CF_DNS_WORKER_URL || 'https://ios-api-cach.gplmodsofficial.workers.dev';
    const purgeSecret = process.env.CF_PURGE_SECRET || 'gplmods-dns-secret';
    try {
        // Attempt POST /purge with key
        await axios.post(`${workerUrl}/purge?key=${encodeURIComponent(purgeSecret)}`, {}, { timeout: 8000 });
        console.log("✅ Cloudflare iOS DNS Worker cache purged successfully via POST /purge.");
        return { success: true };
    } catch (err1) {
        // Fallback to GET ?purge=1
        try {
            await axios.get(`${workerUrl}?purge=1&key=${encodeURIComponent(purgeSecret)}`, { timeout: 8000 });
            console.log("✅ Cloudflare iOS DNS Worker cache purged via GET fallback.");
            return { success: true };
        } catch (err2) {
            console.warn("⚠️ Cloudflare DNS cache purge notice:", err2.message);
            return { success: false, error: err2.message };
        }
    }
};
const triggerCloudflareRebuild = purgeCloudflareDnsCache;

const deleteFromB2Admin = async (fileKey) => {
    if (!fileKey || fileKey === 'external-link') return;
    try {
        await s3ClientAdmin.send(new DeleteObjectCommand({ Bucket: process.env.B2_BUCKET_NAME, Key: fileKey }));
        console.log(`AdminJS deleted ${fileKey} from B2.`);
        
        const { deleteFromFTP } = require('../utils/ftpSync');
        deleteFromFTP(fileKey).catch(e => console.error("Admin FTP delete failed", e));
        
    } catch (error) {
        console.error(`AdminJS failed to delete ${fileKey}:`, error.message);
    }
};

async function createAdminRouter() {
    // Ensure AdminJS skips bundling user components on restart if .adminjs/bundle.js cache already exists
    const bundlePath = path.join(process.cwd(), '.adminjs', 'bundle.js');
    if (fs.existsSync(bundlePath)) {
        process.env.ADMIN_JS_SKIP_BUNDLE = 'true';
    }

    const AdminJSModule = await import('adminjs');
    const AdminJS = AdminJSModule.default || AdminJSModule;
    const ValidationError = AdminJS.ValidationError || AdminJSModule.ValidationError;
    
    const AdminJSExpress = await import('@adminjs/express');
    const AdminJSMongoose = await import('@adminjs/mongoose');
    const { dark, light } = await import('@adminjs/themes');

    function safeConvertFilter(filter, resource) {
        if (!filter) return {};
        const memo = {};
        let entries = [];
        if (filter.filters && typeof filter.filters === 'object') {
            entries = Object.values(filter.filters);
        } else if (typeof filter === 'object') {
            entries = Object.entries(filter).map(([pathKey, val]) => ({
                path: pathKey,
                property: resource && typeof resource.property === 'function' ? resource.property(pathKey) : null,
                value: val
            }));
        }

        const modelSchema = resource && resource.MongooseModel ? resource.MongooseModel.schema : null;

        for (const item of entries) {
            if (!item) continue;
            const rawPath = item.path || (item.property && (typeof item.property.name === 'function' ? item.property.name() : (item.property.path || item.property.name)));
            const prop = item.property || (rawPath && resource && typeof resource.property === 'function' ? resource.property(rawPath) : null);
            const value = item.value;

            if (!rawPath || value === undefined || value === null || value === '') continue;

            const propName = prop
                ? (typeof prop.name === 'function' ? prop.name() : (prop.path || prop.name || rawPath))
                : rawPath;
            const schemaPath = modelSchema ? modelSchema.path(propName) : null;
            let propType = prop
                ? (typeof prop.type === 'function' ? prop.type() : (prop.type || 'string'))
                : 'string';
            if (!prop && schemaPath) {
                const inst = String(schemaPath.instance || '').toLowerCase();
                if (inst === 'boolean') propType = 'boolean';
                else if (inst === 'number' || inst === 'decimal128') propType = 'number';
                else if (inst === 'date') propType = 'datetime';
                else if (inst === 'objectid') propType = schemaPath.options && schemaPath.options.ref ? 'reference' : 'id';
            }

            const avail = prop && typeof prop.availableValues === 'function' ? prop.availableValues() : null;
            const decoratedOpts = resource && resource._decorated && resource._decorated.options && resource._decorated.options.properties
                ? resource._decorated.options.properties[propName]
                : null;
            const hasEnumValues = Boolean(
                (Array.isArray(avail) && avail.length > 0) ||
                (schemaPath && Array.isArray(schemaPath.enumValues) && schemaPath.enumValues.length > 0) ||
                (decoratedOpts && Array.isArray(decoratedOpts.availableValues) && decoratedOpts.availableValues.length > 0)
            );

            if (propType === 'boolean') {
                if (value === true || value === 'true' || value === '1') {
                    memo[propName] = true;
                } else if (value === false || value === 'false' || value === '0') {
                    // Match false, null, and non-existent fields reliably
                    memo[propName] = { $ne: true };
                }
            } else if (propType === 'reference' || propType === 'id' || propName === 'masterFile' || propName === '_id') {
                const candidate = (typeof value === 'object' && value)
                    ? (value._id || value.value || value.id || '')
                    : String(value);
                if (typeof candidate === 'string' && mongoose.Types.ObjectId.isValid(candidate.trim())) {
                    memo[propName] = new mongoose.Types.ObjectId(candidate.trim());
                }
            } else if (propType === 'date' || propType === 'datetime') {
                if (value && (value.from || value.to)) {
                    const dateQuery = {};
                    if (value.from) {
                        const dFrom = new Date(value.from);
                        if (!isNaN(dFrom.getTime())) dateQuery.$gte = dFrom;
                    }
                    if (value.to) {
                        const toStr = String(value.to).trim();
                        const dTo = /^\d{4}-\d{2}-\d{2}$/.test(toStr)
                            ? new Date(toStr + 'T23:59:59.999Z')
                            : new Date(toStr);
                        if (!isNaN(dTo.getTime())) dateQuery.$lte = dTo;
                    }
                    if (Object.keys(dateQuery).length > 0) memo[propName] = dateQuery;
                }
            } else if (propType === 'number' || propType === 'float') {
                const num = Number(value);
                if (!isNaN(num)) memo[propName] = num;
            } else if (propType === 'string' || propType === 'textarea' || propType === 'richtext') {
                if (typeof value === 'string') {
                    const trimmed = value.trim();
                    if (trimmed) {
                        const escaped = trimmed.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&');
                        memo[propName] = hasEnumValues
                            ? { $regex: `^${escaped}$`, $options: 'i' }
                            : { $regex: escaped, $options: 'i' };
                    }
                } else {
                    memo[propName] = value;
                }
            } else {
                memo[propName] = value;
            }
        }
        return memo;
    }

    // Patch AdminJSMongoose.Resource find and count with robust safeConvertFilter
    AdminJSMongoose.Resource.prototype.find = async function(filters = {}, { limit = 20, offset = 0, sort = {} } = {}, context) {
        const queryFilter = safeConvertFilter(filters, this);
        const { direction, sortBy } = sort || {};
        const hasCreatedAt = Boolean(this.MongooseModel && this.MongooseModel.schema && this.MongooseModel.schema.path('createdAt'));
        const sortingParam = sortBy
            ? { [sortBy]: direction || 'asc' }
            : (hasCreatedAt ? { createdAt: -1 } : { _id: -1 });
        const mongooseObjects = await this.MongooseModel
            .find(queryFilter, {}, {
                skip: offset,
                limit,
                sort: sortingParam,
            });
        const BaseRecord = AdminJS.BaseRecord || AdminJSModule.BaseRecord;
        return mongooseObjects.map((mongooseObject) => new BaseRecord(AdminJSMongoose.Resource.stringifyId(mongooseObject), this));
    };

    AdminJSMongoose.Resource.prototype.count = async function(filters = null, context) {
        const queryFilter = safeConvertFilter(filters, this);
        if (Object.keys(queryFilter).length > 0) {
            return this.MongooseModel.countDocuments(queryFilter);
        }
        return this.MongooseModel.estimatedDocumentCount();
    };

    AdminJS.registerAdapter({
        Database: AdminJSMongoose.Database,
        Resource: AdminJSMongoose.Resource,
    });

    const gplModsTheme = {
        ...dark,
        id: 'dark', 
        name: 'GPL Mods Premium',
        overrides: {
            ...dark.overrides, 
            typography: {
                ...dark.overrides?.typography,
                fontFamilies: {
                    primary: "'Poppins', sans-serif"
                }
            },
            colors: {
                ...dark.overrides?.colors, 
                primary100: '#FFD700', primary80: '#e5c200', primary60: '#ccad00', primary40: '#b29700', primary20: '#332b00',  
                bg: '#0a0a0a', container: '#1a1a1a', white: '#1a1a1a', text: '#ffffff', grey100: '#ffffff',    
                grey80: '#c0c0c0', grey60: '#a0a0a0', grey40: '#444444', grey20: '#2a2a2a', border: '#333333',     
                highlight: '#12151c', highlightHover: '#1a1e28',
                errorLight: '#ffadad', error: '#e53935', errorDark: '#b71c1c', successLight: '#b0ffb0', success: '#43a047',    
                successDark: '#1b5e20', infoLight: '#90caf9', info: '#2196F3', infoDark: '#0d47a1',
            }
        }
    };

    const isProduction = true; 

    // --- Structured AdminJS Navigation Groups ---
    const usersNav = { name: 'Users & Access', icon: 'Users' };
    const modsNav = { name: 'Mods & Repositories', icon: 'Package' };
    const clubsNav = { name: 'Clubs & Communities', icon: 'Compass' };
    const communityNav = { name: 'Community & Forum', icon: 'MessageSquare' };
    const docsNav = { name: 'Documentation & Content', icon: 'BookOpen' };
    const moderationNav = { name: 'Publishers & Moderation', icon: 'Shield' };
    const systemNav = { name: 'System & Analytics', icon: 'Settings' };

    const adminJsOptions = {
        rootPath: '/admin',
        componentLoader: componentLoader, 
        
        branding: {
            companyName: 'GPL Mods',
            logo: '/images/logo.png',
            withMadeWithLove: false,
        },
        defaultTheme: 'dark', 
        availableThemes: [gplModsTheme, light], 
        
        env: { NODE_ENV: isProduction ? 'production' : 'development' },
        assets: {
            styles: [
                'https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700;800&display=swap',
                '/css/admin-custom.css'
            ],
            scripts: [
                '/js/image-fallback.js',
                '/js/admin-badges.js'
            ],
        },
        dashboard: { 
            component: Components.Dashboard,
            handler: async (request, response, context) => {
                const startOfMonth = new Date();
                startOfMonth.setDate(1);
                startOfMonth.setHours(0, 0, 0, 0);

                const totalUsers = await User.countDocuments();
                const newUsersThisMonth = await User.countDocuments({ createdAt: { $gte: startOfMonth } });
                const totalBotAccounts = await User.countDocuments({ $or: [{ role: 'bot' }, { isBot: true }, { isToolAccount: true }] });
                const botRoleAccounts = await User.countDocuments({ role: 'bot' });
                const toolAccounts = await User.countDocuments({ $or: [{ isToolAccount: true }, { botCategory: 'tool' }] });
                const serviceAutomationAccounts = await User.countDocuments({
                    $or: [
                        { role: 'bot' },
                        { isBot: true },
                        { isToolAccount: true }
                    ]
                });
                const recentBotAccounts = await User.find({
                    $or: [{ role: 'bot' }, { isBot: true }, { isToolAccount: true }]
                })
                    .sort({ createdAt: -1 })
                    .limit(6)
                    .select('username role isBot isToolAccount botCategory createdAt')
                    .lean();

                const totalMods = await File.countDocuments();
                const newModsThisMonth = await File.countDocuments({ createdAt: { $gte: startOfMonth } });

                const downloadAgg = await File.aggregate([{ $group: { _id: null, total: { $sum: "$downloads" } } }]);
                const totalDownloads = downloadAgg.length > 0 ? downloadAgg[0].total : 0;

                const viewsAgg = await File.aggregate([{ $group: { _id: null, total: { $sum: "$views" } } }]);
                const totalViews = viewsAgg.length > 0 ? viewsAgg[0].total : 0;

                // Action-required counts
                const pendingReports = await Report.countDocuments({ status: 'pending' });
                const pendingApprovals = await File.countDocuments({ status: 'pending' });
                const openTickets = await SupportTicket.countDocuments({ status: 'open' });

                const platformAgg = await File.aggregate([
                    { $group: { _id: "$category", value: { $sum: 1 } } }
                ]);
                const modsByPlatform = platformAgg.map(p => ({
                    name: p._id ? p._id.toUpperCase() : 'UNKNOWN',
                    value: p.value
                }));

                const sevenDaysAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
                const recentUploadsAgg = await File.aggregate([
                    { $match: { createdAt: { $gte: sevenDaysAgo } } },
                    { $group: { 
                        _id: { $dateToString: { format: "%m/%d", date: "$createdAt" } }, 
                        uploads: { $sum: 1 } 
                    }},
                    { $sort: { _id: 1 } }
                ]);
                const uploadChartData = recentUploadsAgg.map(item => ({
                    name: item._id, 
                    Uploads: item.uploads
                }));

                // 30-day user growth for line chart
                const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
                const userGrowthAgg = await User.aggregate([
                    { $match: { createdAt: { $gte: thirtyDaysAgo } } },
                    { $group: {
                        _id: { $dateToString: { format: "%m/%d", date: "$createdAt" } },
                        count: { $sum: 1 }
                    }},
                    { $sort: { _id: 1 } }
                ]);
                const userGrowthData = userGrowthAgg.map(item => ({
                    date: item._id,
                    users: item.count
                }));

                // Recent activity
                const recentUsers = await User.find({})
                    .sort({ createdAt: -1 })
                    .limit(5)
                    .select('username createdAt role')
                    .lean();
                const recentMods = await File.find({})
                    .sort({ createdAt: -1 })
                    .limit(5)
                    .select('name category status createdAt')
                    .lean();

                return {
                    stats: {
                        totalUsers,
                        newUsersThisMonth,
                        totalBotAccounts,
                        botRoleAccounts,
                        toolAccounts,
                        serviceAutomationAccounts,
                        totalMods,
                        newModsThisMonth,
                        totalDownloads,
                        totalViews
                    },
                    automationAccounts: recentBotAccounts.map(b => ({
                        username: b.username,
                        role: b.role,
                        isBot: Boolean(b.isBot),
                        isToolAccount: Boolean(b.isToolAccount),
                        botCategory: b.botCategory || (b.role === 'bot' ? 'automation' : 'tool'),
                        date: b.createdAt
                    })),
                    actionRequired: { pendingReports, pendingApprovals, openTickets },
                    modsByPlatform,
                    uploadChartData,
                    userGrowthData,
                    recentUsers: recentUsers.map(u => ({ username: u.username, date: u.createdAt, role: u.role })),
                    recentMods: recentMods.map(m => ({ name: m.name, category: m.category, status: m.status, date: m.createdAt }))
                };
            }
        },
        
        branding: {
            companyName: 'GPL Mods',
            logo: '/images/logo.png', 
            softwareBrothers: false,
            withMadeWithLove: false, 
        },

        resources: [
            // ---------------------------------
            // USERS & ACCESS
            // ---------------------------------
            {
                resource: User,
                options: {
                    navigation: usersNav,
                    titleProperty: 'username',
                    listProperties: ['profileImageKey', '_id', 'username', 'cardId', 'dateOfBirth', 'forumPoints', 'email', 'role', 'isBot', 'isToolAccount', 'botCategory', 'membership', 'isVerifiedAccount', 'isBanned', 'lastSeen'],
                    filterProperties: ['username', 'email', 'role', 'isBot', 'isToolAccount', 'botCategory', 'membership', 'isVerifiedAccount', 'isBanned', 'cardId'],
                    showProperties: ['_id', 'username', 'email', 'cardId', 'showCardVerifiedBadge', 'cardVerifiedBadgeOrder', 'role', 'isBot', 'isToolAccount', 'botCategory', 'membership', 'membershipExpiresAt', 'subscriptionId', 'membershipPlan', 'isVerified', 'isBanned', 'banReason', 'createdAt', 'lastSeen', 'bio', 'isVerifiedAccount', 'verifiedBadgeText', 'profileLottieBadges', 'country', 'socialLinks.telegram', 'socialLinks.discord', 'socialLinks.website', 'socialLinks.youtube', 'socialLinks.github', 'socialLinks.twitter', 'socialLinks.linkedin', 'socialLinks.reddit', 'socialLinks.instagram', 'socialLinks.facebook', 'socialLinks.threads', 'socialLinks.gravatar', 'socialLinks.whatsapp'],
                    editProperties: ['username', 'dateOfBirth', 'forumPoints', 'email', 'role', 'isBot', 'isToolAccount', 'botCategory', 'showCardVerifiedBadge', 'cardVerifiedBadgeOrder', 'membership', 'membershipExpiresAt', 'subscriptionId', 'membershipPlan', 'isVerified', 'isBanned', 'banReason', 'bio', 'isVerifiedAccount', 'verifiedBadgeText', 'profileLottieBadges', 'country', 'newPassword', 'socialLinks.telegram', 'socialLinks.discord', 'socialLinks.website', 'socialLinks.youtube', 'socialLinks.github', 'socialLinks.twitter', 'socialLinks.linkedin', 'socialLinks.reddit', 'socialLinks.instagram', 'socialLinks.facebook', 'socialLinks.threads', 'socialLinks.gravatar', 'socialLinks.whatsapp'],
                    properties: {
                        password: { isVisible: false },
                        newPassword: { type: 'password', label: 'New Password (leave blank to keep unchanged)' },
                        bio: { type: 'textarea', description: 'User profile biography' },
                        showCardVerifiedBadge: {
                            type: 'boolean',
                            label: 'Show Card Verified Badge',
                            description: 'Toggle on/off the Card Verified badge on the public user profile'
                        },
                        cardVerifiedBadgeOrder: {
                            type: 'number',
                            label: 'Card Verified Badge Order',
                            description: 'Display order priority of the Card Verified badge (e.g. 1 = first)'
                        },
                        profileLottieBadges: { 
                            description: 'Custom profile Lottie badges (max 3, default is 0). Set animation, title, description, accent color, and order.' 
                        },
                        'profileLottieBadges.animation': {
                            availableValues: [
                                { value: 'card.json', label: 'card.json (Card Animation)' },
                                { value: 'verified.json', label: 'verified.json (Verified Animation)' },
                                { value: 'custom', label: 'Custom (Type name below)' }
                            ],
                            description: 'Select one of the 2 default major Lottie animations or select Custom to type a custom JSON name below'
                        },
                        'profileLottieBadges.customAnimation': {
                            type: 'string',
                            label: 'Custom Lottie Animation JSON / URL',
                            description: 'Type the custom animation filename (e.g. crown.json, shield.json) or full URL if Custom is selected above'
                        },
                        'profileLottieBadges.title': {
                            description: 'Badge display title (e.g. Verified Partner, Code Reviewer, Security Tester)'
                        },
                        'profileLottieBadges.description': {
                            description: 'Hover tooltip explanation of this badge achievement'
                        },
                        'profileLottieBadges.color': {
                            description: 'Accent hex color (e.g. #FFD700 for Gold, #00e676 for Green, #00b0ff for Blue, #f44336 for Red, #ba68c8 for Purple)'
                        },
                        'profileLottieBadges.order': {
                            type: 'number',
                            label: 'Badge Order Priority',
                            description: 'Display order priority relative to other badges (e.g. 2, 3)'
                        },
                        banReason: { type: 'textarea', description: 'Reason for banning the user' },
                        cardId: { isVisible: { edit: false, filter: true, list: true, show: true } },
                        role: {
                            availableValues: [
                                { value: 'member', label: 'Member' },
                                { value: 'distributor', label: 'Distributor' },
                                { value: 'support', label: 'Support' },
                                { value: 'bot', label: 'Bot' },
                                { value: 'admin', label: 'Admin' },
                                { value: 'owner', label: 'Owner' }
                            ],
                            isVisible: {
                                list: true,
                                show: true,
                                filter: true,
                                edit: (context) => context?.currentAdmin?.role === 'owner' || context?.currentAdmin?.role === 'admin',
                                new: (context) => context?.currentAdmin?.role === 'owner' || context?.currentAdmin?.role === 'admin'
                            },
                            description: 'Security: Owner/Admin can assign roles (Bot role highlights automated service/tool accounts).'
                        },
                        isBot: {
                            type: 'boolean',
                            label: 'Automated Bot Account',
                            description: 'Marks account as an automated bot or service worker.'
                        },
                        isToolAccount: {
                            type: 'boolean',
                            label: 'Tool / Service Account',
                            description: 'Marks account as created for automated tools/services.'
                        },
                        botCategory: {
                            availableValues: [
                                { value: 'none', label: 'None / Unset' },
                                { value: 'automation', label: 'Task Automation' },
                                { value: 'tool', label: 'Utility / Tool Service' },
                                { value: 'crawler', label: 'Search / Link Crawler' },
                                { value: 'ai', label: 'AI Assistant' },
                                { value: 'moderation', label: 'Moderation Bot' },
                                { value: 'sync', label: 'Repo / CDN Sync' }
                            ],
                            description: 'Optional classification for bot & tool automation accounts.'
                        },
                        membership: {
                            availableValues: [
                                { value: 'free', label: 'Free Member' },
                                { value: 'developer', label: 'GPL Developer (API Tier)' },
                                { value: 'GPLDeveloper', label: 'GPLDeveloper (Legacy Alias)' },
                                { value: 'GPLLite', label: 'GPLLite' },
                                { value: 'GPLPlus', label: 'GPLPlus' },
                                { value: 'lite', label: 'Lite (Legacy)' },
                                { value: 'plus', label: 'Plus (Legacy)' },
                                { value: 'premium', label: 'Premium (General)' }
                            ],
                            isVisible: {
                                list: true,
                                show: true,
                                filter: true,
                                edit: (context) => context?.currentAdmin?.role === 'owner',
                                new: (context) => context?.currentAdmin?.role === 'owner'
                            },
                            description: 'Security: Only the Owner can modify user membership or subscription status.'
                        },
                        membershipExpiresAt: {
                            isVisible: {
                                list: true,
                                show: true,
                                filter: true,
                                edit: (context) => context?.currentAdmin?.role === 'owner',
                                new: (context) => context?.currentAdmin?.role === 'owner'
                            }
                        },
                        subscriptionId: {
                            isVisible: {
                                list: true,
                                show: true,
                                filter: true,
                                edit: (context) => context?.currentAdmin?.role === 'owner',
                                new: (context) => context?.currentAdmin?.role === 'owner'
                            }
                        },
                        membershipPlan: {
                            isVisible: {
                                list: true,
                                show: true,
                                filter: true,
                                edit: (context) => context?.currentAdmin?.role === 'owner',
                                new: (context) => context?.currentAdmin?.role === 'owner'
                            }
                        },
                        'socialLinks.telegram': { label: 'Telegram', description: 'e.g., https://t.me/yourname' },
                        'socialLinks.discord': { label: 'Discord', description: 'e.g., https://discord.gg/...' },
                        'socialLinks.website': { label: 'Website', description: 'e.g., https://yourwebsite.com' },
                        'socialLinks.youtube': { label: 'YouTube', description: 'e.g., https://youtube.com/@yourchannel' },
                        'socialLinks.github': { label: 'GitHub', description: 'e.g., https://github.com/yourusername' },
                        'socialLinks.twitter': { label: 'X / Twitter', description: 'e.g., https://x.com/yourhandle' },
                        'socialLinks.linkedin': { label: 'LinkedIn', description: 'e.g., https://linkedin.com/in/yourprofile' },
                        'socialLinks.reddit': { label: 'Reddit', description: 'e.g., https://reddit.com/user/yourhandle' },
                        'socialLinks.instagram': { label: 'Instagram', description: 'e.g., https://instagram.com/yourhandle' },
                        'socialLinks.facebook': { label: 'Facebook', description: 'e.g., https://facebook.com/yourprofile' },
                        'socialLinks.threads': { label: 'Threads', description: 'e.g., https://threads.net/@yourhandle' },
                        'socialLinks.gravatar': { label: 'Gravatar', description: 'e.g., https://gravatar.com/yourprofile' },
                        'socialLinks.whatsapp': { label: 'WhatsApp', description: 'e.g., https://wa.me/1234567890' },
                        profileImageKey: {
                            components: { list: Components.AvatarCell, show: Components.AvatarCell },
                            isVisible: { edit: false, filter: false, list: true, show: true } 
                        }
                    },
                    actions: {
                        new: { 
                            isAccessible: true,
                            before: async (request, context) => {
                                const currentAdmin = context?.currentAdmin;
                                const isOwner = currentAdmin && String(currentAdmin.role).toLowerCase() === 'owner';
                                if (!isOwner) {
                                    if (request.payload.role && request.payload.role !== 'member') {
                                        throw new ValidationError({
                                            role: { message: 'Only the site owner can assign elevated roles to users.' }
                                        });
                                    }
                                    if (request.payload.membership && request.payload.membership !== 'free') {
                                        throw new ValidationError({
                                            membership: { message: 'Only the site owner can configure paid user subscriptions.' }
                                        });
                                    }
                                    request.payload.role = 'member';
                                    request.payload.membership = 'free';
                                    delete request.payload.subscriptionId;
                                    delete request.payload.membershipExpiresAt;
                                    delete request.payload.membershipPlan;
                                }
                                return request;
                            }
                        },
                        edit: { 
                            isAccessible: true,
                            before: async (request, context) => {
                                const { newPassword, ...payload } = request.payload;
                                if (newPassword && newPassword.length > 0) {
                                    payload.password = await bcrypt.hash(newPassword, 10);
                                }
                                if (payload.isBanned === true || payload.isBanned === 'true') {
                                    payload.cardId = null;
                                    payload.cardLoginToken = null;
                                }

                                const currentAdmin = context?.currentAdmin;
                                const isOwner = currentAdmin && String(currentAdmin.role).toLowerCase() === 'owner';

                                if (!isOwner) {
                                    const restrictedFields = ['role', 'membership', 'membershipExpiresAt', 'subscriptionId', 'membershipPlan'];
                                    
                                    // Check if non-owner is attempting to alter restricted fields
                                    if (context.record && context.record.params) {
                                        for (const field of restrictedFields) {
                                            if (payload[field] !== undefined && String(payload[field]) !== String(context.record.params[field] || '')) {
                                                const fieldLabel = field === 'role' ? 'user roles' : 'user subscriptions';
                                                throw new ValidationError({
                                                    [field]: { message: `Only the site owner can change ${fieldLabel}.` }
                                                });
                                            }
                                        }
                                    }

                                    // Strictly strip/restore original values from record
                                    restrictedFields.forEach(field => {
                                        if (context.record && context.record.params && context.record.params[field] !== undefined) {
                                            payload[field] = context.record.params[field];
                                        } else {
                                            delete payload[field];
                                        }
                                    });
                                }

                                request.payload = payload;
                                return request;
                            }
                        },
                        delete: {
                            isAccessible: true,
                            before: async (request, context) => {
                                const userId = context.record?.params?._id;
                                if (userId) {
                                    const userToDelete = await User.findById(userId);
                                    if (userToDelete) {
                                        if (userToDelete.profileImageKey) {
                                            await deleteFromB2Admin(userToDelete.profileImageKey);
                                        }
                                        if (userToDelete.cardAvatarUrl && !userToDelete.cardAvatarUrl.startsWith('http')) {
                                            await deleteFromB2Admin(userToDelete.cardAvatarUrl);
                                        }
                                        if (userToDelete.cardBgUrl && !userToDelete.cardBgUrl.startsWith('http')) {
                                            await deleteFromB2Admin(userToDelete.cardBgUrl);
                                        }
                                    }
                                }
                                return request;
                            }
                        }
                    }
                }
            },
            {
                resource: PointHistory,
                options: {
                    navigation: usersNav,
                    listProperties: ['user', 'amount', 'reason', 'createdAt'],
                    showProperties: ['user', 'amount', 'reason', 'customMessage', 'createdAt'],
                    editProperties: ['user', 'amount', 'reason', 'customMessage'],
                    properties: {
                        customMessage: { type: 'richtext', description: 'Optional message to the user explaining why they got/lost these points.' },
                        amount: { description: 'Use positive numbers to add points (e.g., 50) and negative to deduct (e.g., -10).' }
                    },
                    actions: {
                        new: {
                            after: async (response, request, context) => {
                                if (request.method === 'post' && response.record && !Object.keys(response.record.errors || {}).length) {
                                    const amount = Number(response.record.params.amount);
                                    const userId = response.record.params.user;
                                    await User.findByIdAndUpdate(userId, { $inc: { forumPoints: amount } });
                                }
                                return response;
                            }
                        },
                        edit: { isAccessible: false },
                        delete: { isAccessible: false } 
                    }
                }
            },
            {
                resource: UserNotification,
                options: {
                    navigation: usersNav,
                    listProperties: ['user', 'title', 'type', 'isRead', 'createdAt'],
                    showProperties: ['user', 'title', 'message', 'type', 'isRead', 'createdAt'],
                    editProperties: ['user', 'title', 'message', 'type'], 
                    properties: { message: { type: 'textarea' } }
                }
            },

            // ---------------------------------
            // MODS & REPOSITORIES
            // ---------------------------------
            {
                resource: File,
                options: {
                    navigation: modsNav,
                    titleProperty: 'name',
                    listProperties: ['iconKey', 'name', 'ageRating', 'fileSize', 'version', 'isVariant', 'status', 'showInRepo', 'category'],
                    filterProperties: ['name', 'category', 'status', 'isVariant', 'masterFile', 'developer', 'uploader', 'certification'],
                    editProperties: [
                        'name', 'version', 'ageRating', 'developer', 'uploader', 'modDescription', 'modFeatures', 'officialDescription', 'importantNote',
                        'whatsNew', 'category', 'status', 'rejectionReason', 'certification', 'isLatestVersion', 'iosPackageId',
                        'showInSitemap', 'virusTotalId', 'virusTotalAnalysisId', 'architectures', 'minOsVersion', 
                        'requiresRoot', 'requiresDevMode', 'isTweakConvertible', 'tweakConversionModes', 'isRootHideCompatible', 'requiresDependencies', 'requiresDisableAntivirus',
                        'iconKey', 'screenshotKeys', 'videoUrl',  'manualFileScanUrl', 'manualSiteScanUrl', 'isEditorsChoice', 'editorsChoiceDescription',
                        'fileKey', 'fileSize', 'originalFilename', 'externalDownloadUrl', 'alternativeLinks', 'debArchBuilds', 'customAdLink',
                        'isMultiPart', 'downloadParts', 'installationInstructions', 'directDownloadUrl',
                        'isVariant', 'showInRepo', 'masterFile', 'license'
                    ],
                    showProperties: [
                        'iconKey', 'name', 'version', 'ageRating', 'developer', 'uploader', 'status', 'rejectionReason',
                        'certification', 'category', 'downloads', 'averageRating', 'showInSitemap', 'isEditorsChoice', 'editorsChoiceDescription',
                        'externalDownloadUrl', 'fileKey', 'fileSize', 'originalFilename', 'customAdLink',  'manualFileScanUrl', 'manualSiteScanUrl',
                        'virusTotalId', 'virusTotalAnalysisId', 'screenshotKeys', 'videoUrl', 'createdAt', 'updatedAt', 'architectures', 'minOsVersion',  
                        'requiresRoot', 'requiresDevMode', 'isTweakConvertible', 'tweakConversionModes', 'isRootHideCompatible', 'requiresDependencies', 'requiresDisableAntivirus',
                        'isMultiPart', 'downloadParts', 'installationInstructions', 'alternativeLinks', 'debArchBuilds', 'directDownloadUrl', 'iosPackageId',
                        'isVariant', 'showInRepo', 'masterFile', 'license'
                    ],
                    properties: {
                        status: {
                            availableValues: [
                                { value: 'pending', label: 'Pending Review' },
                                { value: 'live', label: 'Live (Published)' },
                                { value: 'rejected', label: 'Rejected' },
                                { value: 'processing', label: 'Processing' },
                                { value: 'draft', label: 'Draft' }
                            ],
                            isVisible: { list: true, show: true, edit: true, filter: true }
                        },
                        category: {
                            availableValues: [
                                { value: 'windows', label: 'Windows' },
                                { value: 'android', label: 'Android' },
                                { value: 'ios-jailed', label: 'iOS Jailed (IPA)' },
                                { value: 'ios-jailbroken', label: 'iOS Jailbroken (DEB)' },
                                { value: 'wordpress', label: 'WordPress' }
                            ],
                            isVisible: { list: true, show: true, edit: true, filter: true }
                        },
                        certification: {
                            availableValues: [
                                { value: 'none', label: 'None' },
                                { value: 'certified', label: 'Certified' },
                                { value: 'community-tested', label: 'Community Tested' }
                            ],
                            isVisible: { list: true, show: true, edit: true, filter: true }
                        },
                        requiresRoot: { type: 'boolean', label: 'Requires Root', description: 'Android: App requires root access (Magisk, KernelSU, APatch).' },
                        requiresDevMode: { type: 'boolean', label: 'Requires Developer Mode', description: 'Android / Windows: Requires Developer Mode or USB debugging enabled.' },
                        isTweakConvertible: { type: 'boolean', label: 'Tweak is Convertible', description: 'iOS Jailbroken: Tweak is convertible across arm / arm64 / arm64e (Derootifier, RootHidePatcher, Xina).' },
                        tweakConversionModes: { isArray: true, description: 'Convertible target architectures (arm, arm64, arm64e).' },
                        isRootHideCompatible: { type: 'boolean', label: 'RootHide Compatible (arm64e)', description: 'iOS Jailbroken (DEB): Tweak supports RootHide (arm64e) anti-detection environment and conversion.' },
                        debArchBuilds: { isArray: true, description: 'Architecture-specific iOS DEB builds (arm Rootful, arm64 Rootless, arm64e RootHide) with independent files & cloud mirrors.' },
                        requiresDependencies: { type: 'boolean', label: 'Requires Dependencies', description: 'iOS Jailbroken: Tweak requires external dependencies/libraries to be installed first.' },
                        requiresDisableAntivirus: { type: 'boolean', label: 'Requires Disabling Antivirus', description: 'Windows: Requires disabling Windows Defender / Antivirus or adding an exclusion.' },
                        modDescription: { type: 'richtext' },
                        officialDescription: { type: 'richtext' },
                        modFeatures: { type: 'richtext' }, 
                        whatsNew: { type: 'richtext' },
                        importantNote: { type: 'richtext' }, 
                        installationInstructions: { type: 'richtext', description: 'Step-by-step instructions for installing this mod.' },
                        showInRepo: { description: 'Uncheck this to hide this mod from F-Droid, Sileo, AltStore, repo etc.' },
                        iosPackageId: { description: 'Optional: For iOS Jailbroken (DEB) tweaks ONLY.' },
                        isEditorsChoice: { description: 'Check this to feature this mod in the Editor\'s Choice banner.' },
                        editorsChoiceDescription: { type: 'textarea', description: '(Optional) A short, catchy description.' },
                        externalDownloadUrl: { description: 'Paste direct download link from Google Drive, Dropbox, Mega, etc.' },
                        alternativeLinks: { isArray: true, description: 'Add alternative download mirrors.' },
                        virusTotalId: { description: 'Paste the FULL VirusTotal URL (https://...) OR just the SHA-256 Hash.' },
                        fileKey: { description: 'The Backblaze B2 file path' },
                        customAdLink: { description: 'MANUAL OVERRIDE: Paste a direct Linkvertise/Ad link here.' },
                        directDownloadUrl: { description: 'Optional: Paste a true direct link (like Dropbox with ?dl=1).' },
                        license: { description: 'Optional software license for this mod.' },
                        screenshotKeys: { isArray: true, description: 'Paste direct image URLs (https://...).' },
                        rejectionReason: {
                            type: 'textarea',
                            description: 'Provide a reason if rejecting this mod.',
                            isVisible: { edit: (record) => record.params.status === 'rejected', list: false, filter: false, show: true }
                        },
                        iconKey: { 
                            description: 'Paste a direct image URL (https://...) OR a Backblaze B2 key.',
                            components: { list: Components.ImagePreview, show: Components.ImagePreview }
                        },
                        isMultiPart: { description: 'Check this box if the file is split into multiple download links.' },
                        downloadParts: { isArray: true, description: 'Add the individual links here.' },
                        'downloadParts.partVirusTotalId': { description: 'Paste the FULL VirusTotal URL OR SHA-256 Hash.' },
                        'downloadParts.partVirusTotalScanDate': { isVisible: { edit: false, show: true, list: false } },
                        'downloadParts.partVirusTotalPositiveCount': { isVisible: { edit: false, show: true, list: false } },
                        'downloadParts.partVirusTotalTotalScans': { isVisible: { edit: false, show: true, list: false } },
                        isVariant: {
                            components: { list: Components.VariantBadge, show: Components.VariantBadge },
                            isVisible: { list: true, show: true, edit: true, filter: true }
                        },
                        masterFile: {
                            description: 'If this is a Variant, this is the ID of the original Master App it belongs to.',
                            isVisible: { list: true, show: true, edit: true, filter: true }
                        }
                    },
                    actions: {
                        new: { 
                            isAccessible: true,
                            before: async (request) => {
                                if (request.payload.virusTotalId) request.payload.virusTotalId = extractVTId(request.payload.virusTotalId);
                                Object.keys(request.payload).forEach(key => {
                                    if (key.startsWith('downloadParts.') && key.endsWith('.partVirusTotalId')) {
                                        request.payload[key] = extractVTId(request.payload[key]);
                                    }
                                });
                                return request;
                            },
                            after: async (response) => {
                                if (response.record && response.record.params && response.record.params._id) {
                                    if (typeof global.pollVirusTotalInBackground === 'function') {
                                        global.pollVirusTotalInBackground(response.record.params._id);
                                    }
                                }
                                return response;
                            }
                        },
                        edit: { 
                            isAccessible: true,
                            before: async (request, context) => {
                                if (request.payload.virusTotalId) request.payload.virusTotalId = extractVTId(request.payload.virusTotalId);
                                Object.keys(request.payload).forEach(key => {
                                    if (key.startsWith('downloadParts.') && key.endsWith('.partVirusTotalId')) {
                                        request.payload[key] = extractVTId(request.payload[key]);
                                    }
                                });
                                const recId = request.params?.recordId;
                                if (recId) {
                                    try {
                                        const existingFile = await File.findById(recId).lean();
                                        context._prevFileDoc = existingFile;
                                    } catch (_) {}
                                }
                                return request;
                            },
                            after: async (response, request, context) => {
                                if (response.record && response.record.params && response.record.params._id) {
                                    const fileId = response.record.params._id;
                                    const vtId = response.record.params.virusTotalId;
                                    const scanUrl = response.record.params.manualFileScanUrl;
                                    const scanDate = response.record.params.virusTotalScanDate;
                                    if (!scanDate && (vtId || scanUrl || response.record.params.virusTotalAnalysisId)) {
                                        if (typeof global.pollVirusTotalInBackground === 'function') {
                                            global.pollVirusTotalInBackground(fileId);
                                        }
                                    }
                                    if (typeof global.notifySearchEnginesIfLive === 'function') {
                                        try {
                                            const updatedFile = await File.findById(fileId);
                                            if (updatedFile && updatedFile.status === 'live') {
                                                const becameLive = context?._prevFileDoc ? context._prevFileDoc.status !== 'live' : false;
                                                await global.notifySearchEnginesIfLive(updatedFile, {
                                                    prevDoc: context?._prevFileDoc || null,
                                                    becameLive
                                                });
                                            }
                                        } catch (_) {}
                                    }
                                }
                                return response;
                            }
                        },
                        delete: { 
                            isAccessible: true,
                            before: async (request, context) => {
                                const recordId = request.params.recordId;
                                const fileToDelete = await File.findById(recordId).populate('olderVersions');
                                if (!fileToDelete) return request;

                                const isVariant = Boolean(fileToDelete.isVariant || fileToDelete.masterFile);

                                if (isVariant) {
                                    // VARIANT DELETION: Protect Master Mod assets!
                                    let masterDoc = null;
                                    if (fileToDelete.masterFile) {
                                        masterDoc = await File.findById(fileToDelete.masterFile);
                                        if (masterDoc) {
                                            await File.findByIdAndUpdate(masterDoc._id, {
                                                $pull: { variants: fileToDelete._id }
                                            });
                                        }
                                    }

                                    // 1. Delete variant binary file ONLY if not shared with master or other files
                                    if (fileToDelete.fileKey && fileToDelete.fileKey !== 'external-link') {
                                        const isSharedFile = (masterDoc && masterDoc.fileKey === fileToDelete.fileKey) ||
                                            (await File.countDocuments({ _id: { $ne: fileToDelete._id }, fileKey: fileToDelete.fileKey })) > 0;
                                        if (!isSharedFile) {
                                            await deleteFromB2Admin(fileToDelete.fileKey);
                                        }
                                    }

                                    // 2. Delete variant icon ONLY if custom to this variant and not used by master or other files
                                    if (fileToDelete.iconKey) {
                                        const isSharedIcon = (masterDoc && masterDoc.iconKey === fileToDelete.iconKey) ||
                                            (await File.countDocuments({ _id: { $ne: fileToDelete._id }, iconKey: fileToDelete.iconKey })) > 0;
                                        if (!isSharedIcon) {
                                            await deleteFromB2Admin(fileToDelete.iconKey);
                                        }
                                    }

                                    // 3. Delete variant screenshots ONLY if not shared with master or other files
                                    if (Array.isArray(fileToDelete.screenshotKeys) && fileToDelete.screenshotKeys.length > 0) {
                                        const masterScreenshots = masterDoc?.screenshotKeys || [];
                                        for (const key of fileToDelete.screenshotKeys) {
                                            if (masterScreenshots.includes(key)) continue; // Inherited from master, keep it!
                                            const isSharedShot = (await File.countDocuments({ _id: { $ne: fileToDelete._id }, screenshotKeys: key })) > 0;
                                            if (!isSharedShot) {
                                                await deleteFromB2Admin(key);
                                            }
                                        }
                                    }

                                    // 4. Delete older versions of this variant if any
                                    if (fileToDelete.olderVersions && fileToDelete.olderVersions.length > 0) {
                                        for (const oldV of fileToDelete.olderVersions) {
                                            if (oldV.fileKey && oldV.fileKey !== 'external-link') {
                                                await deleteFromB2Admin(oldV.fileKey);
                                            }
                                            await File.findByIdAndDelete(oldV._id);
                                        }
                                    }

                                    await Review.deleteMany({ file: recordId });
                                    await Report.updateMany({ file: recordId }, { status: 'resolved' });
                                    return request;
                                }

                                // MASTER MOD DELETION:
                                const variantsList = await File.find({ masterFile: fileToDelete._id }).sort({ createdAt: 1 });
                                if (variantsList.length > 0) {
                                    // If variants exist, promote the first variant instead of deleting everything
                                    const firstVariant = variantsList[0];
                                    if (fileToDelete.fileKey && fileToDelete.fileKey !== 'external-link' && fileToDelete.fileKey !== firstVariant.fileKey) {
                                        await deleteFromB2Admin(fileToDelete.fileKey);
                                    }
                                    fileToDelete.uploader = firstVariant.uploader;
                                    fileToDelete.modDescription = firstVariant.modDescription || fileToDelete.modDescription;
                                    fileToDelete.modFeatures = firstVariant.modFeatures || fileToDelete.modFeatures;
                                    fileToDelete.version = firstVariant.version;
                                    fileToDelete.fileKey = firstVariant.fileKey;
                                    fileToDelete.fileSize = firstVariant.fileSize;
                                    fileToDelete.originalFilename = firstVariant.originalFilename;
                                    fileToDelete.externalDownloadUrl = firstVariant.externalDownloadUrl;
                                    fileToDelete.directDownloadUrl = firstVariant.directDownloadUrl;
                                    fileToDelete.downloadParts = firstVariant.downloadParts;
                                    fileToDelete.isMultiPart = firstVariant.isMultiPart;
                                    if (firstVariant.screenshotKeys && firstVariant.screenshotKeys.length > 0) {
                                        fileToDelete.screenshotKeys = firstVariant.screenshotKeys;
                                    }
                                    if (firstVariant.iconKey) {
                                        fileToDelete.iconKey = firstVariant.iconKey;
                                    }
                                    fileToDelete.variants = (fileToDelete.variants || []).filter(vId => vId.toString() !== firstVariant._id.toString());
                                    await File.findByIdAndDelete(firstVariant._id);
                                    await fileToDelete.save();
                                    request.params.recordId = null;
                                    return request;
                                }

                                // Standard standalone deletion (no variants exist)
                                if (fileToDelete.fileKey && fileToDelete.fileKey !== 'external-link') {
                                    const count = await File.countDocuments({ _id: { $ne: fileToDelete._id }, fileKey: fileToDelete.fileKey });
                                    if (count === 0) await deleteFromB2Admin(fileToDelete.fileKey);
                                }
                                if (fileToDelete.iconKey) {
                                    const count = await File.countDocuments({ _id: { $ne: fileToDelete._id }, iconKey: fileToDelete.iconKey });
                                    if (count === 0) await deleteFromB2Admin(fileToDelete.iconKey);
                                }
                                if (fileToDelete.screenshotKeys) {
                                    for (const key of fileToDelete.screenshotKeys) {
                                        const count = await File.countDocuments({ _id: { $ne: fileToDelete._id }, screenshotKeys: key });
                                        if (count === 0) await deleteFromB2Admin(key);
                                    }
                                }
                                if (fileToDelete.olderVersions) {
                                    for (const oldV of fileToDelete.olderVersions) {
                                        if (oldV.fileKey && oldV.fileKey !== 'external-link') {
                                            await deleteFromB2Admin(oldV.fileKey);
                                        }
                                        await File.findByIdAndDelete(oldV._id);
                                    }
                                }
                                await Review.deleteMany({ file: recordId });
                                await Report.updateMany({ file: recordId }, { status: 'resolved' });
                                return request;
                            }
                        },
                        viewOnSite: {
                            actionType: 'record', icon: 'ExternalLink', component: Components.ActionRedirect,
                            handler: async (request, response, context) => {
                                const updatedRecord = context.record.toJSON(context.currentAdmin);
                                updatedRecord.params.redirectUrl = `/mods/${context.record.params._id}`;
                                return { record: updatedRecord, notice: { message: 'Opening mod page...', type: 'success' } };
                            }
                        },
                        testDownload: {
                            actionType: 'record', icon: 'Download', component: Components.DownloadInspector,
                            handler: async (request, response, context) => {
                                const fileDoc = await File.findById(context.record.params._id);
                                const updatedRecord = context.record.toJSON(context.currentAdmin);
                                if (fileDoc) {
                                    updatedRecord.params.externalDownloadUrl = fileDoc.externalDownloadUrl || '';
                                    updatedRecord.params.fileKey = fileDoc.fileKey || '';
                                    updatedRecord.params.directDownloadUrl = fileDoc.directDownloadUrl || '';
                                    updatedRecord.params.isMultiPart = Boolean(fileDoc.isMultiPart);
                                    updatedRecord.params.fileSize = fileDoc.fileSize || '';
                                }
                                return { record: updatedRecord, notice: { message: 'Download inspected safely.', type: 'info' } };
                            }
                        },
                        viewVariants: {
                            actionType: 'record', icon: 'Layers', label: 'Variants / Master', component: Components.ActionRedirect,
                            handler: async (request, response, context) => {
                                const rec = context.record;
                                const isVar = rec.params.isVariant === true || rec.params.isVariant === 'true';
                                const updatedRecord = rec.toJSON(context.currentAdmin);
                                if (isVar) {
                                    if (rec.params.masterFile) {
                                        const targetUrl = `/admin/resources/File/records/${rec.params.masterFile}/show`;
                                        updatedRecord.params.redirectUrl = targetUrl;
                                        return {
                                            record: updatedRecord,
                                            redirectUrl: targetUrl,
                                            notice: { message: `Opening Master Mod (${rec.params.masterFile})...`, type: 'info' }
                                        };
                                    } else {
                                        return {
                                            record: updatedRecord,
                                            notice: { message: 'This mod is marked as a variant, but has no Master Mod assigned.', type: 'error' }
                                        };
                                    }
                                } else {
                                    const variantCount = await File.countDocuments({ masterFile: rec.params._id });
                                    const targetUrl = `/admin/resources/File?filters.masterFile=${rec.params._id}`;
                                    updatedRecord.params.redirectUrl = targetUrl;
                                    return {
                                        record: updatedRecord,
                                        redirectUrl: targetUrl,
                                        notice: { message: `Found ${variantCount} variant(s) for this master mod.`, type: 'info' }
                                    };
                                }
                            }
                        },
                        viewVirusTotal: {
                            actionType: 'record', icon: 'Shield', component: Components.ActionRedirect,
                            handler: async (request, response, context) => {
                                const vtHash = context.record.params.virusTotalId || "";
                                const vtAnalysis = context.record.params.virusTotalAnalysisId || "";
                                const extUrl = context.record.params.externalDownloadUrl || context.record.params.directDownloadUrl || "";
                                const isUrl = Boolean(vtHash.startsWith('u-') || vtAnalysis.startsWith('u-') || extUrl || context.record.params.fileKey === 'external-link');
                                let vtUrl = `https://www.virustotal.com/`;
                                if (vtHash.startsWith('u-') || vtAnalysis.startsWith('u-')) {
                                    const raw = vtHash.startsWith('u-') ? vtHash : vtAnalysis;
                                    const clean = (raw.lastIndexOf('-') > 2) ? raw.slice(2, raw.lastIndexOf('-')) : raw.slice(2);
                                    vtUrl = `https://www.virustotal.com/gui/url/${encodeURIComponent(clean)}`;
                                } else if (isUrl && extUrl) {
                                    const b64 = Buffer.from(extUrl.trim()).toString('base64').replace(/=+$/, '');
                                    vtUrl = `https://www.virustotal.com/gui/url/${encodeURIComponent(b64)}`;
                                } else if (isUrl && vtHash) {
                                    vtUrl = `https://www.virustotal.com/gui/url/${encodeURIComponent(vtHash)}`;
                                } else if (vtHash.length === 64) {
                                    vtUrl = `https://www.virustotal.com/gui/file/${vtHash}`;
                                } else if (vtAnalysis) {
                                    vtUrl = `https://www.virustotal.com/gui/file-analysis/${vtAnalysis}`;
                                } else if (vtHash) {
                                    vtUrl = `https://www.virustotal.com/gui/file-analysis/${vtHash}`;
                                }
                                
                                const updatedRecord = context.record.toJSON(context.currentAdmin);
                                updatedRecord.params.redirectUrl = vtUrl;
                                return { record: updatedRecord, notice: { message: 'Opening VirusTotal report...', type: 'success' } };
                            }
                        }
                    }
                }
            },
            {
                resource: SourceCode,
                options: {
                    navigation: modsNav,
                    listProperties: ['title', 'githubRepo', 'isPrivate', 'status'],
                    editProperties: ['title', 'slug', 'githubOwner', 'githubRepo', 'isPrivate', 'description', 'allowedRoles', 'allowedUsers', 'status'],
                    showProperties: ['title', 'slug', 'githubOwner', 'githubRepo', 'isPrivate', 'description', 'allowedRoles', 'allowedUsers', 'status'],
                    properties: {
                        description: { type: 'textarea' },
                        allowedRoles: { isArray: true },
                        allowedUsers: {
                            isArray: true,
                            description: 'Select specific users who are allowed to download this source code.'
                        }
                    }
                }
            },
            {
                resource: Review,
                options: {
                    navigation: modsNav,
                    listProperties: ['username', 'rating', 'comment', 'file', 'createdAt'],
                    showProperties: ['username', 'rating', 'comment', 'file', 'user', 'createdAt', 'updatedAt'],
                    editProperties: ['rating', 'comment'],
                    properties: {
                        comment: { type: 'textarea' }
                    },
                    actions: { edit: { isAccessible: true }, delete: { isAccessible: true } },
                },
            },
            {
                resource: IosCert,
                options: {
                    navigation: modsNav,
                    listProperties: ['name', 'status', 'updatedAt'],
                    filterProperties: ['name', 'status'],
                    properties: {
                        status: {
                            availableValues: [
                                { value: 'Signed', label: 'Signed (Active)' },
                                { value: 'Revoked', label: 'Revoked (Blocked)' }
                            ]
                        },
                        'apps.iconUrl': {
                            description: 'Local bundled icon (e.g. icons/altstore.png, icons/cydia.png, icons/droidify.png, icons/esign.png, icons/feather.png, icons/installer.png, icons/ksign.png, icons/livecontainer.png, icons/neostore.png, icons/purepkg.png, icons/saily.png, icons/scarlet.png, icons/sidestore.png, icons/sileo.png, icons/trollstore.png, icons/zebra.png) or full external URL. Leave empty to auto-detect by app name.'
                        },
                        'apps.plistUrl': {
                            description: 'Direct HTTPS plist manifest URL for OTA installation (itms-services://?action=download-manifest&url=...)'
                        }
                    },
                    actions: {
                        new: {
                            after: async (response, request, context) => {
                                if (request.method === 'post') await purgeCloudflareDnsCache();
                                return response;
                            }
                        },
                        edit: {
                            after: async (response, request, context) => {
                                if (request.method === 'post') await purgeCloudflareDnsCache();
                                return response;
                            }
                        },
                        delete: {
                            after: async (response, request, context) => {
                                if (request.method === 'post') await purgeCloudflareDnsCache();
                                return response;
                            }
                        },
                        purgeCache: {
                            actionType: 'resource',
                            icon: 'RefreshCw',
                            label: '⚡ Purge Cloudflare Cache',
                            handler: async (request, response, context) => {
                                const res = await purgeCloudflareDnsCache();
                                return {
                                    notice: {
                                        message: res.success ? 'Cloudflare iOS Store cache purged successfully!' : 'Cache purge attempted (see server logs).',
                                        type: res.success ? 'success' : 'default',
                                    },
                                };
                            },
                        }
                    }
                }
            },
            {
                resource: IosDns,
                options: {
                    navigation: modsNav,
                    listProperties: ['name', 'isRecommended', 'configUrl', 'updatedAt'],
                    filterProperties: ['name', 'isRecommended'],
                    properties: {
                        configUrl: {
                            description: 'Direct download link for the .mobileconfig DNS profile'
                        },
                        iconUrl: {
                            description: 'Optional profile icon URL (leave empty for default shield icon)'
                        },
                        isRecommended: {
                            description: 'Marks this profile as Recommended (Gold Install button)'
                        }
                    },
                    actions: {
                        new: {
                            after: async (response, request, context) => {
                                if (request.method === 'post') await purgeCloudflareDnsCache();
                                return response;
                            }
                        },
                        edit: {
                            after: async (response, request, context) => {
                                if (request.method === 'post') await purgeCloudflareDnsCache();
                                return response;
                            }
                        },
                        delete: {
                            after: async (response, request, context) => {
                                if (request.method === 'post') await purgeCloudflareDnsCache();
                                return response;
                            }
                        },
                        purgeCache: {
                            actionType: 'resource',
                            icon: 'RefreshCw',
                            label: '⚡ Purge Cloudflare Cache',
                            handler: async (request, response, context) => {
                                const res = await purgeCloudflareDnsCache();
                                return {
                                    notice: {
                                        message: res.success ? 'Cloudflare iOS Store cache purged successfully!' : 'Cache purge attempted (see server logs).',
                                        type: res.success ? 'success' : 'default',
                                    },
                                };
                            },
                        }
                    }
                }
            },
            {
                resource: ModTemplate,
                options: {
                    navigation: modsNav,
                    listProperties: ['title', 'targetField', 'category', 'isActive', 'sortOrder', 'updatedAt'],
                    filterProperties: ['title', 'targetField', 'category', 'isActive'],
                    editProperties: ['title', 'targetField', 'category', 'content', 'isActive', 'sortOrder'],
                    showProperties: ['title', 'targetField', 'category', 'content', 'isActive', 'sortOrder', 'createdAt', 'updatedAt'],
                    properties: {
                        content: {
                            type: 'richtext',
                            props: {
                                rows: 10
                            }
                        },
                        targetField: {
                            availableValues: [
                                { value: 'modDescription', label: 'Mod Description' },
                                { value: 'modFeatures', label: 'Mod Features' },
                                { value: 'importantNote', label: 'Important Note / Instructions' },
                                { value: 'whatsNew', label: "What's New (Changelog)" }
                            ]
                        },
                        category: {
                            availableValues: [
                                { value: 'general', label: 'General' },
                                { value: 'game', label: 'Game' },
                                { value: 'app', label: 'Application' },
                                { value: 'tool', label: 'Tool / Utility' },
                                { value: 'guide', label: 'Guide / Tutorial' },
                                { value: 'other', label: 'Other' }
                            ]
                        }
                    }
                }
            },

            // ---------------------------------
            // CLUBS & COMMUNITIES
            // ---------------------------------
            {
                resource: Club,
                options: {
                    navigation: clubsNav,
                    titleProperty: 'name',
                    listProperties: ['name', 'slug', 'primaryLanguage', 'isDefault', 'isPrivate', 'memberCount', 'channelCount', 'createdAt'],
                    showProperties: ['name', 'slug', 'description', 'tags', 'creator', 'isDefault', 'isPrivate', 'joinApprovalRequired', 'primaryLanguage', 'country', 'aboutAdmin', 'rules', 'iconUrl', 'bannerUrl', 'storageFolderName', 'storagePath', 'memberCount', 'channelCount', 'isVerified', 'createdAt', 'updatedAt'],
                    editProperties: ['name', 'slug', 'description', 'tags', 'primaryLanguage', 'country', 'aboutAdmin', 'rules', 'isDefault', 'isPrivate', 'joinApprovalRequired', 'isVerified', 'iconUrl', 'bannerUrl'],
                    properties: {
                        description: { type: 'textarea' },
                        aboutAdmin: { type: 'textarea' }
                    },
                    actions: {
                        delete: {
                            before: async (request, context) => {
                                const recordId = context.record?.params?._id;
                                if (recordId) {
                                    const club = await Club.findById(recordId);
                                    if (club && club.storagePath && fs.existsSync(club.storagePath)) {
                                        try {
                                            fs.rmSync(club.storagePath, { recursive: true, force: true });
                                        } catch (e) {
                                            console.error('Error removing club disk directory:', e.message);
                                        }
                                    }
                                    await ClubChannel.deleteMany({ club: recordId });
                                    await ClubRole.deleteMany({ club: recordId });
                                    await ClubMember.deleteMany({ club: recordId });
                                    await ClubMessage.deleteMany({ club: recordId });
                                    await ClubJoinRequest.deleteMany({ club: recordId });
                                }
                                return request;
                            }
                        }
                    }
                }
            },
            {
                resource: ClubChannel,
                options: {
                    navigation: clubsNav,
                    listProperties: ['club', 'name', 'type', 'topic', 'isPrivate', 'isReadOnly', 'position'],
                    editProperties: ['club', 'name', 'topic', 'type', 'isPrivate', 'isReadOnly', 'position']
                }
            },
            {
                resource: ClubRole,
                options: {
                    navigation: clubsNav,
                    listProperties: ['club', 'name', 'badgeIcon', 'color', 'position', 'isDefault'],
                    editProperties: ['club', 'name', 'badgeIcon', 'color', 'position', 'isDefault']
                }
            },
            {
                resource: ClubMember,
                options: {
                    navigation: clubsNav,
                    listProperties: ['club', 'user', 'roles', 'isCreator', 'status', 'joinedAt'],
                    editProperties: ['club', 'user', 'roles', 'status']
                }
            },
            {
                resource: ClubMessage,
                options: {
                    navigation: clubsNav,
                    listProperties: ['club', 'channel', 'sender', 'content', 'isSystemMessage', 'createdAt'],
                    showProperties: ['club', 'channel', 'sender', 'content', 'translatedContent', 'poll', 'modUpdate', 'isSystemMessage', 'createdAt'],
                    editProperties: ['content'],
                    properties: { content: { type: 'textarea' } }
                }
            },
            {
                resource: ClubJoinRequest,
                options: {
                    navigation: clubsNav,
                    listProperties: ['club', 'user', 'status', 'createdAt'],
                    editProperties: ['status', 'message', 'reviewedBy'],
                    properties: { message: { type: 'textarea' } }
                }
            },

            // ---------------------------------
            // COMMUNITY & FORUM
            // ---------------------------------
            {
                resource: Issue,
                options: {
                    navigation: communityNav,
                    listProperties: ['title', 'category', 'status', 'author', 'createdAt'],
                    showProperties: ['title', 'slug', 'category', 'status', 'views', 'author', 'content', 'createdAt'],
                    editProperties: ['title', 'slug', 'category', 'status', 'content'],
                    properties: { content: { type: 'richtext' } }
                }
            },
            {
                resource: Reply,
                options: {
                    navigation: communityNav,
                    listProperties: ['issue', 'author', 'isSolution', 'isAdminReply', 'createdAt'],
                    editProperties: ['content', 'isSolution', 'isAdminReply'],
                    properties: { content: { type: 'richtext' } }
                }
            },
            {
                resource: Request,
                options: {
                    navigation: communityNav,
                    listProperties: ['appName', 'requestType', 'platform', 'username', 'status', 'createdAt'],
                    showProperties: [
                        'requestType', 'appName', 'platform', 'requestedVersion', 
                        'officialLink', 'existingModLink', 'modFeaturesRequested', 
                        'additionalNotes', 'username', 'status', 'adminNotes', 'createdAt'
                    ],
                    editProperties: ['status', 'adminNotes'], 
                    properties: {
                        modFeaturesRequested: { type: 'textarea' },
                        additionalNotes: { type: 'textarea' },
                        adminNotes: { type: 'textarea' }
                    }
                }
            },
            {
                resource: SupportTicket,
                options: {
                    navigation: communityNav,
                    listProperties: ['subject', 'category', 'username', 'status', 'createdAt'],
                    showProperties: ['status', 'category', 'subject', 'message', 'username', 'email', 'adminNotes', 'createdAt', 'updatedAt'],
                    editProperties: ['status', 'adminNotes'], 
                    properties: { message: { type: 'textarea' }, adminNotes: { type: 'textarea' } }
                }
            },
            {
                resource: UnbanRequest,
                options: {
                    navigation: communityNav,
                    listProperties: ['username', 'email', 'status', 'createdAt'],
                    showProperties: ['user', 'username', 'email', 'appealMessage', 'status', 'createdAt', 'updatedAt'],
                    editProperties: ['status', 'appealMessage'],
                    properties: {
                        appealMessage: { type: 'textarea' }
                    }
                }
            },

            // ---------------------------------
            // DOCUMENTATION & CONTENT
            // ---------------------------------
            {
                resource: DocCategory,
                options: {
                    navigation: docsNav,
                    listProperties: ['name', 'order', 'createdAt'],
                    editProperties: ['name', 'order']
                }
            },
            {
                resource: DocPage,
                options: {
                    navigation: docsNav,
                    listProperties: ['title', 'category', 'customReadingTime', 'assignedPlatform', 'showOnDownloadPage', 'order', 'slug'],
                    editProperties: ['title', 'category', 'customReadingTime', 'assignedPlatform', 'showOnDownloadPage', 'order', 'featuredImageKey', 'content'], 
                    showProperties: ['title', 'category', 'customReadingTime', 'assignedPlatform', 'showOnDownloadPage', 'order', 'slug', 'featuredImageKey', 'content', 'createdAt'],
                    properties: {
                        content: { type: 'richtext' },
                        featuredImageKey: { description: 'Optional: Paste a direct image URL (https://...) or B2 Key for the cover image.' },
                        customReadingTime: { description: 'Optional: Custom estimated read time (e.g., "5 min read", "10 min read"). If blank, auto-calculated based on content length.' },
                        category: { isSortable: true },
                        assignedPlatform: { 
                            availableValues: [
                                { value: '', label: 'None' },
                                { value: 'all', label: 'All Platforms' },
                                { value: 'android', label: 'Android (APK)' },
                                { value: 'ios', label: 'iOS (All)' },
                                { value: 'ios-jailed', label: 'iOS - Jailed (IPA)' },
                                { value: 'ios-jailbroken', label: 'iOS - Jailbroken (DEB)' },
                                { value: 'windows', label: 'Windows (EXE/ZIP)' },
                                { value: 'wordpress', label: 'WordPress (Plugins/Themes)' }
                            ],
                            description: 'Assign this doc to display on the download page of this platform (e.g. IPA Installation Guide, APK Installation Guide).' 
                        },
                        showOnDownloadPage: { 
                            description: 'Enable to display this guide automatically on every download page of the assigned platform.' 
                        }
                    },
                    actions: {
                        new: {
                            before: async (request) => {
                                if (request.payload.title) {
                                    request.payload.slug = request.payload.title.toString().toLowerCase().replace(/\s+/g, '-').replace(/[^\w\-]+/g, '').replace(/\-\-+/g, '-').replace(/^-+/, '').replace(/-+$/, '');
                                }
                                return request;
                            }
                        },
                        edit: {
                            before: async (request) => {
                                if (request.payload.title) {
                                    request.payload.slug = request.payload.title.toString().toLowerCase().replace(/\s+/g, '-').replace(/[^\w\-]+/g, '').replace(/\-\-+/g, '-').replace(/^-+/, '').replace(/-+$/, '');
                                }
                                return request;
                            }
                        }
                    }
                }
            },
            {
                resource: Announcement,
                options: {
                    navigation: docsNav,
                    listProperties: ['title', 'author', 'createdAt'],
                    editProperties: ['title', 'author', 'content'],
                    properties: { content: { type: 'richtext' } },
                },
            },
            {
                resource: License,
                options: {
                    navigation: docsNav,
                    id: 'License',
                    name: 'Licenses',
                    listProperties: ['name', 'badgeText', 'slug', 'shortDescription', 'createdAt'],
                    showProperties: ['name', 'badgeText', 'slug', 'shortDescription', 'content', 'createdAt', 'updatedAt'],
                    editProperties: ['name', 'badgeText', 'slug', 'shortDescription', 'content'],
                    properties: { 
                        content: { type: 'richtext' }, 
                        shortDescription: { type: 'textarea' },
                        badgeText: { description: 'Badge text shown on License Hub card (defaults to "Free Software / GPL", e.g., "GPL-Compatible", "Permissive / Open Source", etc.)' }
                    }
                }
            },
            {
                resource: StaticPage,
                options: {
                    navigation: docsNav,
                    listProperties: ['slug', 'title', 'isPublished', 'updatedAt'],
                    showProperties: ['slug', 'title', 'content', 'isPublished', 'createdAt', 'updatedAt'],
                    editProperties: ['slug', 'title', 'content', 'isPublished'],
                    properties: {
                        slug: { description: 'Public path segment, for example faq or privacy-policy.' },
                        content: { type: 'richtext', description: 'HTML content shown on the public page. Only trusted administrators should edit this field.' }
                    }
                }
            },

            // ---------------------------------
            // PUBLISHERS & MODERATION
            // ---------------------------------
            {
                resource: DistributorApplication,
                options: {
                    navigation: moderationNav,
                    listProperties: ['organizationName', 'username', 'primaryDistributionPlatform', 'status', 'createdAt'],
                    showProperties: [
                        'status', 'organizationName', 'username', 'email', 
                        'primaryDistributionPlatform', 'platformUrl', 'monetizationMethod',
                        'adminContactName', 'adminSocialLink', 
                        'socialTelegram', 'socialDiscord', 'socialWebsite', 'socialYoutube',
                        'socialGithub', 'socialTwitter', 'socialLinkedin', 'socialReddit',
                        'socialInstagram', 'socialFacebook', 'socialThreads', 'socialGravatar', 'socialWhatsapp',
                        'adminNotes', 'createdAt'
                    ],
                    editProperties: [
                        'status', 'adminNotes',
                        'socialTelegram', 'socialDiscord', 'socialWebsite', 'socialYoutube',
                        'socialGithub', 'socialTwitter', 'socialLinkedin', 'socialReddit',
                        'socialInstagram', 'socialFacebook', 'socialThreads', 'socialGravatar', 'socialWhatsapp'
                    ],
                    actions: {
                        edit: {
                            after: async (response, request, context) => {
                                const record = response.record;
                                if (record && record.params && record.params.status === 'approved') {
                                    try {
                                        const applicantUser = (record.params.user ? await User.findById(record.params.user) : null) || await User.findOne({ username: record.params.username });
                                        if (applicantUser) {
                                            applicantUser.role = 'distributor';
                                            if (record.params.organizationName) {
                                                applicantUser.organizationName = record.params.organizationName;
                                            }
                                            applicantUser.isVerified = true;
                                            applicantUser.socialLinks = applicantUser.socialLinks || {};
                                            const socialKeys = [
                                                ['socialTelegram', 'telegram'],
                                                ['socialDiscord', 'discord'],
                                                ['socialWebsite', 'website'],
                                                ['socialYoutube', 'youtube'],
                                                ['socialGithub', 'github'],
                                                ['socialTwitter', 'twitter'],
                                                ['socialLinkedin', 'linkedin'],
                                                ['socialReddit', 'reddit'],
                                                ['socialInstagram', 'instagram'],
                                                ['socialFacebook', 'facebook'],
                                                ['socialThreads', 'threads'],
                                                ['socialGravatar', 'gravatar'],
                                                ['socialWhatsapp', 'whatsapp']
                                            ];
                                            socialKeys.forEach(([appKey, userKey]) => {
                                                if (record.params[appKey]) {
                                                    applicantUser.socialLinks[userKey] = record.params[appKey];
                                                }
                                            });
                                            await applicantUser.save();
                                        }
                                    } catch (syncErr) {
                                        console.error('Error syncing approved distributor user details:', syncErr);
                                    }
                                }
                                return response;
                            }
                        }
                    },
                    properties: { adminNotes: { type: 'textarea' } }
                }
            },
            {
                resource: Report,
                options: {
                    navigation: moderationNav,
                    listProperties: ['reportedFileName', 'reportingUsername', 'reason', 'status', 'createdAt'],
                    showProperties: ['file', 'reportedFileName', 'reportingUser', 'reportingUsername', 'reason', 'additionalComments', 'status', 'createdAt', 'updatedAt'],
                    editProperties: ['status', 'reason', 'additionalComments'],
                    properties: {
                        additionalComments: { type: 'textarea' }
                    }
                },
            },
            {
                resource: Dmca,
                options: {
                    navigation: moderationNav,
                    listProperties: ['fullName', 'copyrightHolder', 'infringingUrl', 'status', 'createdAt'],
                    showProperties: [
                        'status', 'fullName', 'email', 'copyrightHolder', 
                        'originalWorkUrl', 'infringingUrl', 'signature', 
                        'scheduledHideAt', 'isAutomatedHidden', 'hiddenAt', 
                        'adminResolution.resolvedBy', 'adminResolution.resolvedAt', 
                        'adminResolution.resolutionType', 'adminResolution.notes', 
                        'createdAt', 'updatedAt'
                    ],
                    editProperties: ['status', 'adminResolution.notes'],
                    properties: {
                        status: {
                            availableValues: [
                                { value: 'open', label: 'Open' },
                                { value: 'auto-hidden', label: 'Auto Hidden' },
                                { value: 'action-taken', label: 'Action Taken (Infringement Deleted)' },
                                { value: 'false-claim', label: 'False Claim (Restored)' },
                                { value: 'rejected', label: 'Rejected' }
                            ]
                        },
                        'adminResolution.notes': {
                            type: 'textarea'
                        }
                    }
                }
            },

            // ---------------------------------
            // SYSTEM & ANALYTICS
            // ---------------------------------
            {
                resource: SiteState,
                options: {
                    navigation: systemNav,
                    titleProperty: 'profileName',
                    actions: {
                        new: {
                            isAccessible: (context) => Boolean(context?.currentAdmin && ['owner', 'admin'].includes(String(context.currentAdmin.role || '').toLowerCase())),
                            before: async (request, context) => {
                                const isOwner = context?.currentAdmin && String(context.currentAdmin.role || '').toLowerCase() === 'owner';
                                if (!isOwner && request.payload && (request.payload.isEnabled === true || request.payload.isEnabled === 'true')) {
                                    throw new ValidationError({
                                        isEnabled: { message: 'Only the Site Owner can enable a SiteState profile live. You can save it as inactive (draft) with a name.' }
                                    });
                                }
                                if (request.payload && !request.payload.singletonId) {
                                    request.payload.singletonId = 'profile-' + new mongoose.Types.ObjectId().toString();
                                }
                                return request;
                            },
                            after: async (response) => {
                                if (response?.record?.params?.isEnabled && response?.record?.id) {
                                    await SiteState.updateMany(
                                        { _id: { $ne: response.record.id }, isEnabled: true },
                                        { $set: { isEnabled: false } }
                                    );
                                }
                                if (typeof global.invalidateSiteStateCache === 'function') global.invalidateSiteStateCache();
                                return response;
                            }
                        },
                        delete: {
                            isAccessible: ({ record, currentAdmin }) => {
                                const isOwner = currentAdmin && String(currentAdmin.role || '').toLowerCase() === 'owner';
                                return Boolean(isOwner && !(record && record.params && record.params.isEnabled));
                            }
                        },
                        edit: {
                            before: async (request, context) => {
                                const isOwner = context?.currentAdmin && String(context.currentAdmin.role || '').toLowerCase() === 'owner';
                                if (!isOwner && request.payload && (request.payload.isEnabled === true || request.payload.isEnabled === 'true')) {
                                    throw new ValidationError({
                                        isEnabled: { message: 'Only the Site Owner can enable a SiteState profile.' }
                                    });
                                }
                                return request;
                            },
                            after: async (response) => {
                                if (response?.record?.params?.isEnabled && response?.record?.id) {
                                    await SiteState.updateMany(
                                        { _id: { $ne: response.record.id }, isEnabled: true },
                                        { $set: { isEnabled: false } }
                                    );
                                }
                                if (typeof global.invalidateSiteStateCache === 'function') {
                                    global.invalidateSiteStateCache();
                                }
                                return response;
                            }
                        },
                        enableProfile: {
                            actionType: 'record',
                            icon: 'CheckCircle',
                            label: 'Enable This SiteState (Disable Others)',
                            guard: 'Enabling this profile will automatically disable all other saved SiteState profiles. Continue?',
                            isVisible: ({ record, currentAdmin }) => {
                                const isOwner = currentAdmin && String(currentAdmin.role || '').toLowerCase() === 'owner';
                                return Boolean(isOwner && !(record && record.params && record.params.isEnabled));
                            },
                            isAccessible: ({ currentAdmin }) => Boolean(currentAdmin && String(currentAdmin.role || '').toLowerCase() === 'owner'),
                            handler: async (request, response, context) => {
                                const { record } = context;
                                if (!record) return { record: null };
                                const docId = record.id();
                                await SiteState.updateMany({ _id: { $ne: docId } }, { $set: { isEnabled: false } });
                                await SiteState.findByIdAndUpdate(docId, { $set: { isEnabled: true } });
                                if (typeof global.invalidateSiteStateCache === 'function') {
                                    global.invalidateSiteStateCache();
                                }
                                const updated = await record.resource.findOne(docId);
                                return {
                                    record: updated ? updated.toJSON(context.currentAdmin) : record.toJSON(context.currentAdmin),
                                    notice: {
                                        message: `Enabled "${record.params.profileName || 'SiteState'}" and disabled all other profiles.`,
                                        type: 'success'
                                    }
                                };
                            }
                        }
                    },
                    listProperties: ['profileName', 'isEnabled', 'status', 'customStatusName', 'adsEnabled', 'enableLinkvertise', 'enableGeminiChatbot', 'updatedAt'],
                    filterProperties: ['profileName', 'isEnabled', 'status', 'adsEnabled', 'enableLinkvertise'],
                    showProperties: [
                        'profileName', 'isEnabled', 'status', 'customStatusName', 'currentStatusLabel', 'targetAudience', 'targetUsername', 'enableGeminiChatbot', 'geminiHiddenPages',
                        'enableAutomationEngine', 'maintenanceTitle', 'maintenanceMessage', 'unavailableTitle',
                        'unavailableMessage',
                        'unavailableServices.downloads.enabled', 'unavailableServices.downloads.title', 'unavailableServices.downloads.message',
                        'unavailableServices.uploads.enabled', 'unavailableServices.uploads.title', 'unavailableServices.uploads.message',
                        'unavailableServices.registration.enabled', 'unavailableServices.registration.title', 'unavailableServices.registration.message',
                        'unavailableServices.community.enabled', 'unavailableServices.community.title', 'unavailableServices.community.message',
                        'unavailableServices.iosStore.enabled', 'unavailableServices.iosStore.title', 'unavailableServices.iosStore.message',
                        'unavailableServices.customList',
                        'comingSoonTitle', 'comingSoonMessage', 'comingSoonMessages', 'comingSoonCustomText',
                        'comingSoonEnableTimer', 'comingSoonTimeType', 'comingSoonTimeframeText', 'comingSoonLaunchDate',
                        'comingSoonAllowedRoles', 'comingSoonAllowedUsers', 'comingSoonTargetRoles',
                        'comingSoonAutoPublishOnTimerEnd', 'comingSoonPaths',
                        'enableLinkvertise', 'adsEnabled', 'linkvertiseId', 'adNetworkBaseUrl', 'popunderScriptUrl', 'popunderDirectUrl', 'vastAdTagUrl', 'vastImaTagUrl', 'customHeadAdCode', 'customBodyAdCode', 'adsTxtContent',
                        'socialLinks.youtube', 'socialLinks.discord', 'socialLinks.github', 'socialLinks.twitter',
                        'socialLinks.linkedin', 'socialLinks.reddit', 'socialLinks.instagram', 'socialLinks.facebook',
                        'socialLinks.threads', 'socialLinks.gravatar',
                        'downloadPagePlatformDocs.android', 'downloadPagePlatformDocs.ios', 'downloadPagePlatformDocs.windows', 'downloadPagePlatformDocs.wordpress',
                        'updatedAt'
                    ],
                    editProperties: [
                        'profileName', 'isEnabled', 'status', 'customStatusName', 'currentStatusLabel', 'targetAudience', 'targetUsername', 'enableGeminiChatbot', 'geminiHiddenPages',
                        'enableAutomationEngine', 'maintenanceTitle', 'maintenanceMessage', 
                        'unavailableTitle', 'unavailableMessage',
                        'unavailableServices.downloads.enabled', 'unavailableServices.downloads.title', 'unavailableServices.downloads.message',
                        'unavailableServices.uploads.enabled', 'unavailableServices.uploads.title', 'unavailableServices.uploads.message',
                        'unavailableServices.registration.enabled', 'unavailableServices.registration.title', 'unavailableServices.registration.message',
                        'unavailableServices.community.enabled', 'unavailableServices.community.title', 'unavailableServices.community.message',
                        'unavailableServices.iosStore.enabled', 'unavailableServices.iosStore.title', 'unavailableServices.iosStore.message',
                        'unavailableServices.customList',
                        'comingSoonTitle', 'comingSoonMessage', 'comingSoonMessages', 'comingSoonCustomText',
                        'comingSoonEnableTimer', 'comingSoonTimeType', 'comingSoonTimeframeText', 'comingSoonLaunchDate',
                        'comingSoonAllowedRoles', 'comingSoonAllowedUsers', 'comingSoonTargetRoles',
                        'comingSoonAutoPublishOnTimerEnd', 'comingSoonPaths',
                        'enableLinkvertise', 'adsEnabled', 'linkvertiseId', 'adNetworkBaseUrl', 'popunderScriptUrl', 'popunderDirectUrl', 'vastAdTagUrl', 'vastImaTagUrl', 'customHeadAdCode', 'customBodyAdCode', 'adsTxtContent',
                        'socialLinks.youtube', 'socialLinks.discord', 'socialLinks.github', 'socialLinks.twitter',
                        'socialLinks.linkedin', 'socialLinks.reddit', 'socialLinks.instagram', 'socialLinks.facebook',
                        'socialLinks.threads', 'socialLinks.gravatar',
                        'downloadPagePlatformDocs.android', 'downloadPagePlatformDocs.ios', 'downloadPagePlatformDocs.windows', 'downloadPagePlatformDocs.wordpress'
                    ],
                    properties: {
                        profileName: { description: 'Name for this saved SiteState profile (e.g., "Normal Production", "Maintenance Window", "Holiday Event").' },
                        isEnabled: {
                            type: 'boolean',
                            isVisible: {
                                list: true,
                                show: true,
                                filter: true,
                                edit: (context) => Boolean(context?.currentAdmin && String(context.currentAdmin.role || '').toLowerCase() === 'owner'),
                                new: (context) => Boolean(context?.currentAdmin && String(context.currentAdmin.role || '').toLowerCase() === 'owner')
                            },
                            description: 'OWNER ONLY: Only ONE SiteState profile can be enabled at once. Enabling one automatically disables all others.'
                        },
                        singletonId: { isVisible: false },
                        customStatusName: { description: 'Custom status title or name (e.g. "Major V3 Overhaul", "Server Migration", "Feature Preview", "V3 Beta Testing", "Under Routine Maintenance"). Overrides default status in badges.' },
                        currentStatusLabel: { description: 'Optional short status label/tag.' },
                        'unavailableServices.downloads.enabled': { description: 'OWNER OVERRIDE: Set mod downloads to temporarily unavailable for ALL users, admins, etc. Only Owner bypasses.' },
                        'unavailableServices.downloads.title': { description: 'Title shown when downloads are unavailable' },
                        'unavailableServices.downloads.message': { type: 'textarea', description: 'Message shown when downloads are unavailable' },
                        'unavailableServices.uploads.enabled': { description: 'OWNER OVERRIDE: Set mod uploads to temporarily unavailable for ALL users, admins, etc. Only Owner bypasses.' },
                        'unavailableServices.uploads.title': { description: 'Title shown when uploads are unavailable' },
                        'unavailableServices.uploads.message': { type: 'textarea', description: 'Message shown when uploads are unavailable' },
                        'unavailableServices.registration.enabled': { description: 'OWNER OVERRIDE: Temporarily close new user registration.' },
                        'unavailableServices.community.enabled': { description: 'OWNER OVERRIDE: Temporarily disable clubs, reviews, and comments.' },
                        'unavailableServices.iosStore.enabled': { description: 'OWNER OVERRIDE: Temporarily disable iOS Store & DNS endpoints.' },
                        'unavailableServices.customList': { isArray: true, description: 'OWNER OVERRIDE: Define any route path pattern (e.g. /tools, /api/custom) to make temporarily unavailable for everyone.' },
                        'downloadPagePlatformDocs.android': { description: 'Platform Guide: Select DocPage displayed on all Android download pages (e.g. APK Guide).' },
                        'downloadPagePlatformDocs.ios': { description: 'Platform Guide: Select DocPage displayed on all iOS download pages (e.g. IPA Guide).' },
                        'downloadPagePlatformDocs.windows': { description: 'Platform Guide: Select DocPage displayed on all Windows download pages.' },
                        'downloadPagePlatformDocs.wordpress': { description: 'Platform Guide: Select DocPage displayed on all WordPress download pages.' },
                        enableGeminiChatbot: { description: 'Master toggle to show or hide the Google Gemini Support Chatbot on the website.' },
                        geminiHiddenPages: { description: 'Pages or URL slug patterns where Gemini Chatbot should be hidden (e.g. /admin, /upload, /mods/:id, /status).' },
                        maintenanceMessage: { type: 'richtext' },
                        unavailableMessage: { type: 'richtext' },
                        comingSoonMessage: { type: 'textarea', description: 'Main explanatory message shown on the Coming Soon page.' },
                        comingSoonMessages: { isArray: true, description: 'Multiple separate update messages or announcements to display on the Coming Soon page.' },
                        comingSoonCustomText: { type: 'textarea', description: 'Custom bottom text banner (e.g. "Feature is under development" or any custom announcement).' },
                        comingSoonEnableTimer: { description: 'Toggle ON to show the countdown timer. Toggle OFF for a static Coming Soon page without a timer.' },
                        comingSoonTimeType: {
                            availableValues: [
                                { value: 'countdown', label: 'Countdown Timer (Days/Hours/Mins)' },
                                { value: 'date', label: 'Exact Date' },
                                { value: 'flexible', label: 'Flexible Timeframe (Year/Month/Quarter/Season)' },
                                { value: 'unknown', label: 'Unknown / TBA (To Be Announced)' }
                            ],
                            description: 'Type of launch timeline to display on Coming Soon page.'
                        },
                        comingSoonTimeframeText: { description: 'Text for launch timeframe: Year, Month, Date, Quarter, Season, or "Unknown" / "TBA" (e.g. "December 2026", "Late 2026", "Year 2027", "Q4 2026", "Unknown").' },
                        comingSoonLaunchDate: { description: 'Exact date and time when the countdown timer ends and the feature launches.' },
                        comingSoonAllowedRoles: { description: 'Roles that are allowed to access/bypass the coming soon page (e.g. admin, owner, distributor, support).' },
                        comingSoonAllowedUsers: { description: 'Specific usernames allowed to access/bypass the coming soon page.' },
                        comingSoonTargetRoles: { isArray: true, description: 'Optional: Specific user roles that will see the Coming Soon page. If empty, all non-allowed roles see Coming Soon.' },
                        comingSoonAutoPublishOnTimerEnd: { description: 'When enabled, the site automatically becomes publicly available to everyone once the timer reaches zero.' },
                        comingSoonPaths: { isArray: true, description: 'Path-specific Coming Soon rules (e.g., set /clubs, /vip, or /ios-store to Coming Soon with custom messages, timer, and role access).' },
                        targetUsername: { description: 'Only required if Target Audience is "specific-user".' },
                        adNetworkBaseUrl: { description: 'Use {{ID}} for your Account ID and {{URL}} for the Base64 encoded target link.' },
                        'socialLinks.youtube': { description: 'Footer and About page YouTube URL.' },
                        'socialLinks.discord': { description: 'Footer and About page Discord URL.' },
                        'socialLinks.github': { description: 'Footer and About page GitHub URL.' },
                        'socialLinks.twitter': { description: 'Footer and About page X/Twitter URL.' },
                        'socialLinks.linkedin': { description: 'Footer and About page LinkedIn URL.' },
                        'socialLinks.reddit': { description: 'Footer and About page Reddit URL.' },
                        'socialLinks.instagram': { description: 'Footer and About page Instagram URL.' },
                        'socialLinks.facebook': { description: 'Footer and About page Facebook URL.' },
                        'socialLinks.threads': { description: 'Footer and About page Threads URL.' },
                        'socialLinks.gravatar': { description: 'Footer and About page Gravatar URL.' }
                    }
                }
            },
            {
                resource: Subscriber,
                options: {
                    navigation: systemNav,
                    listProperties: ['email', 'isSubscribed', 'source', 'createdAt'],
                }
            },
            {
                resource: NewsletterCampaign,
                options: {
                    navigation: systemNav,
                    listProperties: ['subject', 'audience', 'template', 'status', 'sentCount', 'createdAt'],
                    showProperties: ['subject', 'template', 'audience', 'content', 'callToActionText', 'callToActionUrl', 'status', 'sentCount', 'createdAt'],
                    editProperties: ['subject', 'template', 'audience', 'content', 'callToActionText', 'callToActionUrl', 'status'],
                    properties: {
                        content: { type: 'richtext', description: 'The main body of the email. HTML is supported.' },
                        audience: { description: 'WARNING: Selecting anything other than "test-admin-only" will send emails when status is changed to "sending".' }
                    },
                    actions: {
                        edit: {
                            after: async (response, request, context) => {
                                if (request.method === 'post' && request.payload.status === 'sending' && context.record.params.status === 'draft') {
                                    const { processNewsletterCampaign } = require('../utils/mailer');
                                    processNewsletterCampaign(context.record.params._id);
                                    response.notice = { message: 'Campaign queued for sending.', type: 'success' };
                                }
                                return response;
                            }
                        }
                    }
                }
            },
            {
                resource: AutomatedCampaign,
                options: {
                    navigation: systemNav,
                    listProperties: ['title', 'targetGroup', 'scheduledDate', 'status'],
                    properties: { notificationMessage: { type: 'textarea' } }
                }
            },
            {
                resource: ApiLimit,
                options: {
                    navigation: systemNav,
                    listProperties: ['service', 'metric', 'period', 'limit', 'unit', 'used', 'enabled', 'autoDisabled', 'windowEnd'],
                    editProperties: ['service', 'metric', 'period', 'limit', 'unit', 'resetDay', 'rolling', 'trackingOnly', 'enabled', 'autoDisableOnError', 'autoDisabled'],
                    showProperties: ['service', 'metric', 'period', 'limit', 'unit', 'resetDay', 'rolling', 'trackingOnly', 'used', 'enabled', 'autoDisableOnError', 'autoDisabled', 'disabledReason', 'windowStart', 'windowEnd', 'lastErrorAt', 'updatedAt'],
                    properties: {
                        service: { description: 'Lowercase provider key, for example deepl.' },
                        metric: { description: 'The measured resource, for example requests, emails, or bandwidth.' },
                        period: { description: 'Usage window. Current windows reset automatically in UTC.' },
                        unit: { description: 'Unit displayed for this limit.' },
                        resetDay: { description: 'Monthly reset day, from 1 to 28. Used by providers with a non-first-day billing cycle.' },
                        rolling: { description: 'Informational flag for provider windows that roll continuously.' },
                        trackingOnly: { description: 'Plan-only limit. It is recorded for administration but does not block application requests.' },
                        limit: { description: 'Maximum units for the current window, such as characters.' },
                        enabled: { description: 'Manual master switch for this provider.' },
                        autoDisableOnError: { description: 'Lock requests until the window resets after a provider error.' },
                        used: { isVisible: { list: true, show: true, edit: false, filter: true } },
                        autoDisabled: { description: 'Set false to clear an automatic lock after resolving the provider issue.' },
                        disabledReason: { isVisible: { list: false, show: true, edit: false, filter: false } },
                        windowStart: { isVisible: { list: false, show: true, edit: false, filter: false } },
                        windowEnd: { isVisible: { list: true, show: true, edit: false, filter: true } },
                        lastErrorAt: { isVisible: { list: false, show: true, edit: false, filter: false } }
                    }
                }
            },
            {
                resource: VpnCache,
                options: {
                    navigation: systemNav,
                    listProperties: ['ip', 'isVpn', 'visitCount', 'firstSeenAt', 'lastVisitedAt', 'updatedAt'],
                    editProperties: [],
                    showProperties: [
                        'ip', 'isVpn', 'visitCount', 'firstSeenAt', 'lastVisitedAt', 'createdAt', 'updatedAt',
                        'security.vpn', 'security.proxy', 'security.tor', 'security.relay',
                        'location.city', 'location.region', 'location.country', 'location.continent',
                        'location.region_code', 'location.country_code', 'location.continent_code',
                        'location.latitude', 'location.longitude', 'location.time_zone', 'location.is_in_european_union',
                        'network.network', 'network.autonomous_system_number', 'network.autonomous_system_organization',
                        'rawResponse'
                    ],
                    actions: {
                        new: { isAccessible: false },
                        edit: { isAccessible: false },
                        delete: { isAccessible: false }
                    }
                }
            },
            {
                resource: TranslationCache,
                options: {
                    navigation: systemNav,
                    listProperties: ['originalText', 'targetLanguage', 'translatedText'],
                    showProperties: ['originalText', 'targetLanguage', 'translatedText'],
                    properties: {
                        originalText: { type: 'textarea' },
                        translatedText: { type: 'textarea' }
                    },
                    actions: {
                        new: { isAccessible: false }
                    }
                }
            },
            {
                resource: AIKnowledge,
                options: {
                    navigation: systemNav,
                    listProperties: ['topic', 'keywords', 'isActive', 'updatedAt'],
                    showProperties: ['topic', 'keywords', 'response', 'isActive', 'createdAt', 'updatedAt'],
                    editProperties: ['topic', 'keywords', 'response', 'isActive'],
                    properties: {
                        keywords: { type: 'textarea', description: 'Comma-separated keywords or search triggers.' },
                        response: { type: 'richtext', description: 'Rich-text formatted response provided by the AI assistant.' }
                    }
                }
            },
            {
                resource: SiteEvent,
                options: {
                    navigation: systemNav,
                    titleProperty: 'title',
                    listProperties: ['title', 'countryCode', 'durationType', 'startDate', 'endDate', 'effectType', 'repeatYearly', 'isActive'],
                    filterProperties: ['title', 'countryCode', 'effectType', 'isGlobalEvent', 'isActive'],
                    showProperties: ['title', 'slug', 'countryCode', 'countryName', 'durationType', 'startDate', 'endDate', 'repeatYearly', 'isGlobalEvent', 'headerText', 'logoColor', 'accentColor', 'effectType', 'emojiDecoration', 'isActive', 'priority', 'notes'],
                    editProperties: ['title', 'countryCode', 'countryName', 'durationType', 'startDate', 'endDate', 'repeatYearly', 'isGlobalEvent', 'headerText', 'logoColor', 'accentColor', 'effectType', 'emojiDecoration', 'isActive', 'priority', 'notes']
                }
            },
            {
                resource: SiteReview,
                options: {
                    navigation: communityNav,
                    listProperties: ['authorName', 'rating', 'platformFocus', 'title', 'status', 'verifiedMember', 'createdAt'],
                    showProperties: ['authorName', 'rating', 'platformFocus', 'title', 'comment', 'wouldRecommend', 'helpfulCount', 'status', 'staffReply.text', 'staffReply.repliedBy'],
                    editProperties: ['status', 'staffReply.text', 'staffReply.repliedBy', 'rating', 'platformFocus']
                }
            },
            {
                resource: MailboxMessage,
                options: {
                    navigation: moderationNav,
                    titleProperty: 'subject',
                    listProperties: ['mailboxChannel', 'fromEmail', 'toEmail', 'subject', 'status', 'sourceProvider', 'createdAt'],
                    showProperties: ['mailboxChannel', 'fromEmail', 'fromName', 'toEmail', 'subject', 'textBody', 'aiAnalysis.intent', 'aiAnalysis.summary', 'status', 'r2RawEmailKey', 'd1ThreadId', 'createdAt'],
                    editProperties: ['mailboxChannel', 'status']
                }
            },
            {
                resource: EmailLog,
                options: {
                    navigation: systemNav,
                    listProperties: ['direction', 'category', 'to', 'subject', 'status', 'provider', 'createdAt'],
                    showProperties: ['direction', 'category', 'to', 'from', 'subject', 'textPreview', 'status', 'provider', 'providerMessageId', 'errorMessage', 'triggeredBy', 'createdAt'],
                    actions: {
                        new: { isAccessible: false },
                        edit: { isAccessible: false }
                    }
                }
            }
        ] 
    };
    const adminJs = new AdminJS(adminJsOptions);
    const adminRouter = AdminJSExpress.buildRouter(adminJs);
    
    return adminRouter;
}

module.exports = createAdminRouter;