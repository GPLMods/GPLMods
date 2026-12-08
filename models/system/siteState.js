const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const SiteStateSchema = new Schema({
    profileName: {
        type: String,
        default: 'Primary Production Profile',
        trim: true
    },
    isEnabled: {
        type: Boolean,
        default: false,
        index: true
    },
    singletonId: {
        type: String,
        default: () => 'profile-' + new mongoose.Types.ObjectId().toString(),
        index: true
    },
    status: {
        type: String,
        enum: ['online', 'maintenance', 'unavailable', 'coming-soon'],
        default: 'online'
    },
    targetAudience: {
        type: String,
        enum: ['all-users', 'guests-only', 'members-only', 'specific-user'],
        default: 'all-users'
    },
    targetUsername: {
        type: String,
        trim: true
    },
    maintenanceTitle: { type: String, default: 'Under Maintenance' },
    maintenanceMessage: { type: String, default: 'GPL Mods is currently down for scheduled maintenance. We will be back online shortly. Thank you for your patience!' },
    unavailableTitle: { type: String, default: 'Service Temporarily Unavailable' },
    unavailableMessage: { type: String, default: 'This specific service or page is currently unavailable. Please check back later.' },
    // --- STATUS LABELS & CUSTOM STATUS NAME ---
    customStatusName: { type: String, default: '', trim: true },
    currentStatusLabel: { type: String, default: '', trim: true },

    // --- DYNAMIC COMING SOON CONFIGURATION ---
    comingSoonTitle: { type: String, default: 'Something Awesome is Coming Soon' },
    comingSoonMessage: { type: String, default: "We're working hard to bring you a new and exciting feature. Stay tuned for the big reveal!" },
    comingSoonMessages: [{ type: String, trim: true }],
    comingSoonCustomText: { type: String, default: 'Feature is currently under development. Stay tuned for official announcements!' },
    comingSoonEnableTimer: { type: Boolean, default: true },
    comingSoonTimeType: {
        type: String,
        enum: ['countdown', 'date', 'flexible', 'unknown'],
        default: 'countdown'
    },
    comingSoonTimeframeText: { type: String, default: '', trim: true },
    comingSoonLaunchDate: { type: Date, default: () => new Date(Date.now() + 30 * 24 * 60 * 60 * 1000) },
    comingSoonAllowedRoles: [{ type: String, trim: true }],
    comingSoonAllowedUsers: [{ type: String, trim: true }],
    comingSoonTargetRoles: [{ type: String, trim: true }],
    comingSoonAutoPublishOnTimerEnd: { type: Boolean, default: true },

    // --- PATH-SPECIFIC COMING SOON ENGINE ---
    comingSoonPaths: [{
        pathPattern: { type: String, default: '', trim: true },
        title: { type: String, default: 'Coming Soon' },
        message: { type: String, default: '' },
        messages: [{ type: String, trim: true }],
        customText: { type: String, default: '' },
        timeType: {
            type: String,
            enum: ['countdown', 'date', 'flexible', 'unknown'],
            default: 'countdown'
        },
        timeframeText: { type: String, default: '', trim: true },
        launchDate: { type: Date, default: null },
        allowedRoles: [{ type: String, trim: true }],
        allowedUsers: [{ type: String, trim: true }],
        targetRoles: [{ type: String, trim: true }],
        autoPublishOnTimerEnd: { type: Boolean, default: true },
        enabled: { type: Boolean, default: true }
    }],
    enableAutomationEngine: {
        type: Boolean,
        default: false
    },
    enableLinkvertise: {
        type: Boolean,
        default: true
    },
    adsEnabled: {
        type: Boolean,
        default: true
    },
    customHeadAdCode: {
        type: String,
        default: ''
    },
    customBodyAdCode: {
        type: String,
        default: ''
    },
    popunderScriptUrl: {
        type: String,
        default: 'https://expensive-pollution.com/cmDA9.6-bm2N5/lkSoWJQB9YNVjDkO2/O-Dpk_yLMcSH0i2IOXTeYA4nOCTsIu1i'
    },
    popunderDirectUrl: {
        type: String,
        default: 'https://motionless-bus.com/b/3BVS0RP.3ipOv/bMm_V/JLZlDK0b3WNDjAg/wqOJDvQx1/LzTacG2hO-DRAq4kNCDTkg'
    },
    vastAdTagUrl: {
        type: String,
        default: 'https://expensive-pollution.com/d/m/F/z.dCGoNrvoZ/GiUP/VePmo9GuEZ/U-lpkUP_TxY/5SN/jvgC5aMjj/kKtfNkjQkv2wOhDUkezHMzwz'
    },
    vastImaTagUrl: {
        type: String,
        default: 'https://expensive-pollution.com/dRm.FMzhd/GqNAvwZYGjUg/ce/mK9/uHZRUQlqkmPgTWYL5zNSjEgA5qMrjhk/tNN/jCkS2gO/DBk/zxM/yCZ/szacW/1Cp_dkDT0uxX'
    },
    adsTxtContent: {
        type: String,
        default: ''
    },
    linkvertiseId: {
        type: String,
        default: '5373913'
    },
    adNetworkBaseUrl: {
        type: String,
        default: 'https://link-to.net/{{ID}}/dynamic?r={{URL}}'
    },
    socialLinks: {
        youtube: { type: String, default: 'https://youtube.com/@gplmods', trim: true },
        discord: { type: String, default: 'https://discord.gg/d7FEDp4vm', trim: true },
        github: { type: String, default: 'https://github.com/GPLMods-Team', trim: true },
        twitter: { type: String, default: 'https://x.com/GPLMods', trim: true },
        linkedin: { type: String, default: 'https://in.linkedin.com/in/gpl-mods-05a22a403', trim: true },
        reddit: { type: String, default: 'https://www.reddit.com/user/GPLMods', trim: true },
        instagram: { type: String, default: 'https://www.instagram.com/gplmods', trim: true },
        facebook: { type: String, default: 'https://www.facebook.com/profile.php?id=61572148715492', trim: true },
        threads: { type: String, default: 'https://threads.net/gplmods', trim: true },
        gravatar: { type: String, default: 'https://gravatar.com/theoristcandid03a1c47c5b', trim: true }
    },
    weeklyPlaylist: [{
        title: { type: String },
        src: { type: String }
    }],
    enableGeminiChatbot: {
        type: Boolean,
        default: true
    },
    geminiHiddenPages: [{
        type: String,
        trim: true
    }],
    debuggerHourlyKey: {
        type: String,
        default: null
    },
    debuggerHourlyKeyExpiresAt: {
        type: Date,
        default: null
    },
    debuggerMasterKey: {
        type: String,
        default: 'T1BBZG1pbkAyMDI2'
    },
    enableDevtoolProtection: {
        type: Boolean,
        default: true
    },
    cloudflareCdn: {
        enabled: { type: Boolean, default: true },
        workerUrl: { type: String, default: 'https://ios-api-cach.gplmodsofficial.workers.dev' },
        purgeSecret: { type: String, default: 'gplmods-dns-secret' },
        lastPurgedAt: { type: Date, default: null },
        status: { type: String, default: 'connected' }
    },
    imageFallback: {
        fallbackBaseUrl: { type: String, default: 'https://gplmods.great-site.net' },
        circuitBreakerActive: { type: Boolean, default: false },
        totalFailoversCount: { type: Number, default: 0 },
        lastFailoverAt: { type: Date, default: null }
    },
    downloadPagePlatformDocs: {
        android: { type: Schema.Types.ObjectId, ref: 'DocPage', default: null },
        ios: { type: Schema.Types.ObjectId, ref: 'DocPage', default: null },
        'ios-jailed': { type: Schema.Types.ObjectId, ref: 'DocPage', default: null },
        'ios-jailbroken': { type: Schema.Types.ObjectId, ref: 'DocPage', default: null },
        windows: { type: Schema.Types.ObjectId, ref: 'DocPage', default: null },
        wordpress: { type: Schema.Types.ObjectId, ref: 'DocPage', default: null }
    },
    // --- OWNER SERVICE UNAVAILABILITY ENGINE (Applies to all users, admins, etc. Only Owner bypasses) ---
    unavailableServices: {
        downloads: {
            enabled: { type: Boolean, default: false },
            title: { type: String, default: 'Downloads Temporarily Unavailable' },
            message: { type: String, default: 'Mod downloads are temporarily suspended for routine maintenance. Please check back shortly.' }
        },
        uploads: {
            enabled: { type: Boolean, default: false },
            title: { type: String, default: 'Uploads Temporarily Unavailable' },
            message: { type: String, default: 'Mod submissions and uploads are temporarily closed. Please check back later.' }
        },
        registration: {
            enabled: { type: Boolean, default: false },
            title: { type: String, default: 'Registration Temporarily Closed' },
            message: { type: String, default: 'New user registrations are temporarily paused. Existing accounts can still log in.' }
        },
        community: {
            enabled: { type: Boolean, default: false },
            title: { type: String, default: 'Community Features Temporarily Unavailable' },
            message: { type: String, default: 'Clubs, reviews, ratings, and comments are currently in maintenance mode.' }
        },
        iosStore: {
            enabled: { type: Boolean, default: false },
            title: { type: String, default: 'iOS DNS & Store Temporarily Unavailable' },
            message: { type: String, default: 'The iOS signing certificates and DNS service endpoints are temporarily offline.' }
        },
        adminPanel: {
            enabled: { type: Boolean, default: false },
            title: { type: String, default: 'Admin Panel Unavailable' },
            message: { type: String, default: 'The Admin Panel is temporarily closed for maintenance by the Site Owner.' }
        },
        customList: [{
            serviceName: { type: String, default: '' },
            pathPattern: { type: String, default: '' },
            title: { type: String, default: 'Service Temporarily Unavailable' },
            message: { type: String, default: 'This specific service is temporarily unavailable. Please check back later.' },
            enabled: { type: Boolean, default: true }
        }]
    },
    // Email Provider Routing (Resend primary + SMTP2GO backup)
    emailProviderMode: {
        type: String,
        enum: ['auto', 'resend', 'smtp2go', 'smtp2go_primary'],
        default: 'auto'
    },
    resendFromAddress: {
        type: String,
        default: '',
        trim: true
    }
}, { timestamps: true });

// Ensure ONLY ONE SiteState profile can have isEnabled = true at any time.
SiteStateSchema.pre('save', async function (next) {
    try {
        if (!this.profileName || !this.profileName.trim()) {
            this.profileName = this.singletonId === 'master-state' ? 'Primary Production Profile' : 'Named Site State';
        }
        if (this.isEnabled === true) {
            await this.constructor.updateMany(
                { _id: { $ne: this._id }, isEnabled: true },
                { $set: { isEnabled: false } }
            );
        }
        next();
    } catch (err) {
        next(err);
    }
});

SiteStateSchema.statics.getActiveState = async function () {
    let active = await this.findOne({ isEnabled: true });
    if (active) return active;
    active = await this.findOne({ singletonId: 'master-state' });
    if (active) {
        active.isEnabled = true;
        await active.save();
        return active;
    }
    active = await this.findOne().sort({ updatedAt: -1 });
    if (active) {
        active.isEnabled = true;
        await active.save();
        return active;
    }
    return await new this({
        profileName: 'Primary Production Profile',
        singletonId: 'master-state',
        isEnabled: true
    }).save();
};

module.exports = mongoose.model('SiteState', SiteStateSchema);
