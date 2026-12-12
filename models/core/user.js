const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const Schema = mongoose.Schema;

const UserSchema = new Schema({
    username: {
        type: String,
        required: true,
        unique: true,
        trim: true
    },
    email: {
        type: String,
        required: true,
        unique: true,
        trim: true,
        lowercase: true
    },
    password: {
        type: String,
        required: false
    },
    googleId: {
        type: String
    },
    githubId: {
        type: String
    },
    microsoftId: {
        type: String
    },
    role: {
        type: String,
        enum: ['member', 'distributor', 'support', 'admin', 'owner', 'bot'],
        default: 'member'
    },
    isBot: {
        type: Boolean,
        default: false
    },
    isToolAccount: {
        type: Boolean,
        default: false
    },
    botCategory: {
        type: String,
        enum: ['', 'automation', 'tool', 'crawler', 'ai', 'moderation', 'sync'],
        default: ''
    },
    isBanned: {
        type: Boolean,
        default: false
    },
    banReason: {
        type: String,
        trim: true,
        default: ''
    },
    membership: {
        type: String,
        enum: ['free', 'lite', 'plus', 'premium', 'developer', 'GPLLite', 'GPLPlus', 'GPLDeveloper'],
        default: 'free'
    },
    membershipExpiresAt: {
        type: Date
    },
    subscriptionId: {
        type: String
    },
    membershipPlan: {
        type: String
    },
    autoRenew: {
        type: Boolean,
        default: true
    },
    scheduledPlanChange: {
        targetPlan: { type: String },
        targetTier: { type: String },
        effectiveDate: { type: Date }
    },
    lastRefundAt: {
        type: Date
    },
    membershipCancelledAt: {
        type: Date
    },
    referralCode: {
        type: String,
        unique: true,
        sparse: true
    },
    referredBy: {
        type: Schema.Types.ObjectId,
        ref: 'User'
    },
    referralCount: {
        type: Number,
        default: 0
    },
    profileImageKey: {
        type: String
    },
    currentSessionId: {
        type: String
    },
    bio: {
        type: String,
        trim: true,
        maxlength: 250
    },
    dateOfBirth: {
        type: Date
    },
    lastSeen: {
        type: Date,
        default: Date.now
    },
    whitelist: {
        type: [Schema.Types.ObjectId],
        ref: 'File',
        default:[]
    },
    following: [{
        type: Schema.Types.ObjectId,
        ref: 'User'
    }],
    followers: [{
        type: Schema.Types.ObjectId,
        ref: 'User'
    }],
    trackedCreators: [{
        creator: {
            type: Schema.Types.ObjectId,
            ref: 'User',
            required: true
        },
        trackType: {
            type: String,
            enum: ['uploads', 'updates', 'both'],
            default: 'both'
        },
        trackedAt: {
            type: Date,
            default: Date.now
        }
    }],
    isVerified: {
        type: Boolean,
        default: false
    },
    isVerifiedAccount: {
        type: Boolean,
        default: false
    },
    verifiedBadgeText: {
        type: String,
        trim: true,
        default: 'Verified Mod Distributor'
    },
    country: {
        type: String,
        trim: true,
        default: ''
    },
    contributorDevOfferClaimed: {
        type: Boolean,
        default: false
    },
    contributorDevOfferClaimedAt: {
        type: Date,
        default: null
    },
    forumPoints: {
        type: Number,
        default: 0
    },
    organizationName: { type: String },
    socialLinks: {
        telegram: { type: String, trim: true },
        discord: { type: String, trim: true },
        website: { type: String, trim: true },
        youtube: { type: String, trim: true },
        github: { type: String, trim: true },
        twitter: { type: String, trim: true },
        linkedin: { type: String, trim: true },
        reddit: { type: String, trim: true },
        instagram: { type: String, trim: true },
        facebook: { type: String, trim: true },
        threads: { type: String, trim: true },
        gravatar: { type: String, trim: true },
        whatsapp: { type: String, trim: true }
    },
    // Custom Work Email Fields (ImprovMX)
    customEmailAlias: { 
        type: String, 
        trim: true 
    },
    hasSmtpAccess: { 
        type: Boolean, 
        default: false 
    },
    verificationOtp: {
        type: String
    },
    isSubscribedToNewsletter: {
        type: Boolean,
        default: false
    },
    otpExpires: {
        type: Date
    },
    activeSessionId: {
        type: String
    },
    passwordResetToken: {
        type: String
    },
    passwordResetExpires: {
        type: Date
    },
    safetyEmailsEnabled: {
        type: Boolean,
        default: false
    },
    loginAlertEmailsEnabled: {
        type: Boolean,
        default: false
    },
    failedLoginAlertEmailsEnabled: {
        type: Boolean,
        default: false
    },
    autoSaveEnabled: {
        type: Boolean,
        default: false
    },
    // Undefined means "use the age-based default". Once changed in Settings,
    // this stores the member's explicit preference.
    hideAdultContent: {
        type: Boolean,
        default: undefined
    },
    globalCouncil: {
        type: Boolean,
        default: false
    },
    viewVariants: {
        type: Boolean,
        default: false
    },
    notificationSettings: {
        enabled: { type: Boolean, default: true },
        newUploads: { type: Boolean, default: true },
        clubUpdates: { type: Boolean, default: true },
        adminMessages: { type: Boolean, default: true },
        soundEnabled: { type: Boolean, default: true }
    },
    readAnnouncementIds: [{
        type: Schema.Types.ObjectId,
        ref: 'Announcement'
    }],
    lastVisitedFollowingAt: {
        type: Date,
        default: null
    },
    lastVisitedClubsAt: {
        type: Date,
        default: null
    },
    trackedCreators: [{
        creator: {
            type: Schema.Types.ObjectId,
            ref: 'User',
            required: true
        },
        trackType: {
            type: String,
            enum: ['uploads', 'updates', 'both'],
            default: 'both'
        },
        trackedAt: {
            type: Date,
            default: Date.now
        }
    }],
    failedLoginAttempts: {
        type: Number,
        default: 0
    },
    securityQuestions: [{
        question: { type: String, required: true },
        answerHash: { type: String, required: true }
    }],
    securityQuestionsEnabled: {
        type: Boolean,
        default: false
    },
    sessionVersion: {
        type: Number,
        default: 0
    },
    loginAlertTokens: [{
        token: { type: String, required: true },
        sessionId: String,
        deviceInfo: String,
        ipAddress: String,
        createdAt: { type: Date, default: Date.now },
        status: { type: String, enum: ['pending', 'verified', 'revoked'], default: 'pending' },
        respondedAt: { type: Date }
    }],
    deletionOtp: { type: String },
    deletionOtpExpires: { type: Date },
    lastVerificationEmailSentAt: { type: Date },
    autoVerifyRetrySent: { type: Boolean, default: false },
    lastDeletionEmailSentAt: { type: Date },
    lastPasswordResetEmailSentAt: { type: Date },
    last2faEmailSentAt: { type: Date },
    lastEmailSentAt: { type: Date },

    twoFactorEnabled: { type: Boolean, default: false },
    twoFactorMethod: { 
        type: String, 
        enum: ['none', 'email', 'totp', 'passkey', 'social'],
        default: 'none' 
    },
    twoFactorMethods: {
        type: [{
            type: String,
            enum: ['email', 'totp', 'passkey', 'social']
        }],
        validate: [val => val.length <= 3, '{PATH} exceeds the limit of 3 two-factor methods'],
        default: []
    },
    twoFactorSecret: { type: String },
    twoFactorRecoveryCodes: [{ type: String }],
    twoFactorSocialProvider: { 
        type: String, 
        enum: ['google', 'github', 'microsoft', 'none'], 
        default: 'none' 
    },
    passkey: {
        credentialID: String,
        credentialPublicKey: String,
        counter: Number,
        transports: [String]
    },
    passkeys: [{
        credentialID: String,
        credentialPublicKey: String,
        counter: Number,
        transports: [String]
    }],
    webAuthnChallenge: { type: String },
    musicSettings: {
        allowThemeMusic: { type: Boolean, default: true },
        autoPlayTheme: { type: Boolean, default: true }
    },
    themePreferences: {
        colorMode: {
            type: String,
            enum: ['dark', 'light', 'auto'],
            default: 'dark'
        },
        siteTheme: {
            type: String,
            enum: ['classic-gold', 'cyber-neon', 'emerald-matrix', 'crimson-obsidian', 'royal-amethyst', 'arctic-cobalt', 'custom'],
            default: 'classic-gold'
        },
        customTheme: {
            name: { type: String, trim: true, maxlength: 40, default: 'My Custom Theme' },
            accentColor: { type: String, trim: true, default: '#FFD700' },
            accentHoverColor: { type: String, trim: true, default: '#f5b800' },
            backgroundColor: { type: String, trim: true, default: '' },
            surfaceColor: { type: String, trim: true, default: '' },
            textColor: { type: String, trim: true, default: '' },
            bgPattern: {
                type: String,
                enum: ['none', 'circuit-grid', 'hex-mesh', 'dots-matrix', 'diagonal-stripes', 'carbon-weave', 'aurora-waves', 'custom-image'],
                default: 'none'
            },
            bgImageUrl: { type: String, trim: true, maxlength: 2048, default: '' },
            bgOpacity: { type: Number, min: 0.03, max: 0.85, default: 0.16 },
            bgSize: {
                type: String,
                enum: ['auto', 'cover', 'contain', 'tile-sm', 'tile-md', 'tile-lg'],
                default: 'tile-md'
            }
        }
    },

    // --- ADMIN-ASSIGNED PROFILE LOTTIE BADGES (MAX 3) ---
    profileLottieBadges: {
        type: [{
            animation: { type: String, trim: true, default: 'verified.json' },
            customAnimation: { type: String, trim: true, default: '' },
            title: { type: String, trim: true, default: 'Verified Badge' },
            description: { type: String, trim: true, default: 'Verified by GPL Mods Team' },
            color: { type: String, trim: true, default: '#FFD700' },
            order: { type: Number, default: 2 }
        }],
        validate: [val => val.length <= 3, '{PATH} exceeds the limit of 3 profile badges'],
        default: []
    },

    // --- CARD VERIFIED BADGE CONTROLS ---
    showCardVerifiedBadge: { type: Boolean, default: true },
    cardVerifiedBadgeOrder: { type: Number, default: 1 },

    // --- TWO-FACTOR AUTHENTICATION & ID CARD ---
    is2FAEnabled: { type: Boolean, default: false },
    cardId: { type: String, unique: true, sparse: true }, // 8-digit unique ID
    cardStatus: { type: String, enum: ['active', 'suspended', 'revoked'], default: 'active' },
    cardLoginToken: { type: String }, // Secure token for Private QR quick login
    cardMessage: { type: String, default: 'Welcome to my profile! Follow me for the best mods.' },
    cardBgUrl: { type: String, default: '' }, // Custom background image
    cardAvatarUrl: { type: String, default: '' }, // Custom card avatar image
    cardLastEdited: { type: Date }, // To enforce the 7-day cooldown
    cardCustomization: {
        brandName: { type: String, trim: true, default: '' },
        platform: { type: String, trim: true, default: '' },
        showEmail: { type: Boolean, default: false },
        emailType: { type: String, enum: ['account', 'custom'], default: 'account' },
        customEmail: { type: String, trim: true, default: '' },
        showPhone: { type: Boolean, default: false },
        phone: { type: String, trim: true, default: '' },
        showAge: { type: Boolean, default: false },
        customAge: { type: Number },
        showSocials: { type: Boolean, default: false },
        socials: [{
            platform: { type: String, trim: true, default: 'telegram' },
            handleOrUrl: { type: String, trim: true }
        }],
        customTagline: { type: String, trim: true, default: '' } // For owner custom text
    },

    // --- PER-USER AI CONTEXT & HISTORY PROFILE ---
    aiProfile: {
        recentTopics: [{ type: String }],
        lastPagePath: { type: String, default: '' },
        lastModViewed: { type: String, default: '' },
        preferredPlatform: { type: String, default: '' },
        totalInteractions: { type: Number, default: 0 },
        lastAiChatAt: { type: Date, default: null }
    }
}, { timestamps: true });

UserSchema.pre('save', async function() {
    if (!this.isModified('password')) {
        return;
    }
    const salt = await bcrypt.genSalt(10);
    this.password = await bcrypt.hash(this.password, salt);
});

UserSchema.methods.comparePassword = async function(candidatePassword) {
    return await bcrypt.compare(candidatePassword, this.password);
};

UserSchema.statics.adjustForumPoints = async function(userId, delta) {
    if (!userId || typeof delta !== 'number') return null;
    const user = await this.findById(userId);
    if (!user) return null;
    user.forumPoints = Math.max(0, (user.forumPoints || 0) + delta);
    await user.save();
    return user;
};

UserSchema.statics.awardForumPoints = function(userId, amount = 0) {
    return this.adjustForumPoints(userId, Math.max(0, amount));
};

UserSchema.statics.deductForumPoints = function(userId, amount = 0) {
    return this.adjustForumPoints(userId, -Math.abs(amount));
};

UserSchema.pre('save', async function() {
    if (typeof this.forumPoints === 'number' && this.forumPoints < 0) {
        this.forumPoints = 0;
    }
});

UserSchema.virtual('forumRank').get(function() {
    const pts = this.forumPoints || 0;
    if (pts >= 1000) return { name: 'Diamond Expert', color: '#003e54', lottie: 'level-5.json' };
    if (pts >= 500)  return { name: 'Platinum Expert', color: '#770087', lottie: 'level-4.json' };
    if (pts >= 250)  return { name: 'Gold Expert', color: '#FFD700', lottie: 'level-3.json' };
    if (pts >= 100)  return { name: 'Silver Expert', color: '#c0c0c0', lottie: 'level-2.json' };
    if (pts >= 25)   return { name: 'Bronze Member', color: '#cd7f32', lottie: 'level-1.json' };
    return { name: 'Novice', color: '#FFFFFF', lottie: null };
});

UserSchema.virtual('userCategory').get(function() {
    if (!this.isVerified) return 'unverified';
    if (this.role === 'owner') return 'owner';
    if (this.role === 'admin') return 'admin';
    if (this.role === 'distributor') return 'distributor';
    if (this.membership === 'premium') return 'premium';
    return 'members';
});

UserSchema.statics.findByCategory = function(categoryQuery) {
    const cat = (categoryQuery || '').toLowerCase();
    switch (cat) {
        case 'unverified':
            return this.find({ isVerified: false });
        case 'owner':
            return this.find({ role: 'owner' });
        case 'admin':
            return this.find({ role: { $in: ['admin', 'owner'] } });
        case 'distributor':
            return this.find({ role: 'distributor' });
        case 'premium':
            return this.find({ membership: 'premium', isVerified: true });
        case 'members':
        default:
            return this.find({ role: 'member', isVerified: true });
    }
};

UserSchema.virtual('storageBasePath').get(function() {
    const { getUserStorageBasePath } = require('../../utils/storagePaths');
    return getUserStorageBasePath(this);
});

UserSchema.methods.getUserAssetKey = function(assetType, originalFilename) {
    const { getUserAssetKey } = require('../../utils/storagePaths');
    return getUserAssetKey(this, assetType, originalFilename);
};

UserSchema.set('toObject', { virtuals: true });
UserSchema.set('toJSON', { virtuals: true });

module.exports = mongoose.model('User', UserSchema);
