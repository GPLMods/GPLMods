const mongoose = require('mongoose');
const { Schema } = mongoose;

const FileSchema = new Schema({
    name: { type: String, required: function() { return !this.isVariant && this.status !== 'processing' && this.status !== 'draft'; } },
    slug: { 
        type: String, 
        lowercase: true,
        trim: true,
    },
    version: { type: String, required: function() { return !this.isVariant && this.status !== 'processing' && this.status !== 'draft'; } },
    modDescription: { type: String, required: function() { return !this.isVariant && this.status !== 'processing' && this.status !== 'draft'; } },
    modFeatures: { type: String, required: function() { return !this.isVariant && this.status !== 'processing' && this.status !== 'draft'; } },
    officialDescription: { type: String },
    whatsNew: { type: String },
    importantNote: { type: String, trim: true },

    ageRating: {
        type: String,
        enum:['NA', '3+', '7+', '12+', '16+', '18+'],
        default: 'NA'
    },
    
    iconKey: { type: String, required: function() { return !this.isVariant && this.status !== 'processing' && this.status !== 'draft'; } },
    screenshotKeys: { type: [String], required: function() { return !this.isVariant && this.status !== 'processing' && this.status !== 'draft'; } },
    videoUrl: { type: String }, 
    directDownloadUrl: { type: String, trim: true },
    iosPackageId: { type: String, trim: true },   
    fileKey: { type: String, required: function() { return !this.externalDownloadUrl && this.status !== 'processing'; } }, 
    
    externalDownloadUrl: { type: String, trim: true },
    customAdLink: { type: String, trim: true },
    manualFileScanUrl: { type: String, trim: true },
    manualSiteScanUrl: { type: String, trim: true },
    alternativeLinks:[{
        providerName: { type: String, required: true },
        url: { type: String, required: true }
    }],

    // Multi-architecture iOS DEB builds (Rootful arm, Rootless arm64, RootHide arm64e)
    debArchBuilds: [{
        arch: { type: String, enum: ['arm', 'arm64', 'arm64e'], required: true },
        label: { type: String, trim: true, default: '' },
        fileKey: { type: String, trim: true, default: '' },
        fileSize: { type: Number, default: 0 },
        originalFilename: { type: String, trim: true, default: '' },
        externalDownloadUrl: { type: String, trim: true, default: '' },
        directDownloadUrl: { type: String, trim: true, default: '' },
        alternativeLinks: [{
            providerName: { type: String, required: true },
            url: { type: String, required: true }
        }]
    }],

    isMultiPart: {
        type: Boolean,
        default: false
    },
    downloadParts: [{
        partName: { type: String, required: true },
        partUrl: { type: String, required: true },
        mirror1Provider: { type: String, trim: true },
        mirror1Url: { type: String, trim: true },
        mirror2Provider: { type: String, trim: true },
        mirror2Url: { type: String, trim: true },
        directAdminLink: { type: String, trim: true },
        manualFileScanUrl: { type: String, trim: true },
        manualSiteScanUrl: { type: String, trim: true },
        partVirusTotalId: { type: String, trim: true },
        partVirusTotalScanDate: { type: Date },
        partVirusTotalPositiveCount: { type: Number, default: 0 },
        partVirusTotalTotalScans: { type: Number, default: 0 }
    }],
    installationInstructions: {
        type: String,
        default: 'Extract all parts into the same folder and run the installer.'
    },

    category: { type: String, required: function() { return !this.isVariant && this.status !== 'processing' && this.status !== 'draft'; }, enum:['windows', 'android', 'ios-jailed', 'ios-jailbroken', 'wordpress', 'n/a'] },
    license: {
        type: Schema.Types.ObjectId,
        ref: 'License',
        default: null
    },
    subCategory: { type: String },
    platforms: { type: [String], required: function() { return !this.isVariant && this.status !== 'processing' && this.status !== 'draft'; } },
    tags: { type: [String] },
    dynamicKeywords: { type: [String], default: [] },
    keywordsLastFetchedAt: { type: Date, default: null },
    architectures: { 
        type: [String], 
        default:[] 
    },
    minOsVersion: { 
        type: String, 
        trim: true,
        default: ''
    },

    // Platform Specific Requirement Flags
    requiresRoot: { type: Boolean, default: false },
    requiresDevMode: { type: Boolean, default: false },
    isTweakConvertible: { type: Boolean, default: false },
    tweakConversionModes: { type: [String], default: [] },
    isRootHideCompatible: { type: Boolean, default: false },
    primaryDebArch: { type: String, enum: ['', 'arm', 'arm64', 'arm64e'], default: '' },
    requiresDependencies: { type: Boolean, default: false },
    requiresDisableAntivirus: { type: Boolean, default: false },

    fileSize: { type: Number, required: function() { return !this.externalDownloadUrl && this.status !== 'processing'; }, default: 0 },
    originalFilename: { type: String, required: function() { return !this.externalDownloadUrl && this.status !== 'processing'; }, default: 'External File' },
    uploader: { type: String, default: "GPL Community" },
    developer: {
        type: String,
        trim: true,
        default: 'N/A'
    },

    isLatestVersion: {
        type: Boolean,
        default: true
    },
    isUpdate: {
        type: Boolean,
        default: false
    },
    parentFile: {
        type: Schema.Types.ObjectId,
        ref: 'File',
        default: null
    },
    olderVersions: [{
        type: Schema.Types.ObjectId,
        ref: 'File'
    }],
    
    isVariant: {
        type: Boolean,
        default: false
    },
    masterFile: {
        type: Schema.Types.ObjectId,
        ref: 'File',
        default: null
    },
    variants: [{
        type: Schema.Types.ObjectId,
        ref: 'File'
    }],
    
    downloads: { type: Number, default: 0 },
    averageRating: { 
        type: Number, 
        default: 0 
    },
    views: { 
        type: Number, 
        default: 0 
    },
    viewedBy: [{ 
        type: mongoose.Schema.Types.ObjectId, 
        ref: 'User' 
    }],
    downloadedBy: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
    ratingCount: { 
        type: Number, 
        default: 0 
    },
    whitelistCount: {
        type: Number,
        default: 0
    },

    workingVoteCount: {
        type: Number,
        default: 0
    },
    notWorkingVoteCount: {
        type: Number,
        default: 0
    },
    votedWorkingBy: [{
        type: Schema.Types.ObjectId,
        ref: 'User'
    }],
    votedNotWorkingBy: [{
        type: Schema.Types.ObjectId,
        ref: 'User'
    }],

    certification: {
        type: String,
        enum:['none', 'certified', 'community-tested'],
        default: 'none'
    },
    isEditorsChoice: {
        type: Boolean,
        default: false
    },
    editorsChoiceDescription: {
        type: String,
        trim: true
    },

    status: {
        type: String,
        enum: ['processing', 'pending', 'live', 'rejected', 'draft'], 
        default: 'pending'
    },
    rejectionReason: {
        type: String,
        trim: true
    },
    showInSitemap: {
        type: Boolean,
        default: true
    },
    showInRepo: {
        type: Boolean,
        default: true
    },
    virusTotalScanDate: {
        type: Date
    },
    virusTotalPositiveCount: {
        type: Number,
        default: 0
    },
    virusTotalTotalScans: {
        type: Number,
        default: 0
    },

    virusTotalAnalysisId: { type: String },
    virusTotalId: { type: String },
    themeMusic: { type: String, default: null },

    // DMCA Takedown & Temporary Promotion fields
    isDmcaHidden: {
        type: Boolean,
        default: false
    },
    dmcaReportId: {
        type: Schema.Types.ObjectId,
        ref: 'Dmca',
        default: null
    },
    dmcaHiddenAt: {
        type: Date,
        default: null
    },
    temporaryPromotedVariantId: {
        type: Schema.Types.ObjectId,
        ref: 'File',
        default: null
    },

    // Paid / Promoted Promotion (GPLMods Promote Engine)
    isPromoted: {
        type: Boolean,
        default: false,
        index: true
    },
    promotedUntil: {
        type: Date,
        default: null,
        index: true
    },
    promotionTier: {
        type: String,
        enum: ['standard', 'featured', 'spotlight'],
        default: 'standard'
    },
    googleIndexedAt: {
        type: Date,
        default: null,
        index: true
    },
    googleIndexStatus: {
        type: String,
        default: null
    },
    reactions: [{
        emoji: { type: String, required: true },
        users: [{ type: Schema.Types.ObjectId, ref: 'User' }]
    }]
}, {
    timestamps: true
}); 

FileSchema.methods.getStorageKey = function(assetType, options = {}) {
    const { getModStorageKey } = require('../../utils/storagePaths');
    return getModStorageKey({
        category: this.category,
        modName: this.name || options.modName,
        uploader: this.uploader || options.uploader,
        uploaderEmail: options.uploaderEmail,
        isVariant: Boolean(this.isVariant),
        variantId: this.isVariant ? this._id : null,
        assetType: assetType,
        screenshotIndex: options.screenshotIndex,
        originalFilename: options.originalFilename,
        version: this.version || options.version
    });
};

module.exports = mongoose.model('File', FileSchema);
