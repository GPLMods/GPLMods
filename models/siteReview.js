const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const SiteReviewSchema = new Schema({
    user: {
        type: Schema.Types.ObjectId,
        ref: 'User',
        default: null
    },
    authorName: {
        type: String,
        required: true,
        trim: true,
        maxlength: 60
    },
    authorAvatar: {
        type: String,
        default: '/images/default-avatar.png'
    },
    verifiedMember: {
        type: Boolean,
        default: false
    },
    rating: {
        type: Number,
        required: true,
        min: 1,
        max: 5
    },
    platformFocus: {
        type: String,
        enum: ['overall', 'android', 'ios', 'windows', 'wordpress', 'support'],
        default: 'overall'
    },
    title: {
        type: String,
        required: true,
        trim: true,
        maxlength: 120
    },
    comment: {
        type: String,
        required: true,
        trim: true,
        maxlength: 1500
    },
    wouldRecommend: {
        type: Boolean,
        default: true
    },
    helpfulCount: {
        type: Number,
        default: 0
    },
    helpfulVoters: [{
        type: Schema.Types.ObjectId,
        ref: 'User'
    }],
    source: {
        type: String,
        enum: ['on-site', 'trustspot', 'trustpilot', 'community'],
        default: 'on-site'
    },
    status: {
        type: String,
        enum: ['published', 'pending', 'hidden'],
        default: 'published'
    },
    staffReply: {
        text: { type: String, trim: true, default: '' },
        repliedBy: { type: String, trim: true, default: '' },
        repliedAt: { type: Date }
    }
}, { timestamps: true });

SiteReviewSchema.index({ status: 1, createdAt: -1 });
SiteReviewSchema.index({ rating: -1 });

module.exports = mongoose.model('SiteReview', SiteReviewSchema);
