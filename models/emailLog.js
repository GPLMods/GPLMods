const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const EmailLogSchema = new Schema({
    direction: {
        type: String,
        enum: ['outbound', 'inbound', 'auto-reply', 'verification'],
        default: 'outbound'
    },
    category: {
        type: String,
        enum: [
            'verification',
            '2fa',
            'password-reset',
            'security-alert',
            'support-confirmation',
            'dmca-confirmation',
            'admin-reply',
            'ai-reply',
            'auto-reply',
            'newsletter',
            'subscription',
            'custom',
            'system'
        ],
        default: 'system'
    },
    to: [{
        type: String,
        trim: true
    }],
    from: {
        type: String,
        trim: true,
        default: ''
    },
    subject: {
        type: String,
        trim: true,
        default: ''
    },
    textPreview: {
        type: String,
        default: ''
    },
    htmlBody: {
        type: String,
        default: ''
    },
    status: {
        type: String,
        enum: ['sent', 'failed', 'queued', 'received'],
        default: 'sent'
    },
    provider: {
        type: String,
        enum: ['resend', 'smtp2go', 'cloudflare-worker', 'cloudflare-email-routing', 'improvmx', 'internal'],
        default: 'resend'
    },
    providerMessageId: {
        type: String,
        default: ''
    },
    errorMessage: {
        type: String,
        default: ''
    },
    triggeredBy: {
        type: String,
        default: 'system'
    },
    relatedUser: {
        type: Schema.Types.ObjectId,
        ref: 'User',
        default: null
    },
    metadata: {
        type: Schema.Types.Mixed,
        default: {}
    }
}, { timestamps: true });

EmailLogSchema.index({ createdAt: -1 });
EmailLogSchema.index({ category: 1, status: 1 });
EmailLogSchema.index({ to: 1 });

module.exports = mongoose.model('EmailLog', EmailLogSchema);
