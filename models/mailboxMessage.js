const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const MailboxReplySchema = new Schema({
    senderRole: {
        type: String,
        enum: ['owner', 'admin', 'support', 'ai', 'system'],
        default: 'support'
    },
    senderName: {
        type: String,
        trim: true,
        default: 'GPL Mods Support'
    },
    fromEmail: {
        type: String,
        trim: true,
        default: ''
    },
    body: {
        type: String,
        required: true
    },
    isAiGenerated: {
        type: Boolean,
        default: false
    },
    sentVia: {
        type: String,
        enum: ['resend', 'smtp2go', 'cloudflare-worker', 'auto-template', 'internal'],
        default: 'resend'
    },
    messageId: {
        type: String,
        default: ''
    },
    sentAt: {
        type: Date,
        default: Date.now
    }
}, { _id: true });

const MailboxMessageSchema = new Schema({
    messageId: {
        type: String,
        trim: true,
        index: true
    },
    inReplyTo: {
        type: String,
        trim: true,
        default: ''
    },
    mailboxChannel: {
        type: String,
        enum: ['support', 'dmca', 'general', 'security', 'verification'],
        default: 'general',
        index: true
    },
    fromEmail: {
        type: String,
        required: true,
        trim: true,
        lowercase: true
    },
    fromName: {
        type: String,
        trim: true,
        default: ''
    },
    toEmail: {
        type: String,
        trim: true,
        lowercase: true,
        default: 'support@gplmods.webredirect.org'
    },
    subject: {
        type: String,
        trim: true,
        default: '(No Subject)'
    },
    textBody: {
        type: String,
        default: ''
    },
    htmlBody: {
        type: String,
        default: ''
    },
    attachments: [{
        name: String,
        contentType: String,
        size: Number,
        r2Key: String,
        url: String
    }],
    sourceProvider: {
        type: String,
        enum: ['cloudflare-email-routing', 'improvmx', 'ticket-bridge', 'dmca-bridge', 'manual', 'test'],
        default: 'cloudflare-email-routing'
    },
    aiAnalysis: {
        intent: { type: String, default: '' },
        sentiment: { type: String, default: 'neutral' },
        summary: { type: String, default: '' },
        suggestedReply: { type: String, default: '' },
        autoReplied: { type: Boolean, default: false },
        confidence: { type: Number, default: 0 },
        analyzedAt: { type: Date }
    },
    replies: [MailboxReplySchema],
    status: {
        type: String,
        enum: ['unread', 'read', 'replied', 'auto-replied', 'archived'],
        default: 'unread',
        index: true
    },
    linkedTicketId: {
        type: Schema.Types.ObjectId,
        ref: 'SupportTicket',
        default: null
    },
    linkedDmcaId: {
        type: Schema.Types.ObjectId,
        ref: 'Dmca',
        default: null
    },
    r2RawEmailKey: {
        type: String,
        default: ''
    },
    d1ThreadId: {
        type: String,
        default: ''
    }
}, { timestamps: true });

MailboxMessageSchema.index({ createdAt: -1 });
MailboxMessageSchema.index({ fromEmail: 1, mailboxChannel: 1 });

module.exports = mongoose.model('MailboxMessage', MailboxMessageSchema);
