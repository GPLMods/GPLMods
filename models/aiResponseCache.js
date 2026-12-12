const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const AIResponseCacheSchema = new Schema({
    cacheKey: { type: String, required: true, unique: true, index: true },
    normalizedQuery: { type: String, required: true, index: true },
    rawSampleQuestion: { type: String, default: '' },
    pageScope: { type: String, default: 'global', index: true },
    responseText: { type: String, required: true },
    xmlSources: [{ type: String }],
    modelName: { type: String, default: '' },
    hitCount: { type: Number, default: 1 },
    promotedToKnowledge: { type: Boolean, default: false },
    lastHitAt: { type: Date, default: Date.now },
    expiresAt: { type: Date, required: true }
}, { timestamps: true });

AIResponseCacheSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('AIResponseCache', AIResponseCacheSchema);
