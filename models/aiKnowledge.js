const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const AIKnowledgeSchema = new Schema({
    topic: { type: String, required: true, trim: true },
    keywords: { type: String, required: true, description: "Comma separated keywords" },
    response: { type: String, required: true },
    source: { type: String, enum: ['staff', 'auto-trained'], default: 'staff' },
    taughtBy: { type: String, default: '' },
    taughtByRole: { type: String, default: '' },
    usageCount: { type: Number, default: 0 },
    isActive: { type: Boolean, default: true }
}, { timestamps: true });

AIKnowledgeSchema.index({ source: 1, isActive: 1 });

module.exports = mongoose.model('AIKnowledge', AIKnowledgeSchema);
