const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const MaskedLinkSchema = new Schema({
    urlHash: {
        type: String,
        required: true,
        unique: true,
        index: true
    },
    bitlyUrl: {
        type: String,
        required: true
    },
    providerName: {
        type: String,
        default: 'Cloud Mirror'
    },
    createdAt: {
        type: Date,
        default: Date.now
    }
});

module.exports = mongoose.model('MaskedLink', MaskedLinkSchema);
