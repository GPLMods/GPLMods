const mongoose = require('mongoose');
const { Schema } = mongoose;

/**
 * Developer API Client App & Key Registry
 * Owned by a Developer Membership / Admin / Owner user.
 * Stores SHA-256 hashes of clientSecret and apiKey so raw credentials are never persisted in plaintext.
 */
const ApiClientAppSchema = new Schema({
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    name: { type: String, required: true, trim: true, maxlength: 80 },
    description: { type: String, trim: true, maxlength: 300, default: '' },
    clientId: { type: String, required: true, unique: true, index: true },
    clientSecretHash: { type: String, required: true },
    apiKeyPrefix: { type: String, required: true },
    apiKeyHash: { type: String, required: true, unique: true, index: true },
    redirectUris: [{ type: String, trim: true }],
    allowedOrigins: [{ type: String, trim: true }],
    scopes: {
        type: [String],
        default: ['profile', 'membership', 'search', 'embed']
    },
    isActive: { type: Boolean, default: true },
    requestCount: { type: Number, default: 0 },
    lastUsedAt: { type: Date, default: null }
}, {
    timestamps: true
});

module.exports = mongoose.model('ApiClientApp', ApiClientAppSchema);
