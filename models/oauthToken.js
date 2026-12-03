const mongoose = require('mongoose');
const { Schema } = mongoose;

/**
 * OAuth2 Authorization Codes, Access Tokens, Refresh Tokens & GPL2Go CLI Tokens
 * Stored as SHA-256 hashes with MongoDB TTL cleanup on expiresAt.
 */
const OAuthTokenSchema = new Schema({
    tokenType: {
        type: String,
        enum: ['auth_code', 'access_token', 'refresh_token', 'gpl2go_token'],
        required: true,
        index: true
    },
    tokenHash: { type: String, required: true, unique: true, index: true },
    user: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    clientId: { type: String, default: 'first_party_gpl', index: true },
    scopes: { type: [String], default: ['profile', 'membership'] },
    redirectUri: { type: String, default: '' },
    consumed: { type: Boolean, default: false },
    revoked: { type: Boolean, default: false },
    expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } }
}, {
    timestamps: true
});

module.exports = mongoose.model('OAuthToken', OAuthTokenSchema);
