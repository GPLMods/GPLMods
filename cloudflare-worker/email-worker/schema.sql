-- Cloudflare D1 Schema for GPL Mods Intelligent Email & Support Mailbox Worker
-- Free tier friendly SQLite storage for routed DMCA, Support & Verification emails.

CREATE TABLE IF NOT EXISTS email_threads (
    id TEXT PRIMARY KEY,
    channel TEXT NOT NULL DEFAULT 'general', -- support | dmca | security | verification | general
    sender_email TEXT NOT NULL,
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', -- open | auto-replied | replied | closed
    ai_intent TEXT DEFAULT '',
    ai_summary TEXT DEFAULT '',
    ai_confidence REAL DEFAULT 0,
    last_message_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_messages (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    direction TEXT NOT NULL DEFAULT 'inbound', -- inbound | outbound | auto-reply | ai-reply
    message_id_header TEXT DEFAULT '',
    in_reply_to TEXT DEFAULT '',
    from_email TEXT NOT NULL,
    to_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    text_body TEXT NOT NULL,
    r2_raw_key TEXT DEFAULT '',
    ai_generated INTEGER DEFAULT 0,
    reply_sent_via TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (thread_id) REFERENCES email_threads(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS auto_reply_templates (
    template_key TEXT PRIMARY KEY,
    channel TEXT NOT NULL,
    subject_prefix TEXT NOT NULL,
    body_text TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS knowledge_index (
    doc_key TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    r2_key TEXT NOT NULL,
    excerpt TEXT NOT NULL,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO auto_reply_templates (template_key, channel, subject_prefix, body_text, enabled) VALUES
    ('support_submitted', 'support', 'Re: ', 'Your support ticket has been submitted successfully to GPL Mods Support. Reference ID: {{ref}}. Our team (or AI Assistant) will review and follow up shortly.', 1),
    ('dmca_submitted', 'dmca', 'Re: ', 'Your DMCA copyright notice has been submitted successfully and logged for priority compliance review under Reference ID: {{ref}}. Links under verified review are evaluated within 24-48 hours.', 1),
    ('verification_help', 'verification', 'Re: ', 'We received your verification inquiry. You can request a fresh 10-minute verification OTP anytime from your GPL Mods Verification / Settings page or wait for an administrator to review your log.', 1);

CREATE INDEX IF NOT EXISTS idx_threads_channel ON email_threads(channel, last_message_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_thread ON email_messages(thread_id, created_at ASC);
