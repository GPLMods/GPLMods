/**
 * ============================================================================
 * GPL MODS INTELLIGENT EMAIL ROUTING, AI TRIAGE & MAILBOX WORKER
 * Stack:
 *  - Incoming Email: Cloudflare Email Routing (Free)
 *  - Backend: Cloudflare Workers (Free tier)
 *  - AI Engine: Cloudflare Workers AI (10,000 Neurons/day Free allowance)
 *  - Email Replies: Native Cloudflare message.reply()
 *  - Database: Cloudflare D1 (Free tier SQLite)
 *  - Knowledge & Raw Archive Storage: Cloudflare R2 (Free allowance)
 * ============================================================================
 */

import { EmailMessage } from 'cloudflare:email';

const WORKERS_AI_MODEL = '@cf/meta/llama-3.1-8b-instruct';

function classifyChannel(toAddr = '', subject = '', body = '') {
    const combined = `${toAddr} ${subject} ${body}`.toLowerCase();
    if (toAddr.includes('dmca') || /\bdmca\b|copyright|takedown|infring/i.test(combined)) return 'dmca';
    if (toAddr.includes('security') || /\b2fa\b|otp|hacked|suspicious|phish/i.test(combined)) return 'security';
    if (toAddr.includes('verify') || /verif|activation|confirm account/i.test(combined)) return 'verification';
    if (toAddr.includes('support') || /help|ticket|download error|broken|issue/i.test(combined)) return 'support';
    return 'general';
}

function parseRawEmailQuick(rawText) {
    const splitIdx = rawText.search(/\r?\n\r?\n/);
    const headerPart = splitIdx > -1 ? rawText.slice(0, splitIdx) : rawText;
    let bodyPart = splitIdx > -1 ? rawText.slice(splitIdx).replace(/^\r?\n\r?\n/, '') : '';

    // Unfold multipart boundary text when present
    if (/Content-Type:\s*multipart\//i.test(headerPart)) {
        const plainMatch = bodyPart.match(/Content-Type:\s*text\/plain[\s\S]*?\r?\n\r?\n([\s\S]*?)(?:\r?\n--|$)/i);
        if (plainMatch && plainMatch[1]) {
            bodyPart = plainMatch[1].trim();
        }
    }

    const extractHeader = (name) => {
        const rx = new RegExp(`^${name}:\\s*(.+)$`, 'im');
        const m = headerPart.match(rx);
        return m ? m[1].trim() : '';
    };

    return {
        subject: extractHeader('Subject') || '(No Subject)',
        messageId: extractHeader('Message-ID') || `<msg-${crypto.randomUUID()}@gplmods.worker>`,
        fromName: extractHeader('From').replace(/<[^>]+>/g, '').replace(/"/g, '').trim(),
        textBody: bodyPart.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 8000)
    };
}

function buildRfc2822Reply({ from, to, subject, inReplyTo, bodyText }) {
    const replySubject = /^re:/i.test(subject) ? subject : `Re: ${subject}`;
    const msgId = `<reply-${crypto.randomUUID()}@${from.split('@')[1] || 'gplmods.webredirect.org'}>`;
    const dateHdr = new Date().toUTCString();

    return [
        `From: GPL Mods Team <${from}>`,
        `To: ${to}`,
        `Subject: ${replySubject}`,
        `Date: ${dateHdr}`,
        `Message-ID: ${msgId}`,
        inReplyTo ? `In-Reply-To: ${inReplyTo}` : '',
        inReplyTo ? `References: ${inReplyTo}` : '',
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8',
        '',
        bodyText,
        ''
    ]
        .filter(Boolean)
        .join('\r\n');
}

async function fetchR2KnowledgeContext(env, channel, textBody) {
    if (!env.EMAIL_KNOWLEDGE_BUCKET) return '';
    try {
        const listed = await env.EMAIL_KNOWLEDGE_BUCKET.list({ prefix: 'knowledge/', limit: 8 });
        const objects = listed?.objects || [];
        if (!objects.length) return '';

        const excerpts = [];
        for (const obj of objects.slice(0, 4)) {
            if (obj.key.includes(channel) || obj.key.includes('faq') || obj.key.includes('policy')) {
                const file = await env.EMAIL_KNOWLEDGE_BUCKET.get(obj.key);
                if (file) {
                    const txt = await file.text();
                    excerpts.push(`[${obj.key}]: ${txt.slice(0, 800)}`);
                }
            }
        }
        return excerpts.join('\n\n');
    } catch (_) {
        return '';
    }
}

async function analyzeAndDraftWithWorkersAI(env, { channel, senderEmail, subject, textBody, refId, knowledgeContext }) {
    const fallbackTemplate =
        channel === 'dmca'
            ? `Hello,\n\nYour DMCA request has been submitted successfully (Reference: ${refId}).\n\nOur compliance team reviews verified DMCA notices within 24-48 hours and updates the listing accordingly.\n\nRegards,\nGPL Mods Compliance Team`
            : `Hello,\n\nYour support ticket has been submitted successfully (Reference: ${refId}).\n\nOur Admin & Support team has received your email in our unified mailbox and will follow up shortly.\n\nRegards,\nGPL Mods Support Team`;

    if (!env.AI) {
        return {
            intent: channel,
            sentiment: 'neutral',
            summary: `Automated ${channel} confirmation prepared.`,
            replyBody: fallbackTemplate,
            confidence: 0.9,
            aiPowered: false
        };
    }

    try {
        const systemPrompt = [
            'You are GPL Mods Official Mail Assistant.',
            'Analyze the incoming email (support, DMCA, verification, security, or general), summarize it in 1 short sentence,',
            'classify intent (dmca_takedown, support_request, email_verification, partnership, bug_report, general),',
            'and write a concise, polite, helpful confirmation & resolution reply.',
            knowledgeContext ? `Knowledge Base Context:\n${knowledgeContext}` : '',
            'Return strict JSON ONLY: {"intent":"...","sentiment":"positive|neutral|urgent","summary":"...","confidence":0.85,"replyBody":"..."}'
        ]
            .filter(Boolean)
            .join('\n');

        const aiResult = await env.AI.run(WORKERS_AI_MODEL, {
            messages: [
                { role: 'system', content: systemPrompt },
                {
                    role: 'user',
                    content: `Channel: ${channel}\nFrom: ${senderEmail}\nSubject: ${subject}\nReference ID: ${refId}\nBody:\n${textBody.slice(0, 2500)}`
                }
            ],
            max_tokens: 450,
            temperature: 0.25
        });

        const rawOut = aiResult?.response || '';
        const jsonMatch = rawOut.match(/\{[\s\S]*\}/);
        if (jsonMatch) {
            const parsed = JSON.parse(jsonMatch[0]);
            if (parsed && parsed.replyBody) {
                return {
                    intent: parsed.intent || channel,
                    sentiment: parsed.sentiment || 'neutral',
                    summary: parsed.summary || subject,
                    confidence: Number(parsed.confidence) || 0.82,
                    replyBody: parsed.replyBody,
                    aiPowered: true
                };
            }
        }
    } catch (err) {
        console.warn('[Workers AI] Fallback used:', err.message);
    }

    return {
        intent: channel,
        sentiment: 'neutral',
        summary: `Received ${channel} email from ${senderEmail}`,
        replyBody: fallbackTemplate,
        confidence: 0.85,
        aiPowered: false
    };
}

export default {
    /**
     * Cloudflare Email Routing entrypoint
     */
    async email(message, env, ctx) {
        const threadId = crypto.randomUUID().slice(0, 12).toUpperCase();
        const fromEmail = String(message.from || '').toLowerCase();
        const toEmail = String(message.to || '').toLowerCase();

        const rawBuf = await new Response(message.raw).arrayBuffer();
        const rawText = new TextDecoder().decode(rawBuf);
        const parsed = parseRawEmailQuick(rawText);
        const channel = classifyChannel(toEmail, parsed.subject, parsed.textBody);

        // 1. Archive raw email into Cloudflare R2
        const r2RawKey = `emails/${new Date().toISOString().slice(0, 10)}/${threadId}-${crypto.randomUUID()}.eml`;
        if (env.EMAIL_KNOWLEDGE_BUCKET) {
            ctx.waitUntil(
                env.EMAIL_KNOWLEDGE_BUCKET.put(r2RawKey, rawBuf, {
                    httpMetadata: { contentType: 'message/rfc822' },
                    customMetadata: { channel, fromEmail, toEmail, subject: parsed.subject.slice(0, 120) }
                }).catch(() => {})
            );
        }

        // 2. Pull R2 knowledge snippets & run Workers AI understanding + reply draft
        const knowledgeContext = await fetchR2KnowledgeContext(env, channel, parsed.textBody);
        const aiResult = await analyzeAndDraftWithWorkersAI(env, {
            channel,
            senderEmail: fromEmail,
            subject: parsed.subject,
            textBody: parsed.textBody,
            refId: threadId,
            knowledgeContext
        });

        // 3. Persist thread & message to Cloudflare D1
        if (env.EMAIL_DB) {
            const msgDbId = crypto.randomUUID();
            ctx.waitUntil(
                Promise.all([
                    env.EMAIL_DB.prepare(
                        `INSERT INTO email_threads (id, channel, sender_email, recipient_email, subject, status, ai_intent, ai_summary, ai_confidence)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
                    )
                        .bind(
                            threadId,
                            channel,
                            fromEmail,
                            toEmail,
                            parsed.subject,
                            env.AUTO_REPLY_ENABLED === 'true' ? 'auto-replied' : 'open',
                            aiResult.intent,
                            aiResult.summary,
                            aiResult.confidence
                        )
                        .run(),
                    env.EMAIL_DB.prepare(
                        `INSERT INTO email_messages (id, thread_id, direction, message_id_header, from_email, to_email, subject, text_body, r2_raw_key, ai_generated)
                         VALUES (?, ?, 'inbound', ?, ?, ?, ?, ?, ?, 0)`
                    )
                        .bind(msgDbId, threadId, parsed.messageId, fromEmail, toEmail, parsed.subject, parsed.textBody, r2RawKey)
                        .run()
                ]).catch(err => console.error('[D1 Write Error]:', err.message))
            );
        }

        // 4. Send automated confirmation / Workers AI reply via native Cloudflare message.reply()
        const autoReplyEnabled = env.AUTO_REPLY_ENABLED !== 'false';
        let repliedViaWorker = false;
        if (autoReplyEnabled && aiResult.replyBody && !/noreply|no-reply|mailer-daemon/i.test(fromEmail)) {
            try {
                const rawReply = buildRfc2822Reply({
                    from: toEmail || `support@${env.BRAND_EMAIL_DOMAIN || 'gplmods.webredirect.org'}`,
                    to: fromEmail,
                    subject: parsed.subject,
                    inReplyTo: parsed.messageId,
                    bodyText: aiResult.replyBody
                });
                const replyMessage = new EmailMessage(
                    toEmail || `support@${env.BRAND_EMAIL_DOMAIN || 'gplmods.webredirect.org'}`,
                    fromEmail,
                    rawReply
                );
                await message.reply(replyMessage);
                repliedViaWorker = true;

                if (env.EMAIL_DB) {
                    ctx.waitUntil(
                        env.EMAIL_DB.prepare(
                            `INSERT INTO email_messages (id, thread_id, direction, in_reply_to, from_email, to_email, subject, text_body, ai_generated, reply_sent_via)
                             VALUES (?, ?, 'auto-reply', ?, ?, ?, ?, ?, ?, 'message.reply')`
                        )
                            .bind(
                                crypto.randomUUID(),
                                threadId,
                                parsed.messageId,
                                toEmail,
                                fromEmail,
                                `Re: ${parsed.subject}`,
                                aiResult.replyBody,
                                aiResult.aiPowered ? 1 : 0
                            )
                            .run()
                            .catch(() => {})
                    );
                }
            } catch (replyErr) {
                console.warn('[Cloudflare message.reply Error]:', replyErr.message);
            }
        }

        // 5. Optional forward to backup admin inbox if configured
        if (env.FORWARD_ADMIN_EMAIL) {
            ctx.waitUntil(message.forward(env.FORWARD_ADMIN_EMAIL).catch(() => {}));
        }

        // 6. Sync structured payload into GPL Mods Express Admin Mailbox webhook
        if (env.ORIGIN_WEBHOOK_URL) {
            ctx.waitUntil(
                fetch(env.ORIGIN_WEBHOOK_URL, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-GPL-Webhook-Secret': env.WEBHOOK_SECRET || ''
                    },
                    body: JSON.stringify({
                        threadId,
                        messageId: parsed.messageId,
                        mailboxChannel: channel,
                        fromEmail,
                        fromName: parsed.fromName,
                        toEmail,
                        subject: parsed.subject,
                        textBody: parsed.textBody,
                        r2RawEmailKey: r2RawKey,
                        aiAnalysis: {
                            intent: aiResult.intent,
                            sentiment: aiResult.sentiment,
                            summary: aiResult.summary,
                            suggestedReply: aiResult.replyBody,
                            autoReplied: repliedViaWorker,
                            confidence: aiResult.confidence
                        }
                    })
                }).catch(err => console.error('[Origin Webhook Error]:', err.message))
            );
        }
    },

    /**
     * HTTP API for Diagnostics, AI Knowledge Upload, and Worker-side Thread Queries
     */
    async fetch(request, env) {
        const url = new URL(request.url);
        if (url.pathname === '/health') {
            return Response.json({
                ok: true,
                worker: 'gplmods-email-mailbox-worker',
                capabilities: {
                    emailRouting: true,
                    messageReply: true,
                    workersAI: Boolean(env.AI),
                    d1Database: Boolean(env.EMAIL_DB),
                    r2KnowledgeBucket: Boolean(env.EMAIL_KNOWLEDGE_BUCKET)
                }
            });
        }

        const secret = request.headers.get('X-GPL-Webhook-Secret') || '';
        if (!env.WEBHOOK_SECRET || secret !== env.WEBHOOK_SECRET) {
            return Response.json({ error: 'Unauthorized' }, { status: 401 });
        }

        if (url.pathname === '/api/threads' && env.EMAIL_DB) {
            const { results } = await env.EMAIL_DB.prepare(
                'SELECT * FROM email_threads ORDER BY last_message_at DESC LIMIT 50'
            ).all();
            return Response.json({ success: true, threads: results || [] });
        }

        if (url.pathname === '/api/knowledge' && request.method === 'POST' && env.EMAIL_KNOWLEDGE_BUCKET) {
            const { key, content } = await request.json();
            const safeKey = `knowledge/${String(key || 'faq.txt').replace(/[^a-zA-Z0-9._-]/g, '_')}`;
            await env.EMAIL_KNOWLEDGE_BUCKET.put(safeKey, String(content || ''));
            return Response.json({ success: true, key: safeKey });
        }

        return Response.json({ error: 'Not Found' }, { status: 404 });
    }
};
