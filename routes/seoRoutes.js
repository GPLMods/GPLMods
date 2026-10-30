/**
 * SEO & Audit Routes (seoskill.dev & next-seo compatible)
 * Provides endpoints for live URL inspection, automated technical auditing,
 * and Model Context Protocol (MCP) tool integration.
 */

const express = require('express');
const router = express.Router();
const seoEngine = require('../utils/seoEngine');

// Live inspect single URL metadata & health
router.get('/inspect', seoEngine.seoAuditHandler);

// Live audit endpoint
router.get('/audit', seoEngine.seoAuditHandler);

// MCP info & health descriptor
router.get('/mcp', (req, res) => {
    res.json({
        name: 'GPLMods SEO Engine (seoskill-ready)',
        version: '2.5.0',
        mcpEndpoint: 'https://seoskill.dev/mcp',
        capabilities: [
            'seo_inspect',
            'seo_report',
            'seo_index_check',
            'opengraph_validation',
            'jsonld_schema_validation',
            'canonical_hygiene'
        ],
        documentation: 'https://seoskill.dev'
    });
});

module.exports = router;

