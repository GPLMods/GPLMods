/**
 * GPLMods Technical SEO Audit CLI Tool
 * Inspects key site routes against search engine algorithms,
 * Bing Webmaster recommendations, Google Rich Snippet standards, and next-seo / seoskill specs.
 */

const seoEngine = require('../utils/seoEngine');

const TEST_ROUTES = [
    '/',
    '/category',
    '/faq',
    '/about',
    '/docs',
    '/source-hub',
    '/licenses',
    '/status',
    '/search?q=minecraft',
    '/search?q=capcut'
];

async function runAudit() {
    console.log('='.repeat(70));
    console.log('  GPLMods Technical SEO & Rich Snippet Audit (seoskill.dev standard)');
    console.log('='.repeat(70));

    let passedCount = 0;
    let totalScore = 0;

    for (const route of TEST_ROUTES) {
        const audit = seoEngine.auditSeo(route);
        totalScore += audit.score;
        const statusIcon = audit.score >= 90 ? '✅ PASS' : (audit.score >= 75 ? '⚠️ WARN' : '❌ FAIL');
        if (audit.score >= 75) passedCount++;

        console.log(`\nRoute: ${route}`);
        console.log(`Score: ${audit.score}/100 [${statusIcon}] | Canonical: ${audit.canonicalUrl}`);
        console.log(`Title (${audit.seo.title.length}c): "${audit.seo.title}"`);
        console.log(`Description (${audit.seo.description.length}c): "${audit.seo.description}"`);
        
        const warnings = audit.checks.filter(c => c.status !== 'pass');
        if (warnings.length > 0) {
            console.log('  Notes:');
            warnings.forEach(w => console.log(`   - [${w.status.toUpperCase()}] ${w.message}`));
        } else {
            console.log('  All checks passed flawlessly!');
        }
    }

    const avgScore = Math.round(totalScore / TEST_ROUTES.length);
    console.log('\n' + '='.repeat(70));
    console.log(`  Audit Summary: ${passedCount}/${TEST_ROUTES.length} routes healthy | Average Score: ${avgScore}/100`);
    console.log('='.repeat(70) + '\n');
}

if (require.main === module) {
    runAudit().catch(err => {
        console.error('Audit failed:', err);
        process.exit(1);
    });
}

module.exports = { runAudit };

