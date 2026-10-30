/**
 * Phase 1 Styles Migration Script
 * Extracts embedded <style> tags and inline styles from top 4 public pages:
 * 1. views/pages/index.ejs
 * 2. views/pages/category.ejs
 * 3. views/pages/search.ejs
 * 4. views/pages/download.ejs
 * Moves all CSS to public/css/style.css and updates public/css/style.min.css
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const rootDir = path.resolve(__dirname, '..');
const styleCssPath = path.join(rootDir, 'public', 'css', 'style.css');

function extractStyles(filePath) {
    const fullPath = path.join(rootDir, filePath);
    let content = fs.readFileSync(fullPath, 'utf8');
    
    // Find all style blocks
    const styleRegex = /<style[^>]*>([\s\S]*?)<\/style>/gi;
    let match;
    const extractedCss = [];
    
    while ((match = styleRegex.exec(content)) !== null) {
        extractedCss.push(match[1].trim());
    }
    
    // Remove the style blocks from the template
    const cleanedContent = content.replace(styleRegex, '');
    
    return {
        cleanedContent,
        cssBlocks: extractedCss,
        count: extractedCss.length
    };
}

console.log('--- Phase 1: Extracting Styles from Top 4 Public Pages ---');

// 1. Process index.ejs
console.log('1. Processing views/pages/index.ejs...');
const indexRes = extractStyles('views/pages/index.ejs');
let indexCleaned = indexRes.cleanedContent;

// Also clean inline styles from hero header in index.ejs
const heroTarget = `<section class="hero-seo-header" style="text-align: center; padding: 28px 20px 10px 20px; max-width: 1200px; margin: 0 auto; font-family: 'Poppins', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;">
        <h1 style="font-family: 'Poppins', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: clamp(1.6rem, 3.5vw, 2.3rem); font-weight: 800; color: #ffffff; letter-spacing: -0.5px; margin-bottom: 8px; line-height: 1.25; content-visibility: visible;">
            Download <span style="color: var(--gold, #ffd700); text-shadow: 0 0 16px rgba(255, 215, 0, 0.45);">100% Safe &amp; Working</span> Open Source Mods, APKs &amp; IPAs
        </h1>
        <p style="color: var(--silver, #a0aec0); font-size: clamp(0.9rem, 2vw, 1.05rem); max-width: 800px; margin: 0 auto; line-height: 1.5;">
            Explore verified community mods, IPA sideload repos, Android APKs, and open source utilities with source transparency.
        </p>
    </section>`;

const heroReplacement = `<section class="hero-seo-header">
        <h1 class="hero-seo-title">
            Download <span class="hero-gold-highlight">100% Safe &amp; Working</span> Open Source Mods, APKs &amp; IPAs
        </h1>
        <p class="hero-seo-desc">
            Explore verified community mods, IPA sideload repos, Android APKs, and open source utilities with source transparency.
        </p>
    </section>`;

// Normalize CRLF
if (indexCleaned.includes('class="hero-seo-header"')) {
    // Replace with normalized line endings
    const normCleaned = indexCleaned.replace(/\r\n/g, '\n');
    const normHeroTarget = heroTarget.replace(/\r\n/g, '\n');
    if (normCleaned.includes(normHeroTarget)) {
        indexCleaned = normCleaned.replace(normHeroTarget, heroReplacement);
        console.log('   -> Replaced hero inline styles with CSS classes');
    } else {
        console.log('   -> Note: exact heroTarget string match differed slightly, using regex replace');
        indexCleaned = normCleaned.replace(
            /<section class="hero-seo-header"[^>]*>[\s\S]*?<\/section>/i,
            heroReplacement
        );
    }
}

// Extra CSS for index hero header
const heroCss = `
/* --- HERO SEO HEADER (Extracted from index.ejs) --- */
.hero-seo-header {
    text-align: center;
    padding: 28px 20px 10px 20px;
    max-width: 1200px;
    margin: 0 auto;
    font-family: 'Poppins', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
}
.hero-seo-title {
    font-family: 'Poppins', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    font-size: clamp(1.6rem, 3.5vw, 2.3rem);
    font-weight: 800;
    color: #ffffff;
    letter-spacing: -0.5px;
    margin-bottom: 8px;
    line-height: 1.25;
    content-visibility: visible;
}
.hero-gold-highlight {
    color: var(--gold, #ffd700);
    text-shadow: 0 0 16px rgba(255, 215, 0, 0.45);
}
.hero-seo-desc {
    color: var(--silver, #a0aec0);
    font-size: clamp(0.9rem, 2vw, 1.05rem);
    max-width: 800px;
    margin: 0 auto;
    line-height: 1.5;
}
`;

fs.writeFileSync(path.join(rootDir, 'views/pages/index.ejs'), indexCleaned, 'utf8');
console.log(`   -> Extracted ${indexRes.count} style block(s) from index.ejs`);

// 2. Process category.ejs
console.log('2. Processing views/pages/category.ejs...');
const categoryRes = extractStyles('views/pages/category.ejs');
fs.writeFileSync(path.join(rootDir, 'views/pages/category.ejs'), categoryRes.cleanedContent, 'utf8');
console.log(`   -> Extracted ${categoryRes.count} style block(s) from category.ejs`);

// 3. Process search.ejs
console.log('3. Processing views/pages/search.ejs...');
const searchRes = extractStyles('views/pages/search.ejs');
fs.writeFileSync(path.join(rootDir, 'views/pages/search.ejs'), searchRes.cleanedContent, 'utf8');
console.log(`   -> Extracted ${searchRes.count} style block(s) from search.ejs`);

// 4. Process download.ejs
console.log('4. Processing views/pages/download.ejs...');
const downloadRes = extractStyles('views/pages/download.ejs');
fs.writeFileSync(path.join(rootDir, 'views/pages/download.ejs'), downloadRes.cleanedContent, 'utf8');
console.log(`   -> Extracted ${downloadRes.count} style block(s) from download.ejs`);

// 5. Append extracted CSS to style.css
console.log('5. Appending extracted CSS to public/css/style.css...');
const combinedNewCss = [
    '\n\n/* ========================================================================= */',
    '/* --- MIGRATED PAGE STYLES: PHASE 1 (index, category, search, download) --- */',
    '/* ========================================================================= */',
    heroCss,
    '\n/* --- HOMEPAGE STYLES (Extracted from index.ejs) --- */',
    ...indexRes.cssBlocks,
    '\n/* --- CATEGORY / PLATFORM BROWSE STYLES (Extracted from category.ejs) --- */',
    ...categoryRes.cssBlocks,
    '\n/* --- SEARCH PAGE STYLES (Extracted from search.ejs) --- */',
    ...searchRes.cssBlocks,
    '\n/* --- MOD DOWNLOAD & DETAILS STYLES (Extracted from download.ejs) --- */',
    ...downloadRes.cssBlocks,
    '\n'
].join('\n\n');

fs.appendFileSync(styleCssPath, combinedNewCss, 'utf8');
console.log(`   -> Successfully appended ${combinedNewCss.length} characters of CSS to style.css`);

// 6. Verification of templates
console.log('6. Verifying that <style> tags have been eliminated from the 4 templates...');
['views/pages/index.ejs', 'views/pages/category.ejs', 'views/pages/search.ejs', 'views/pages/download.ejs'].forEach(relPath => {
    const fileContent = fs.readFileSync(path.join(rootDir, relPath), 'utf8');
    const remainingMatches = fileContent.match(/<style[^>]*>[\s\S]*?<\/style>/gi) || [];
    console.log(`   - ${relPath}: ${remainingMatches.length} remaining <style> tags.`);
});

// 7. Run buildAssets.js
console.log('7. Rebuilding minified assets via scripts/buildAssets.js...');
try {
    const buildOutput = execSync('node scripts/buildAssets.js', { cwd: rootDir, encoding: 'utf8' });
    console.log(buildOutput);
} catch (err) {
    console.error('Failed to run buildAssets:', err.message);
    process.exit(1);
}

console.log('--- Phase 1 CSS Migration Completed Successfully ---');

