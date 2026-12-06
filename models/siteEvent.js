const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const DEFAULT_FESTIVE_PRESETS = [
    {
        slug: 'gplmods-birthday',
        title: 'GPLMods Birthday',
        countryCode: 'GLOBAL',
        countryName: 'Global (Brand)',
        durationType: 'single',
        startDate: new Date(new Date().getFullYear(), 0, 1),
        endDate: new Date(new Date().getFullYear(), 0, 1, 23, 59, 59, 999),
        repeatYearly: true,
        isGlobalEvent: true,
        headerText: '🎈 GPLMods Birthday 🎂',
        logoColor: '#FFD700',
        accentColor: '#ff4ecd',
        effectType: 'birthday',
        emojiDecoration: '🎈🎂',
        isActive: false,
        priority: 100,
        notes: 'Reusable GPLMods Anniversary celebration with birthday balloons, cake, and confetti.'
    },
    {
        slug: 'india-independence-day',
        title: 'Independence Day (India)',
        countryCode: 'IN',
        countryName: 'India',
        durationType: 'single',
        startDate: new Date(new Date().getFullYear(), 7, 15),
        endDate: new Date(new Date().getFullYear(), 7, 15, 23, 59, 59, 999),
        repeatYearly: true,
        isGlobalEvent: false,
        headerText: 'Independence Day 🇮🇳',
        logoColor: '#FF9933',
        accentColor: '#138808',
        effectType: 'fireworks',
        emojiDecoration: '🇮🇳🎆',
        isActive: true,
        priority: 80,
        notes: 'Indian Independence Day fireworks and saffron/green accent.'
    },
    {
        slug: 'india-diwali',
        title: 'Diwali (Festival of Lights)',
        countryCode: 'IN',
        countryName: 'India',
        durationType: 'range',
        startDate: new Date(new Date().getFullYear(), 9, 28),
        endDate: new Date(new Date().getFullYear(), 10, 4, 23, 59, 59, 999),
        repeatYearly: false,
        isGlobalEvent: false,
        headerText: 'Happy Diwali 🪔',
        logoColor: '#ffb703',
        accentColor: '#fb8500',
        effectType: 'diya',
        emojiDecoration: '🪔✨',
        isActive: true,
        priority: 90,
        notes: 'Reusable Diwali diya glow festival; adjust dates yearly in Admin Events.'
    },
    {
        slug: 'india-new-year',
        title: 'New Year Celebration (IN)',
        countryCode: 'IN',
        countryName: 'India',
        durationType: 'single',
        startDate: new Date(new Date().getFullYear(), 0, 1),
        endDate: new Date(new Date().getFullYear(), 0, 1, 23, 59, 59, 999),
        repeatYearly: true,
        isGlobalEvent: false,
        headerText: 'Happy New Year 🎆',
        logoColor: '#FFD700',
        accentColor: '#38bdf8',
        effectType: 'fireworks',
        emojiDecoration: '🎆🥂',
        isActive: true,
        priority: 75,
        notes: 'New Year celebration fireworks for India.'
    },
    {
        slug: 'usa-christmas',
        title: 'Christmas (USA)',
        countryCode: 'US',
        countryName: 'United States',
        durationType: 'range',
        startDate: new Date(new Date().getFullYear(), 11, 20),
        endDate: new Date(new Date().getFullYear(), 11, 26, 23, 59, 59, 999),
        repeatYearly: true,
        isGlobalEvent: false,
        headerText: 'Merry Christmas ❄️',
        logoColor: '#38bdf8',
        accentColor: '#ef4444',
        effectType: 'snow',
        emojiDecoration: '❄️🎄',
        isActive: true,
        priority: 85,
        notes: 'Winter snowfall and festive holiday colors for Christmas week.'
    },
    {
        slug: 'usa-halloween',
        title: 'Halloween (USA)',
        countryCode: 'US',
        countryName: 'United States',
        durationType: 'single',
        startDate: new Date(new Date().getFullYear(), 9, 31),
        endDate: new Date(new Date().getFullYear(), 9, 31, 23, 59, 59, 999),
        repeatYearly: true,
        isGlobalEvent: false,
        headerText: 'Happy Halloween 🎃',
        logoColor: '#ff7518',
        accentColor: '#a855f7',
        effectType: 'spooky',
        emojiDecoration: '🎃👻',
        isActive: true,
        priority: 80,
        notes: 'Halloween pumpkin & purple-orange header animation.'
    }
];

const SiteEventSchema = new Schema({
    slug: {
        type: String,
        trim: true,
        lowercase: true,
        index: true
    },
    title: {
        type: String,
        required: true,
        trim: true,
        maxlength: 100
    },
    countryCode: {
        type: String,
        required: true,
        trim: true,
        uppercase: true,
        default: 'GLOBAL'
    },
    countryName: {
        type: String,
        trim: true,
        default: 'Global'
    },
    durationType: {
        type: String,
        enum: ['single', 'range'],
        default: 'single'
    },
    startDate: {
        type: Date,
        required: true
    },
    endDate: {
        type: Date,
        required: true
    },
    repeatYearly: {
        type: Boolean,
        default: true
    },
    isGlobalEvent: {
        type: Boolean,
        default: false
    },
    headerText: {
        type: String,
        trim: true,
        maxlength: 80,
        default: ''
    },
    logoColor: {
        type: String,
        trim: true,
        default: '#FFD700'
    },
    accentColor: {
        type: String,
        trim: true,
        default: '#ff9900'
    },
    effectType: {
        type: String,
        enum: ['none', 'snow', 'fireworks', 'diya', 'confetti', 'sparkles', 'birthday', 'spooky'],
        default: 'sparkles'
    },
    emojiDecoration: {
        type: String,
        trim: true,
        maxlength: 24,
        default: ''
    },
    isActive: {
        type: Boolean,
        default: true
    },
    priority: {
        type: Number,
        default: 50
    },
    notes: {
        type: String,
        trim: true,
        default: ''
    },
    createdBy: {
        type: String,
        trim: true,
        default: ''
    }
}, { timestamps: true });

SiteEventSchema.index({ isActive: 1, countryCode: 1, startDate: 1, endDate: 1 });

SiteEventSchema.statics.doesEventMatchDate = function (evt, targetDateInput = new Date()) {
    if (!evt || !evt.isActive || !evt.startDate) return false;

    const toDateKey = (val) => {
        if (typeof val === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(val.trim())) {
            return val.trim();
        }
        const d = new Date(val);
        if (isNaN(d.getTime())) return '';
        return d.toISOString().slice(0, 10);
    };

    const nowISO = toDateKey(targetDateInput) || new Date().toISOString().slice(0, 10);
    const startISO = toDateKey(evt.startDate);
    const endISO = evt.durationType === 'single'
        ? startISO
        : (toDateKey(evt.endDate || evt.startDate) || startISO);

    if (!startISO) return false;

    if (!evt.repeatYearly) {
        return nowISO >= startISO && nowISO <= endISO;
    }

    // Yearly recurring match comparing canonical MM-DD (handles year-wrap like Dec 28 - Jan 3)
    const nowMD = nowISO.slice(5, 10);
    const startMD = startISO.slice(5, 10);
    const endMD = endISO.slice(5, 10);

    if (startMD <= endMD) {
        return nowMD >= startMD && nowMD <= endMD;
    }
    return nowMD >= startMD || nowMD <= endMD;
};

SiteEventSchema.statics.seedDefaultPresetsIfEmpty = async function () {
    try {
        const count = await this.countDocuments();
        if (count === 0) {
            await this.insertMany(DEFAULT_FESTIVE_PRESETS);
            console.log(`[SiteEvent] Seeded ${DEFAULT_FESTIVE_PRESETS.length} reusable regional & birthday event templates.`);
        }
    } catch (e) {
        console.warn('[SiteEvent] Preset seed check warning:', e.message);
    }
};

SiteEventSchema.statics.DEFAULT_FESTIVE_PRESETS = DEFAULT_FESTIVE_PRESETS;

module.exports = mongoose.model('SiteEvent', SiteEventSchema);
