// The names of apps that are not the word with a capital letter.
const NICE = { github: 'GitHub', gitlab: 'GitLab', openai: 'OpenAI', hubspot: 'HubSpot', youtube: 'YouTube', linkedin: 'LinkedIn', tiktok: 'TikTok', postgres: 'Postgres', postgresql: 'Postgres', mongodb: 'MongoDB', sqlite: 'SQLite', mysql: 'MySQL', clickup: 'ClickUp', quickbooks: 'QuickBooks', posthog: 'PostHog', sendgrid: 'SendGrid', elevenlabs: 'ElevenLabs', aws: 'AWS', okx: 'OKX', cua: 'CUA', brightdata: 'Bright Data', npm: 'npm', treg: 'treg', filesystem: 'Files', fetch: 'Web pages', 'sequential-thinking': 'Sequential thinking' };

/** "hubspot" → "HubSpot", "my-app" → "My App" */
export const nice = (word) => NICE[String(word).toLowerCase()] || String(word).split(/[-_\s.]+/).filter(Boolean).map((w) => NICE[w.toLowerCase()] || w[0].toUpperCase() + w.slice(1)).join(' ');

/** The name of an app as a person writes it: "meta-ads" → "Meta Ads". A name with a capital letter or a space stays. */
export const proper = (name) => (/^[a-z\d]+(?:[-_][a-z\d]+)*$/.test(name) ? nice(name) : name);
