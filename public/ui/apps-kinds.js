// The groups of "All apps" (drawing C9): which kind an app is of. The best-known apps of a group stand first.
// An id is the name of the app in small letters, with nothing else (idOf of ui/find.js).

export const KINDS = [
  { id: 'work', name: 'Work', apps: 'gmail googlecalendar slack notion outlook googledrive googlesheets googledocs zoom calendly asana airtable microsoftteams trello clickup monday jira todoist dropbox discord telegram whatsapp twilio googlemeet googletasks googlecontacts googleslides onedrive sharepoint excel box confluence basecamp evernote obsidian coda agentmail resend loom fireflies otter gong typeform googleforms docusign intercom zendesk freshdesk front calcom miro workday bamboohr gusto greenhouse ashby toggl harvest luma eventbrite linkedin' },
  { id: 'money', name: 'Sales and money', apps: 'hubspot stripe shopify metaads salesforce googleads quickbooks mailchimp klaviyo pipedrive attio apollo xero square paypal woocommerce linkedinads tiktokads facebook googleanalytics googlesearchconsole semrush ahrefs foreplay lumadial clay hunter close zoho zohocrm activecampaign sendgrid brevo lemlist instantly outreach salesloft zoominfo ramp brex mercury wise plaid freshbooks wave chargebee recurly paddle gumroad lemonsqueezy bigcommerce amazon etsy ebay reddit x twitter postiz okxpaper coinbase yahoofinance' },
  { id: 'code', name: 'Code and data', apps: 'github linear vercel supabase sentry cloudflare gitlab aws postgres googlecloud azure netlify bitbucket datadog posthog mixpanel amplitude segment snowflake bigquery databricks mongodb redis neon planetscale firebase convex render heroku railway digitalocean docker kubernetes newrelic grafana pagerduty circleci jenkins postman npm stackoverflow openai anthropic huggingface replicate langsmith langflow phoenix hindsight mem0 supermemory pinecone weaviate qdrant elasticsearch clickhouse browserbase firecrawl exa tavily serpapi brightdata scrapling playwright cua cuadriver aside google perplexityai' },
  { id: 'design', name: 'Design and video', apps: 'figma youtube higgsfield doopdesign canva tiktok instagram adobe photoshop framer webflow mobbin paper pencil dribbble pinterest unsplash pexels cloudinary elevenlabs heygen synthesia runway descript capcut clipskitty vimeo spotify soundcloud midjourney ideogram recraft suno sketch behance' },
];
const OF = new Map(KINDS.flatMap((kind) => kind.apps.split(' ').map((id, at) => [id, { kind: kind.id, at }])));

// An app that is not in the lists: the words of its name and of what it does say its kind.
const WORDS = [
  ['design', /\b(design|images?|photos?|pictures?|videos?|music|songs?|audio|voices?|podcasts?|drawings?|animations?|fonts?|creative|3d|film|streaming)\b/i],
  ['money', /\b(sales|crm|leads?|customers?|deals?|payments?|invoices?|billing|accounting|stores?|shops?|orders?|e-?commerce|ads?|advertising|marketing|campaigns?|seo|finance|financial|bank(ing)?|tax(es)?|pricing|stocks?|crypto|trading|social media)\b/i],
  ['code', /\b(code|repositor(y|ies)|git|deploy\w*|databases?|sql|servers?|cloud|hosting|api|errors?|logs?|monitor\w*|data|analytics|developers?|domains?|dns|scrap\w+|crawl\w*|search engine|ai models?|llms?|vector|automation|browser)\b/i],
];

/** The kind of an app: { kind: 'work' | 'money' | 'code' | 'design', at: how well known it is in it (0 = the best) }. */
export function kindOf(id, words = '') {
  return OF.get(id) || { kind: WORDS.find(([, test]) => test.test(words))?.[0] || 'work', at: 999 };
}
