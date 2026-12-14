// Regional two-level country TLDs + Public Suffix List (PSL) multi-tenant hosting suffixes.
// Treating multi-tenant suffixes (e.g. github.io, pages.dev, vercel.app) as public suffixes ensures:
//   1. `victim.github.io` -> `evil.github.io` is accurately classified as CROSS-SITE (`isSameSite === false`).
//   2. Trusting `my-site.pages.dev` ONLY trusts `my-site.pages.dev`, never every `*.pages.dev` tenant!
const MULTI_PART_TLDS = new Set([
  'com.tw', 'org.tw', 'gov.tw', 'edu.tw', 'net.tw', 'idv.tw', 'game.tw', 'club.tw', 'ebiz.tw', 'mil.tw',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
  'co.jp', 'ne.jp', 'or.jp', 'go.jp', 'ac.jp', 'ed.jp', 'lg.jp', 'gr.jp',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.hk', 'org.hk', 'gov.hk', 'edu.hk', 'net.hk', 'idv.hk',
  'com.sg', 'gov.sg', 'edu.sg', 'net.sg', 'org.sg',
  'com.my', 'net.my', 'org.my', 'gov.my', 'edu.my',
  'com.vn', 'net.vn', 'org.vn', 'gov.vn', 'edu.vn',
  'com.ph', 'net.ph', 'org.ph', 'gov.ph', 'edu.ph',
  'co.th', 'or.th', 'ac.th', 'go.th', 'in.th',
  'co.id', 'or.id', 'ac.id', 'go.id', 'web.id',
  'com.au', 'net.au', 'org.au', 'gov.au',
  'co.kr', 'or.kr', 'go.kr', 'pe.kr', 'ne.kr', 're.kr',
  'com.br', 'com.mx', 'co.in', 'co.nz', 'co.za', 'com.tr', 'com.ar', 'com.co', 'com.pe',
  // Standard PSL multi-tenant cloud / static-hosting suffixes (each subdomain is an isolated tenant principal)
  'github.io', 'gitlab.io', 'bitbucket.io', 'pages.dev', 'workers.dev', 'r2.dev',
  'vercel.app', 'netlify.app', 'web.app', 'firebaseapp.com', 'appspot.com', 'run.app',
  'onrender.com', 'fly.dev', 'railway.app', 'surge.sh', 'itch.io', 'deno.dev',
  'blogspot.com', 'wordpress.com', 'cloudfront.net', 'azurewebsites.net', 'azurestaticapps.net',
  'amazonaws.com', 'ngrok-free.app', 'ngrok.io', 'trycloudflare.com',
  'huggingface.co', 'hf.space', 'replit.app', 'replit.dev', 'glitch.me', 'codepen.io',
  'jsfiddle.net', 'stackblitz.io', 'csb.app', 'supabase.co', 'myshopify.com', 'wixsite.com'
]);

const IPV4_REGEX = /^\d{1,3}(\.\d{1,3}){3}$/;
const NativeURL = globalThis.URL;

export function extractHostname(urlOrHost: string): string {
  if (!urlOrHost) return '';
  const trimmed = urlOrHost.trim();
  const normalized = /^blob:/i.test(trimmed) ? trimmed.slice(5) : trimmed;
  try {
    const u = normalized.includes('://') ? new NativeURL(normalized) : new NativeURL(`https://${normalized}`);
    return u.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return normalized.toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  }
}

/**
 * Lightweight eTLD+1 & multi-tenant PSL principal extractor.
 */
export function getRegistrableDomain(urlOrHost: string): string {
  const host = extractHostname(urlOrHost);
  if (!host || host === 'localhost' || IPV4_REGEX.test(host) || host.includes(':')) {
    return host;
  }
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function isSameSite(urlA: string, urlB: string): boolean {
  const domA = getRegistrableDomain(urlA);
  const domB = getRegistrableDomain(urlB);
  if (!domA || !domB) return false;
  return domA === domB;
}

export function isDomainInList(urlOrHost: string, list: readonly string[]): boolean {
  const host = extractHostname(urlOrHost);
  const reg = getRegistrableDomain(host);
  if (!host) return false;
  for (const entry of list) {
    const norm = entry.toLowerCase().trim().replace(/^\*\./, '');
    if (!norm) continue;
    // Prevent raw multi-tenant public suffix (e.g. "github.io") from accidentally matching unrelated tenants
    if (MULTI_PART_TLDS.has(norm)) continue;
    if (host === norm || reg === norm || host.endsWith(`.${norm}`)) {
      return true;
    }
  }
  return false;
}
