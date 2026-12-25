import { createRequire } from 'node:module';
import type * as CheerioNS from 'cheerio';
import { Agent, fetch as undiciFetch, ProxyAgent, type Dispatcher } from 'undici';
import type { AppConfig } from './config.js';
import { applyTransform, evaluateCondition } from './condition.js';
import { createSafeLookup, validateOutboundUrl } from './security.js';
import type {
  BrowserStep,
  ConditionOperator,
  ExtractMode,
  FetchMode,
  InspectResult,
  MonitorRule,
  RuleInspectBreakdown,
  RulesLogic,
  ValueTransform,
} from './types.js';

const require = createRequire(import.meta.url);
let cachedCheerio: typeof CheerioNS | null = null;
function getCheerio(): typeof CheerioNS {
  if (!cachedCheerio) {
    cachedCheerio = require('cheerio') as typeof CheerioNS;
  }
  return cachedCheerio;
}

const safeAgentCache = new Map<boolean, Agent>();
function getSafeAgent(allowPrivateNetworks: boolean): Agent {
  let agent = safeAgentCache.get(allowPrivateNetworks);
  if (!agent) {
    agent = new Agent({
      connect: {
        lookup: createSafeLookup(allowPrivateNetworks) as never,
      },
    });
    safeAgentCache.set(allowPrivateNetworks, agent);
  }
  return agent;
}

export interface FetchPageOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | null;
  fetchMode?: FetchMode;
  browserSteps?: BrowserStep[];
  interceptUrlPattern?: string | null;
  proxyUrl?: string | null;
  etag?: string | null;
  lastModified?: string | null;
  waitMs?: number;
}

export interface FetchedPage {
  finalUrl: string;
  statusCode: number;
  contentType: string;
  body: string;
  durationMs: number;
  notModified?: boolean;
  etag?: string | null;
  lastModified?: string | null;
}

/** Fetches a target URL via DNS-pinned HTTP (with 304 & proxy support) or pooled Playwright. */
export async function fetchPage(
  url: string,
  options: FetchPageOptions,
  config: AppConfig
): Promise<FetchedPage> {
  const start = Date.now();
  const mode = options.fetchMode ?? 'http';

  if (mode === 'agent') {
    throw new Error('Agent push monitors receive checks via POST /api/monitors/:id/ingest');
  }

  if (mode === 'browser') {
    return fetchWithBrowser(url, options, config, start);
  }

  return fetchWithHttp(url, options, config, start);
}

async function fetchWithHttp(
  rawUrl: string,
  options: FetchPageOptions,
  config: AppConfig,
  startTime: number
): Promise<FetchedPage> {
  let currentUrl = rawUrl;
  const maxRedirects = 5;

  let dispatcher: Dispatcher = getSafeAgent(config.allowPrivateNetworks);
  let proxyAgent: ProxyAgent | null = null;
  if (options.proxyUrl) {
    await validateOutboundUrl(options.proxyUrl, config.allowPrivateNetworks);
    proxyAgent = new ProxyAgent(options.proxyUrl);
    dispatcher = proxyAgent;
  }

  try {
    for (let hop = 0; hop <= maxRedirects; hop++) {
      const validated = await validateOutboundUrl(currentUrl, config.allowPrivateNetworks);

      const headers: Record<string, string> = {
        'User-Agent': config.userAgent,
        Accept: 'text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
      };

      if (hop === 0) {
        if (options.etag) headers['If-None-Match'] = options.etag;
        if (options.lastModified) headers['If-Modified-Since'] = options.lastModified;
      }

      if (options.headers) {
        for (const [k, v] of Object.entries(options.headers)) {
          if (k.trim()) headers[k.trim()] = v;
        }
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), config.requestTimeoutMs);

      try {
        const method = hop === 0 ? options.method ?? 'GET' : 'GET';
        const response = await undiciFetch(validated.toString(), {
          method,
          headers,
          body: hop === 0 && method === 'POST' ? options.body ?? undefined : undefined,
          redirect: 'manual',
          dispatcher,
          signal: controller.signal,
        });

        if (response.status === 304) {
          return {
            finalUrl: validated.toString(),
            statusCode: 304,
            contentType: 'text/plain',
            body: '',
            durationMs: Date.now() - startTime,
            notModified: true,
            etag: response.headers.get('etag') ?? options.etag ?? null,
            lastModified: response.headers.get('last-modified') ?? options.lastModified ?? null,
          };
        }

        if (response.status >= 300 && response.status < 400) {
          const location = response.headers.get('location');
          if (!location) {
            throw new Error(`Redirect (${response.status}) missing Location header`);
          }
          currentUrl = new URL(location, validated).toString();
          continue;
        }

        const contentType = response.headers.get('content-type') || 'text/html';
        const body = await readBodyWithLimit(response as unknown as Response, 5 * 1024 * 1024);

        return {
          finalUrl: validated.toString(),
          statusCode: response.status,
          contentType,
          body,
          durationMs: Date.now() - startTime,
          etag: response.headers.get('etag'),
          lastModified: response.headers.get('last-modified'),
        };
      } finally {
        clearTimeout(timer);
      }
    }

    throw new Error('Too many redirects');
  } finally {
    if (proxyAgent) {
      await proxyAgent.close().catch(() => {});
    }
  }
}

async function readBodyWithLimit(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) {
    return response.text();
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`Response body exceeded ${Math.round(maxBytes / (1024 * 1024))}MB limit`);
      }
      chunks.push(value);
    }
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(combined);
}

type PlaywrightModule = {
  chromium: {
    launch: (opts: Record<string, unknown>) => Promise<BrowserLike>;
    connect?: (endpoint: string) => Promise<BrowserLike>;
  };
};
type BrowserLike = {
  isConnected?: () => boolean;
  newContext: (opts?: Record<string, unknown>) => Promise<ContextLike>;
  close: () => Promise<void>;
};
type ContextLike = {
  newPage: () => Promise<PageLike>;
  close: () => Promise<void>;
};
type PageLike = {
  route?: (
    url: string | RegExp | ((url: URL) => boolean),
    handler: (route: {
      request: () => { isNavigationRequest: () => boolean; method: () => string; url: () => string };
      continue: (overrides?: Record<string, unknown>) => Promise<void>;
      abort: (errorCode?: string) => Promise<void>;
    }) => Promise<void> | void
  ) => Promise<void>;
  on?: (
    event: string,
    handler: (res: {
      url: () => string;
      status: () => number;
      headers: () => Record<string, string>;
      text: () => Promise<string>;
    }) => void
  ) => void;
  goto: (
    url: string,
    opts?: Record<string, unknown>
  ) => Promise<{ status: () => number; headers: () => Record<string, string> } | null>;
  waitForSelector?: (selector: string, opts?: Record<string, unknown>) => Promise<unknown>;
  click?: (selector: string, opts?: Record<string, unknown>) => Promise<void>;
  fill?: (selector: string, value: string, opts?: Record<string, unknown>) => Promise<void>;
  evaluate?: (fn: string | (() => void)) => Promise<unknown>;
  waitForTimeout: (ms: number) => Promise<void>;
  content: () => Promise<string>;
  url: () => string;
};

let sharedBrowser: BrowserLike | null = null;
let sharedBrowserTimer: NodeJS.Timeout | null = null;
let browserQueue: Promise<unknown> = Promise.resolve();

/** Closes the shared headless Chromium browser instance if open. */
export async function closeSharedBrowser(): Promise<void> {
  if (sharedBrowserTimer) {
    clearTimeout(sharedBrowserTimer);
    sharedBrowserTimer = null;
  }
  if (sharedBrowser) {
    const b = sharedBrowser;
    sharedBrowser = null;
    await b.close().catch(() => {});
  }
}

function scheduleBrowserIdleClose(): void {
  if (sharedBrowserTimer) clearTimeout(sharedBrowserTimer);
  sharedBrowserTimer = setTimeout(() => {
    void closeSharedBrowser();
  }, 60_000);
  sharedBrowserTimer.unref();
}

async function getSharedBrowser(config: AppConfig): Promise<BrowserLike> {
  if (sharedBrowser && (sharedBrowser.isConnected ? sharedBrowser.isConnected() : true)) {
    return sharedBrowser;
  }

  let pw: PlaywrightModule | null = null;
  for (const pkg of ['playwright', 'playwright-core']) {
    try {
      pw = (await import(pkg)) as unknown as PlaywrightModule;
      break;
    } catch {
      // Try next package
    }
  }

  if (!pw) {
    throw new Error(
      'Headless Browser mode requires Playwright/Chromium on the VPS (run `npm install playwright && npx playwright install chromium` or use the browser Docker build), or use Fast HTTP mode.'
    );
  }

  sharedBrowser =
    config.browserWsEndpoint && pw.chromium.connect
      ? await pw.chromium.connect(config.browserWsEndpoint)
      : await pw.chromium.launch({
          headless: true,
          args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
        });

  return sharedBrowser;
}

async function fetchWithBrowser(
  rawUrl: string,
  options: FetchPageOptions,
  config: AppConfig,
  startTime: number
): Promise<FetchedPage> {
  const validated = await validateOutboundUrl(rawUrl, config.allowPrivateNetworks);
  if (options.proxyUrl) {
    await validateOutboundUrl(options.proxyUrl, config.allowPrivateNetworks);
  }

  // Serialize headless browser checks to prevent simultaneous Chromium memory spikes
  const run = browserQueue.then(async () => {
    const browser = await getSharedBrowser(config);
    const contextOpts: Record<string, unknown> = {
      userAgent: config.userAgent,
      extraHTTPHeaders: options.headers,
    };
    if (options.proxyUrl) {
      contextOpts.proxy = { server: options.proxyUrl };
    }
    const context = await browser.newContext(contextOpts);
    try {
      const page = await context.newPage();

      let interceptedBody: string | null = null;
      let interceptedContentType: string | null = null;
      let interceptedStatus: number | null = null;
      const pattern = options.interceptUrlPattern?.trim() || null;

      if (pattern && page.on) {
        page.on('response', (res) => {
          void (async () => {
            try {
              const resUrl = res.url();
              if (!resUrl.includes(pattern)) return;
              const bodyText = await res.text();
              if (Buffer.byteLength(bodyText, 'utf8') <= 5 * 1024 * 1024) {
                interceptedBody = bodyText;
                interceptedStatus = res.status();
                interceptedContentType =
                  res.headers()['content-type'] || 'application/json';
              }
            } catch {
              // Ignore unread response stream errors
            }
          })();
        });
      }

      if (page.route) {
        let initialNavHandled = false;
        await page.route('**/*', async (route) => {
          const req = route.request();
          const reqUrl = req.url();
          if (reqUrl.startsWith('http://') || reqUrl.startsWith('https://')) {
            try {
              await validateOutboundUrl(reqUrl, config.allowPrivateNetworks);
            } catch {
              await route.abort('blockedbyclient');
              return;
            }
          }
          if (options.method === 'POST' && !initialNavHandled && req.isNavigationRequest()) {
            initialNavHandled = true;
            await route.continue({
              method: 'POST',
              postData: options.body ?? undefined,
            });
            return;
          }
          await route.continue();
        });
      }

      const res = await page.goto(validated.toString(), {
        waitUntil: 'domcontentloaded',
        timeout: config.requestTimeoutMs,
      });

      const steps = options.browserSteps ?? [];
      if (steps.length > 0) {
        for (const step of steps) {
          const timeout = Math.min(15000, step.timeoutMs ?? 5000);
          if (step.action === 'wait_ms') {
            await page.waitForTimeout(Math.min(10000, step.timeoutMs ?? 1000));
          } else if (step.action === 'wait_selector' && step.selector && page.waitForSelector) {
            await page.waitForSelector(step.selector, { timeout });
          } else if (step.action === 'click' && step.selector && page.click) {
            await page.click(step.selector, { timeout });
          } else if (step.action === 'fill' && step.selector && page.fill) {
            await page.fill(step.selector, step.value ?? '', { timeout });
          } else if (step.action === 'scroll' && page.evaluate) {
            await page.evaluate('window.scrollBy(0, window.innerHeight || 800)');
          }
        }
      } else {
        await page.waitForTimeout(Math.min(5000, options.waitMs ?? 1500));
      }

      const body = interceptedBody ?? (await page.content());
      if (Buffer.byteLength(body, 'utf8') > 5 * 1024 * 1024) {
        throw new Error('Response body exceeded 5MB limit');
      }

      const statusCode = interceptedStatus ?? res?.status() ?? 200;
      const contentType =
        interceptedContentType ?? res?.headers()['content-type'] ?? 'text/html';

      return {
        finalUrl: page.url() || validated.toString(),
        statusCode,
        contentType,
        body,
        durationMs: Date.now() - startTime,
      };
    } finally {
      await context.close().catch(() => {});
      scheduleBrowserIdleClose();
    }
  });

  browserQueue = run.catch(() => {});
  return run;
}

/** Extracts a target value from HTML, JSON, or plain text using the configured extract mode. */
export function extractValue(
  body: string,
  contentType: string,
  opts: {
    extractMode: ExtractMode;
    selector: string;
    attrName?: string | null;
    regexPattern?: string | null;
    transform: ValueTransform;
  }
): { value: string | null; rawValue: string | null; exists: boolean; matchCount: number } {
  const { extractMode, selector, attrName, regexPattern, transform } = opts;

  if (extractMode === 'json_path') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      return { value: null, rawValue: null, exists: false, matchCount: 0 };
    }
    const found = resolveJsonPath(parsed, selector);
    if (found === undefined) {
      return { value: null, rawValue: null, exists: false, matchCount: 0 };
    }
    const rawValue =
      found === null ? 'null' : typeof found === 'object' ? JSON.stringify(found) : String(found);
    return {
      value: applyTransform(rawValue, transform),
      rawValue,
      exists: true,
      matchCount: 1,
    };
  }

  if (extractMode === 'regex') {
    const pattern = regexPattern || selector;
    if (!pattern) {
      return { value: null, rawValue: null, exists: false, matchCount: 0 };
    }
    const re = new RegExp(pattern, 'm');
    const match = body.match(re);
    if (!match) {
      return { value: null, rawValue: null, exists: false, matchCount: 0 };
    }
    const rawValue = match[1] !== undefined ? match[1] : match[0];
    return {
      value: applyTransform(rawValue, transform),
      rawValue,
      exists: true,
      matchCount: 1,
    };
  }

  if (extractMode === 'full_text') {
    let rawValue = body;
    if (contentType.includes('html') || body.trimStart().startsWith('<')) {
      const $ = getCheerio().load(body);
      $('script, style, noscript').remove();
      rawValue = $('body').text() || $.root().text();
    }
    return {
      value: applyTransform(rawValue, transform),
      rawValue,
      exists: rawValue.trim().length > 0,
      matchCount: rawValue.trim().length > 0 ? 1 : 0,
    };
  }

  // Embedded <script> JSON mode: "<cssSelector> :: <jsonPath>" or "<jsonPath>" (searches ld+json / __NEXT_DATA__)
  if (extractMode === 'script_json') {
    if (!selector.trim()) {
      return { value: null, rawValue: null, exists: false, matchCount: 0 };
    }
    const sepIdx = selector.indexOf('::');
    const scriptSelector =
      sepIdx >= 0
        ? selector.slice(0, sepIdx).trim() || 'script[type="application/ld+json"], script#__NEXT_DATA__'
        : 'script[type="application/ld+json"], script#__NEXT_DATA__';
    const jsonPathExpr = sepIdx >= 0 ? selector.slice(sepIdx + 2).trim() : selector.trim();

    const $ = getCheerio().load(body);
    const scripts = $(scriptSelector);
    if (scripts.length === 0) {
      return { value: null, rawValue: null, exists: false, matchCount: 0 };
    }

    for (let i = 0; i < scripts.length; i++) {
      const rawJson = $(scripts[i]).html()?.trim() || $(scripts[i]).text().trim();
      if (!rawJson) continue;
      try {
        const parsed = JSON.parse(rawJson) as unknown;
        const candidates = Array.isArray(parsed) ? parsed : [parsed];
        for (const candidate of candidates) {
          const found = resolveJsonPath(candidate, jsonPathExpr);
          if (found !== undefined) {
            const rawValue =
              found === null ? 'null' : typeof found === 'object' ? JSON.stringify(found) : String(found);
            return {
              value: applyTransform(rawValue, transform),
              rawValue,
              exists: true,
              matchCount: scripts.length,
            };
          }
        }
      } catch {
        // Ignore malformed script JSON blocks and continue
      }
    }

    return { value: null, rawValue: null, exists: false, matchCount: scripts.length };
  }

  // CSS modes (css_text, css_all_text, css_html, css_attr, css_count)
  if (!selector.trim()) {
    return { value: null, rawValue: null, exists: false, matchCount: 0 };
  }

  const $ = getCheerio().load(body);
  const matched = $(selector);
  const count = matched.length;

  if (extractMode === 'css_count') {
    const rawValue = String(count);
    return {
      value: applyTransform(rawValue, transform),
      rawValue,
      exists: count > 0,
      matchCount: count,
    };
  }

  if (count === 0) {
    return { value: null, rawValue: null, exists: false, matchCount: 0 };
  }

  if (extractMode === 'css_all_text') {
    const texts: string[] = [];
    matched.each((_, el) => {
      const t = $(el).text().replace(/\s+/g, ' ').trim();
      if (t) texts.push(t);
    });
    if (texts.length === 0) {
      return { value: null, rawValue: null, exists: false, matchCount: count };
    }
    const rawValue = texts.join(' | ');
    return {
      value: applyTransform(rawValue, transform),
      rawValue,
      exists: true,
      matchCount: count,
    };
  }

  const first = matched.first();
  let rawValue: string | null = null;

  if (extractMode === 'css_html') {
    rawValue = first.html() ?? '';
  } else if (extractMode === 'css_attr') {
    const attr = attrName?.trim();
    if (!attr) {
      return { value: null, rawValue: null, exists: false, matchCount: count };
    }
    const attrVal = first.attr(attr);
    if (attrVal === undefined) {
      return { value: null, rawValue: null, exists: false, matchCount: count };
    }
    rawValue = attrVal;
  } else {
    // css_text
    rawValue = first.text();
  }

  return {
    value: applyTransform(rawValue, transform),
    rawValue,
    exists: true,
    matchCount: count,
  };
}

export function resolveJsonPath(obj: unknown, pathExpr: string): unknown {
  const cleaned = pathExpr.trim();
  if (!cleaned) return obj;

  // Support dot notation and [index] brackets, e.g. data.items[0].price
  const tokens: string[] = [];
  const regex = /[^.[\]]+|\[(\d+|"[^"]*"|'[^']*')\]/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(cleaned)) !== null) {
    let token = match[1] !== undefined ? match[1] : match[0];
    if (
      (token.startsWith('"') && token.endsWith('"')) ||
      (token.startsWith("'") && token.endsWith("'"))
    ) {
      token = token.slice(1, -1);
    }
    tokens.push(token);
  }

  let current: unknown = obj;
  for (const key of tokens) {
    if (current === null || current === undefined) return undefined;
    if (Array.isArray(current)) {
      const idx = Number(key);
      if (!Number.isInteger(idx) || idx < 0 || idx >= current.length) return undefined;
      current = current[idx];
    } else if (typeof current === 'object') {
      if (!(key in (current as Record<string, unknown>))) return undefined;
      current = (current as Record<string, unknown>)[key];
    } else {
      return undefined;
    }
  }
  return current;
}

/**
 * Sanitizes fetched HTML for a sandboxed iframe preview and injects a click-to-select
 * script that posts the chosen CSS selector back to the parent dashboard.
 */
export function buildPreviewHtml(html: string, baseUrl: string): string {
  const $ = getCheerio().load(html);
  // Strip executable scripts and meta refreshes so sandboxed preview stays clean & inert
  $('script, noscript, meta[http-equiv="refresh"]').remove();

  // Remove inline event handlers (onclick, onload, etc.)
  $('*').each((_, el) => {
    if ('attribs' in el && el.attribs) {
      for (const attr of Object.keys(el.attribs)) {
        if (attr.toLowerCase().startsWith('on')) {
          $(el).removeAttr(attr);
        }
      }
    }
  });

  if ($('head').length === 0) {
    $.root().prepend('<head></head>');
  }

  // Ensure relative assets resolve against the target site
  $('base').remove();
  $('head').prepend(`<base href="${escapeHtmlAttr(baseUrl)}" target="_blank">`);

  const pickerStyle = `
    <style id="__notifme_picker_style">
      .__notifme-hover {
        outline: 2px dashed #111111 !important;
        box-shadow: 0 0 0 2px rgba(255, 255, 255, 0.9) !important;
        outline-offset: 2px !important;
        cursor: crosshair !important;
      }
      .__notifme-selected {
        outline: 3px solid #000000 !important;
        box-shadow: 0 0 0 4px rgba(255, 255, 255, 0.95) !important;
        outline-offset: 2px !important;
      }
    </style>
  `;

  const pickerScript = `
    <script>
      (function () {
        var hovered = null;
        var selected = null;
        var STABLE_ATTRS = [
          'data-testid', 'data-test', 'data-qa', 'data-cy', 'itemprop',
          'name', 'aria-label', 'data-sku', 'data-size', 'role'
        ];
        var UTILITY_CLASS_RE = /^(flex|grid|block|inline|hidden|relative|absolute|fixed|sticky|w-|h-|min-|max-|p-|px-|py-|pt-|pb-|pl-|pr-|m-|mx-|my-|mt-|mb-|ml-|mr-|text-|font-|bg-|border|rounded|shadow|gap-|space-|items-|justify-|col-|row-|z-|opacity-|overflow-|transition|duration-|hover:|focus:|sm:|md:|lg:|xl:)/;
        var HASH_CLASS_RE = /^(css-|sc-|jsx-|svelte-|astro-|_[a-z0-9]{4,}$|[a-z0-9_-]+__[a-z0-9_-]{4,}$)/i;

        function cssEscape(str) {
          if (window.CSS && CSS.escape) return CSS.escape(str);
          return String(str).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
        }

        function isUnique(sel) {
          try {
            return document.querySelectorAll(sel).length === 1;
          } catch (e) {
            return false;
          }
        }

        function isStableId(id) {
          if (!id || id.length > 50) return false;
          if (/^:r[0-9a-z]+:$/i.test(id)) return false; // React useId
          if (/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(id)) return false; // UUID
          if (/[0-9]{5,}|[0-9a-f]{10,}/i.test(id)) return false; // generated suffix
          if (/^(ember|yui|react-select|headlessui|radix-)/i.test(id)) return false;
          return true;
        }

        function getSemanticClasses(el) {
          return Array.from(el.classList || []).filter(function (c) {
            if (!c || c.startsWith('__notifme-') || c.length > 45) return false;
            if (UTILITY_CLASS_RE.test(c) || HASH_CLASS_RE.test(c)) return false;
            return true;
          });
        }

        function getAttrSelector(el) {
          var tag = el.tagName.toLowerCase();
          for (var i = 0; i < STABLE_ATTRS.length; i++) {
            var attr = STABLE_ATTRS[i];
            var val = el.getAttribute(attr);
            if (val && val.length <= 80 && val.indexOf('"') === -1 && val.indexOf('\\n') === -1) {
              var s1 = '[' + attr + '="' + val.replace(/\\\\/g, '\\\\\\\\') + '"]';
              if (isUnique(s1)) return s1;
              var s2 = tag + s1;
              if (isUnique(s2)) return s2;
            }
          }
          return null;
        }

        function getAnchor(el) {
          if (isStableId(el.id)) {
            var idSel = '#' + cssEscape(el.id);
            if (isUnique(idSel)) return idSel;
          }
          var attrSel = getAttrSelector(el);
          if (attrSel) return attrSel;
          return null;
        }

        function buildSegment(el, includeNth) {
          var tag = el.tagName.toLowerCase();
          for (var i = 0; i < STABLE_ATTRS.length; i++) {
            var attr = STABLE_ATTRS[i];
            var val = el.getAttribute(attr);
            if (val && val.length <= 60 && val.indexOf('"') === -1 && val.indexOf('\\n') === -1) {
              return tag + '[' + attr + '="' + val.replace(/\\\\/g, '\\\\\\\\') + '"]';
            }
          }
          var classes = getSemanticClasses(el);
          var seg = tag;
          if (classes.length > 0) {
            seg += classes.slice(0, 2).map(function (c) { return '.' + cssEscape(c); }).join('');
          }
          if (includeNth && el.parentElement) {
            var siblings = Array.from(el.parentElement.children).filter(function (s) {
              return s.tagName === el.tagName;
            });
            if (siblings.length > 1) {
              seg += ':nth-of-type(' + (siblings.indexOf(el) + 1) + ')';
            }
          }
          return seg;
        }

        function computeSelectors(el) {
          var candidates = [];
          if (!el || el.nodeType !== 1) return { primary: '', candidates: [] };

          // 1. Direct stable ID or semantic attribute
          var directAnchor = getAnchor(el);
          if (directAnchor) {
            candidates.push({ label: 'Semantic', selector: directAnchor });
          }

          // 2. Semantic ancestor + descendant shortcut (resilient to wrapper divs)
          var leafSeg = buildSegment(el, false);
          var anc = el.parentElement;
          var depth = 0;
          while (anc && anc.nodeType === 1 && anc.tagName.toLowerCase() !== 'html' && depth < 14) {
            var ancAnchor = getAnchor(anc);
            if (ancAnchor) {
              var descCandidate = ancAnchor + ' ' + leafSeg;
              if (isUnique(descCandidate)) {
                candidates.push({ label: 'Anchored', selector: descCandidate });
                break;
              }
            }
            anc = anc.parentElement;
            depth++;
          }

          // 3. Structural path (up to 18 levels, stops at unique semantic anchor)
          var parts = [];
          var cur = el;
          var steps = 0;
          while (cur && cur.nodeType === 1 && cur.tagName.toLowerCase() !== 'html' && steps < 18) {
            var anchor = steps > 0 ? getAnchor(cur) : null;
            if (anchor) {
              parts.unshift(anchor);
              var anchoredPath = parts.join(' > ');
              if (isUnique(anchoredPath)) {
                candidates.push({ label: 'Path', selector: anchoredPath });
                break;
              }
            } else {
              parts.unshift(buildSegment(cur, true));
              var pathCandidate = parts.join(' > ');
              if (isUnique(pathCandidate)) {
                candidates.push({ label: 'Path', selector: pathCandidate });
                break;
              }
            }
            cur = cur.parentElement;
            steps++;
          }

          if (candidates.length === 0 && parts.length > 0) {
            candidates.push({ label: 'Path', selector: parts.join(' > ') });
          }

          // 4. Text-anchored Cheerio selector (great for buttons/labels without stable classes)
          var txt = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();
          if (txt && txt.length >= 2 && txt.length <= 40 && txt.indexOf('"') === -1) {
            var tag = el.tagName.toLowerCase();
            candidates.push({ label: 'Text', selector: tag + ':contains("' + txt + '")' });
          }

          // Deduplicate while preserving priority order
          var seen = {};
          var unique = [];
          for (var k = 0; k < candidates.length; k++) {
            var c = candidates[k];
            if (c.selector && !seen[c.selector]) {
              seen[c.selector] = true;
              unique.push(c);
            }
          }

          return {
            primary: unique.length > 0 ? unique[0].selector : '',
            candidates: unique
          };
        }

        document.addEventListener('mouseover', function (e) {
          var target = e.target;
          if (!target || target === document.body || target === document.documentElement) return;
          if (hovered && hovered !== target) hovered.classList.remove('__notifme-hover');
          hovered = target;
          hovered.classList.add('__notifme-hover');
        }, true);

        document.addEventListener('mouseout', function (e) {
          if (e.target && e.target.classList) {
            e.target.classList.remove('__notifme-hover');
          }
        }, true);

        document.addEventListener('click', function (e) {
          e.preventDefault();
          e.stopPropagation();
          var target = e.target;
          if (!target || target.nodeType !== 1) return;
          if (selected) selected.classList.remove('__notifme-selected');
          selected = target;
          selected.classList.remove('__notifme-hover');
          selected.classList.add('__notifme-selected');

          var result = computeSelectors(target);
          var text = (target.innerText || target.textContent || '').replace(/\\s+/g, ' ').trim();
          window.parent.postMessage({
            type: 'notifme-element-selected',
            selector: result.primary,
            candidates: result.candidates,
            text: text.slice(0, 500),
            tag: target.tagName.toLowerCase()
          }, '*');
        }, true);
      })();
    </script>
  `;

  $('head').append(pickerStyle);
  if ($('body').length > 0) {
    $('body').append(pickerScript);
  } else {
    $.root().append(pickerScript);
  }

  return $.html();
}

function escapeHtmlAttr(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export interface EvaluatedRulesResult {
  extractedValue: string | null;
  rawValue: string | null;
  exists: boolean;
  matchCount: number;
  conditionMet: boolean;
  conditionReason: string;
  ruleValues: Array<string | null>;
  ruleResults: RuleInspectBreakdown[];
}

/**
 * Evaluates a monitor's primary rule (with optional fallback selectors) and any extra rules
 * against a single fetched response, combining results using AND or OR logic.
 */
export function evaluateMonitorRules(params: {
  body: string;
  contentType: string;
  rules: MonitorRule[];
  rulesLogic: RulesLogic;
  primaryFallbacks?: string[];
  previousRuleValues?: Array<string | null>;
}): EvaluatedRulesResult {
  const {
    body,
    contentType,
    rules,
    rulesLogic,
    primaryFallbacks = [],
    previousRuleValues = [],
  } = params;

  const results: Array<{
    label: string;
    value: string | null;
    rawValue: string | null;
    exists: boolean;
    matchCount: number;
    matchedSelector?: string;
    met: boolean;
    reason: string;
  }> = rules.map((rule, idx) => {
    const label = rule.label?.trim() || `Rule ${idx + 1}`;
    const candidateSelectors =
      idx === 0 && primaryFallbacks.length > 0
        ? [rule.selector, ...primaryFallbacks.map((s) => s.trim()).filter(Boolean)]
        : [rule.selector];

    let extracted = extractValue(body, contentType, {
      extractMode: rule.extractMode,
      selector: candidateSelectors[0] ?? '',
      attrName: rule.attrName,
      regexPattern: rule.regexPattern,
      transform: rule.transform,
    });
    let matchedSelector = extracted.exists ? candidateSelectors[0] : undefined;

    for (let sIdx = 1; !extracted.exists && sIdx < candidateSelectors.length; sIdx++) {
      const nextTry = extractValue(body, contentType, {
        extractMode: rule.extractMode,
        selector: candidateSelectors[sIdx],
        attrName: rule.attrName,
        regexPattern: rule.regexPattern,
        transform: rule.transform,
      });
      if (nextTry.exists) {
        extracted = nextTry;
        matchedSelector = candidateSelectors[sIdx];
        break;
      }
    }

    const evalResult = evaluateCondition({
      operator: rule.conditionOp,
      expected: rule.conditionValue,
      actual: extracted.value,
      exists: extracted.exists,
      previousValue: previousRuleValues[idx] ?? null,
      caseSensitive: Boolean(rule.caseSensitive),
    });
    return {
      label,
      value: extracted.value,
      rawValue: extracted.rawValue,
      exists: extracted.exists,
      matchCount: extracted.matchCount,
      matchedSelector,
      met: evalResult.met,
      reason: evalResult.reason,
    };
  });

  if (results.length === 1) {
    const only = results[0];
    return {
      extractedValue: only.value,
      rawValue: only.rawValue,
      exists: only.exists,
      matchCount: only.matchCount,
      conditionMet: only.met,
      conditionReason: only.reason,
      ruleValues: [only.value],
      ruleResults: [
        {
          label: only.label,
          extractedValue: only.value,
          exists: only.exists,
          matchedSelector: only.matchedSelector,
          conditionMet: only.met,
          conditionReason: only.reason,
        },
      ],
    };
  }

  const matchedCount = results.filter((r) => r.met).length;
  const conditionMet =
    rulesLogic === 'OR' ? matchedCount > 0 : matchedCount === results.length;

  const summaryValue = results
    .map((r) => `${r.label}: ${r.value ?? '(empty)'}`)
    .join(' | ');
  const matchingSummary = results
    .filter((r) => r.met)
    .map((r) => `${r.label} (${r.reason})`)
    .join('; ');

  const conditionReason = conditionMet
    ? `${rulesLogic} matched ${matchedCount}/${results.length}${matchingSummary ? `: ${matchingSummary}` : ''}`
    : `${rulesLogic} matched ${matchedCount}/${results.length}`;

  return {
    extractedValue: summaryValue,
    rawValue: summaryValue,
    exists: results.some((r) => r.exists),
    matchCount: results.reduce((acc, r) => acc + r.matchCount, 0),
    conditionMet,
    conditionReason,
    ruleValues: results.map((r) => r.value),
    ruleResults: results.map((r) => ({
      label: r.label,
      extractedValue: r.value,
      exists: r.exists,
      matchedSelector: r.matchedSelector,
      conditionMet: r.met,
      conditionReason: r.reason,
    })),
  };
}

/** Error raised when a target returns an unexpected HTTP 4xx/5xx status code. */
export class HttpStatusError extends Error {
  constructor(public readonly statusCode: number) {
    super(`HTTP ${statusCode} error`);
    this.name = 'HttpStatusError';
  }
}

/** Validates CSS selector, attribute, JSON path, and regex syntax for a rule before saving. */
export function validateRuleSyntax(
  rule: Partial<MonitorRule> & {
    extractMode?: ExtractMode;
    selector?: string;
    attrName?: string | null;
    regexPattern?: string | null;
    conditionOp?: ConditionOperator;
    conditionValue?: string;
    caseSensitive?: boolean;
  },
  label = 'Primary rule'
): void {
  const mode = rule.extractMode ?? 'css_text';
  const selector = (rule.selector ?? '').trim();

  if (
    mode === 'css_text' ||
    mode === 'css_all_text' ||
    mode === 'css_html' ||
    mode === 'css_attr' ||
    mode === 'css_count'
  ) {
    if (!selector) {
      throw new Error(`${label}: CSS selector is required for ${mode}`);
    }
    try {
      getCheerio().load('')(selector);
    } catch (err) {
      throw new Error(`${label}: Invalid CSS selector "${selector}": ${(err as Error).message}`);
    }
    if (mode === 'css_attr' && !(rule.attrName ?? '').trim()) {
      throw new Error(`${label}: Attribute name is required for css_attr`);
    }
  } else if (mode === 'script_json') {
    if (!selector) {
      throw new Error(`${label}: JSON path is required for script_json`);
    }
    const sepIdx = selector.indexOf('::');
    if (sepIdx >= 0) {
      const cssPart = selector.slice(0, sepIdx).trim();
      const jsonPart = selector.slice(sepIdx + 2).trim();
      if (!jsonPart) {
        throw new Error(`${label}: JSON path after "::" cannot be empty`);
      }
      if (cssPart) {
        try {
          getCheerio().load('')(cssPart);
        } catch (err) {
          throw new Error(`${label}: Invalid script CSS selector "${cssPart}": ${(err as Error).message}`);
        }
      }
    }
  } else if (mode === 'regex') {
    const pattern = (rule.regexPattern ?? selector).trim();
    if (!pattern) {
      throw new Error(`${label}: Regex pattern is required for regex extract mode`);
    }
    try {
      new RegExp(pattern, 'm');
    } catch (err) {
      throw new Error(`${label}: Invalid extract regex "${pattern}": ${(err as Error).message}`);
    }
  }

  if (rule.conditionOp === 'regex') {
    const condPattern = rule.conditionValue ?? '';
    try {
      new RegExp(condPattern, rule.caseSensitive ? '' : 'i');
    } catch (err) {
      throw new Error(`${label}: Invalid condition regex "${condPattern}": ${(err as Error).message}`);
    }
  }
}

/** Validates a monitor's primary rule, fallback selectors, and any extra rules before persistence. */
export function validateMonitorRulesInput(input: {
  extractMode?: ExtractMode;
  selector?: string;
  selectorFallbacks?: string[];
  attrName?: string | null;
  regexPattern?: string | null;
  conditionOp?: ConditionOperator;
  conditionValue?: string;
  caseSensitive?: boolean;
  extraRules?: MonitorRule[];
  proxyUrl?: string | null;
  quietHoursStart?: string | null;
  quietHoursEnd?: string | null;
}): void {
  validateRuleSyntax(input, 'Primary rule');
  if (Array.isArray(input.selectorFallbacks)) {
    input.selectorFallbacks.forEach((fb, idx) => {
      if (!fb.trim()) return;
      validateRuleSyntax(
        {
          extractMode: input.extractMode,
          selector: fb,
          attrName: input.attrName,
          regexPattern: input.extractMode === 'regex' ? fb : null,
        },
        `Fallback selector ${idx + 1}`
      );
    });
  }
  if (Array.isArray(input.extraRules)) {
    input.extraRules.forEach((rule, idx) => {
      validateRuleSyntax(rule, rule.label?.trim() || `Extra rule ${idx + 1}`);
    });
  }
  if (input.proxyUrl) {
    let parsed: URL;
    try {
      parsed = new URL(input.proxyUrl);
    } catch {
      throw new Error('Invalid proxyUrl format');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('proxyUrl must use http: or https:');
    }
  }
  const timeRe = /^([01]\d|2[0-3]):[0-5]\d$/;
  if (input.quietHoursStart && !timeRe.test(input.quietHoursStart)) {
    throw new Error('quietHoursStart must be HH:MM (24h)');
  }
  if (input.quietHoursEnd && !timeRe.test(input.quietHoursEnd)) {
    throw new Error('quietHoursEnd must be HH:MM (24h)');
  }
}

export async function inspectUrl(
  params: {
    url: string;
    method?: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: string | null;
    fetchMode?: FetchMode;
    browserSteps?: BrowserStep[];
    interceptUrlPattern?: string | null;
    proxyUrl?: string | null;
    extractMode?: ExtractMode;
    selector?: string;
    selectorFallbacks?: string[];
    attrName?: string | null;
    regexPattern?: string | null;
    transform?: ValueTransform;
    conditionOp?: ConditionOperator;
    conditionValue?: string;
    caseSensitive?: boolean;
    extraRules?: MonitorRule[];
    rulesLogic?: RulesLogic;
    allowHttpError?: boolean;
    includePreview?: boolean;
  },
  config: AppConfig
): Promise<InspectResult> {
  validateMonitorRulesInput(params);

  const fetched = await fetchPage(
    params.url,
    {
      method: params.method,
      headers: params.headers,
      body: params.body,
      fetchMode: params.fetchMode,
      browserSteps: params.browserSteps,
      interceptUrlPattern: params.interceptUrlPattern,
      proxyUrl: params.proxyUrl,
    },
    config
  );

  const primaryRule: MonitorRule = {
    label: params.extraRules && params.extraRules.length > 0 ? 'Rule 1' : undefined,
    extractMode: params.extractMode ?? 'css_text',
    selector: params.selector ?? '',
    attrName: params.attrName,
    regexPattern: params.regexPattern,
    transform: params.transform ?? 'trim',
    conditionOp: params.conditionOp ?? 'contains',
    conditionValue: params.conditionValue ?? '',
    caseSensitive: params.caseSensitive ?? false,
  };

  const allRules = [primaryRule, ...(params.extraRules ?? [])];
  const isHttpError = !params.allowHttpError && fetched.statusCode >= 400;
  const evaluated = evaluateMonitorRules({
    body: fetched.body,
    contentType: fetched.contentType,
    rules: allRules,
    rulesLogic: params.rulesLogic ?? 'AND',
    primaryFallbacks: params.selectorFallbacks,
  });

  const isHtml = fetched.contentType.includes('html') || fetched.body.trimStart().startsWith('<');
  const previewHtml =
    params.includePreview && isHtml ? buildPreviewHtml(fetched.body, fetched.finalUrl) : undefined;
  const structuredHints =
    params.includePreview && isHtml ? detectStructuredHints(fetched.body) : undefined;

  return {
    url: params.url,
    finalUrl: fetched.finalUrl,
    statusCode: fetched.statusCode,
    contentType: fetched.contentType,
    durationMs: fetched.durationMs,
    extractedValue: evaluated.extractedValue,
    rawValue: evaluated.rawValue,
    exists: evaluated.exists,
    matchCount: evaluated.matchCount,
    conditionMet: isHttpError
      ? false
      : params.conditionOp || allRules.length > 1
        ? evaluated.conditionMet
        : undefined,
    conditionReason: isHttpError
      ? `HTTP ${fetched.statusCode} error (monitor checks treat >=400 as errors unless allowHttpError is enabled)`
      : params.conditionOp || allRules.length > 1
        ? evaluated.conditionReason
        : undefined,
    ruleResults: allRules.length > 1 ? evaluated.ruleResults : undefined,
    structuredHints,
    previewHtml,
    rawPreview: params.includePreview && !isHtml ? fetched.body.slice(0, 12000) : undefined,
  };
}

function detectStructuredHints(html: string): string[] {
  const $ = getCheerio().load(html);
  const hints: string[] = [];
  if ($('script[type="application/ld+json"]').length > 0) {
    hints.push('ld+json');
  }
  if ($('script#__NEXT_DATA__').length > 0) {
    hints.push('#__NEXT_DATA__');
  }
  return hints;
}
