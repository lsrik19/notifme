import { createRequire } from 'node:module';
import type * as CheerioNS from 'cheerio';
import type { AppConfig } from './config.js';
import { applyTransform, evaluateCondition } from './condition.js';
import { validateOutboundUrl } from './security.js';
import type {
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

export interface FetchPageOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | null;
  fetchMode?: FetchMode;
  waitMs?: number;
}

export interface FetchedPage {
  finalUrl: string;
  statusCode: number;
  contentType: string;
  body: string;
  durationMs: number;
}

/** Fetches a target URL via Fast HTTP (with redirect SSRF re-checks) or optional Playwright. */
export async function fetchPage(
  url: string,
  options: FetchPageOptions,
  config: AppConfig
): Promise<FetchedPage> {
  const start = Date.now();
  const mode = options.fetchMode ?? 'http';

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

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated = await validateOutboundUrl(currentUrl, config.allowPrivateNetworks);

    const headers = new Headers({
      'User-Agent': config.userAgent,
      Accept: 'text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.9',
    });

    if (options.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        if (k.trim()) headers.set(k.trim(), v);
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.requestTimeoutMs);

    try {
      const method = hop === 0 ? options.method ?? 'GET' : 'GET';
      const response = await fetch(validated.toString(), {
        method,
        headers,
        body: hop === 0 && method === 'POST' ? options.body ?? undefined : undefined,
        redirect: 'manual',
        signal: controller.signal,
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location) {
          throw new Error(`Redirect (${response.status}) missing Location header`);
        }
        currentUrl = new URL(location, validated).toString();
        continue;
      }

      const contentType = response.headers.get('content-type') || 'text/html';
      const body = await readBodyWithLimit(response, 5 * 1024 * 1024);

      return {
        finalUrl: validated.toString(),
        statusCode: response.status,
        contentType,
        body,
        durationMs: Date.now() - startTime,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error('Too many redirects');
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

async function fetchWithBrowser(
  rawUrl: string,
  options: FetchPageOptions,
  config: AppConfig,
  startTime: number
): Promise<FetchedPage> {
  const validated = await validateOutboundUrl(rawUrl, config.allowPrivateNetworks);

  // Dynamically load playwright/playwright-core if installed, or connect via BROWSER_WS_ENDPOINT
  type PlaywrightModule = {
    chromium: {
      launch: (opts: Record<string, unknown>) => Promise<BrowserLike>;
      connectOverCDP?: (endpoint: string) => Promise<BrowserLike>;
      connect?: (endpoint: string) => Promise<BrowserLike>;
    };
  };
  type BrowserLike = {
    newContext: (opts?: Record<string, unknown>) => Promise<ContextLike>;
    close: () => Promise<void>;
  };
  type ContextLike = {
    newPage: () => Promise<PageLike>;
    close: () => Promise<void>;
  };
  type PageLike = {
    goto: (url: string, opts?: Record<string, unknown>) => Promise<{ status: () => number; headers: () => Record<string, string> } | null>;
    waitForTimeout: (ms: number) => Promise<void>;
    content: () => Promise<string>;
    url: () => string;
  };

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

  let browser: BrowserLike | null = null;
  try {
    if (config.browserWsEndpoint && pw.chromium.connect) {
      browser = await pw.chromium.connect(config.browserWsEndpoint);
    } else {
      browser = await pw.chromium.launch({
        headless: true,
        args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
      });
    }

    const context = await browser.newContext({
      userAgent: config.userAgent,
      extraHTTPHeaders: options.headers,
    });
    const page = await context.newPage();
    const res = await page.goto(validated.toString(), {
      waitUntil: 'domcontentloaded',
      timeout: config.requestTimeoutMs,
    });
    await page.waitForTimeout(Math.min(5000, options.waitMs ?? 1500));

    const body = await page.content();
    const statusCode = res?.status() ?? 200;
    const headers = res?.headers() ?? {};

    await context.close();

    return {
      finalUrl: page.url() || validated.toString(),
      statusCode,
      contentType: headers['content-type'] || 'text/html',
      body,
      durationMs: Date.now() - startTime,
    };
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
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

  // CSS modes (css_text, css_html, css_attr, css_count)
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
        outline: 2px solid #6366f1 !important;
        outline-offset: 2px !important;
        background-color: rgba(99, 102, 241, 0.12) !important;
        cursor: crosshair !important;
      }
      .__notifme-selected {
        outline: 3px solid #10b981 !important;
        outline-offset: 2px !important;
        background-color: rgba(16, 185, 129, 0.16) !important;
      }
    </style>
  `;

  const pickerScript = `
    <script>
      (function () {
        var hovered = null;
        var selected = null;

        function cssEscape(str) {
          if (window.CSS && CSS.escape) return CSS.escape(str);
          return String(str).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
        }

        function computeSelector(el) {
          if (!el || el.nodeType !== 1) return '';
          if (el.id) {
            var idSel = '#' + cssEscape(el.id);
            try {
              if (document.querySelectorAll(idSel).length === 1) return idSel;
            } catch (e) {}
          }
          var parts = [];
          var cur = el;
          while (cur && cur.nodeType === 1 && cur.tagName.toLowerCase() !== 'html') {
            var tag = cur.tagName.toLowerCase();
            if (cur.id) {
              var seg = '#' + cssEscape(cur.id);
              parts.unshift(seg);
              break;
            }
            var classes = Array.from(cur.classList || []).filter(function (c) {
              return c && !c.startsWith('__notifme-');
            });
            var part = tag;
            if (classes.length > 0) {
              var classStr = classes.slice(0, 2).map(function (c) { return '.' + cssEscape(c); }).join('');
              part += classStr;
            }
            var parent = cur.parentElement;
            if (parent) {
              var siblings = Array.from(parent.children).filter(function (s) {
                return s.tagName === cur.tagName;
              });
              if (siblings.length > 1) {
                var idx = siblings.indexOf(cur) + 1;
                part += ':nth-of-type(' + idx + ')';
              }
            }
            parts.unshift(part);
            var candidate = parts.join(' > ');
            try {
              if (document.querySelectorAll(candidate).length === 1) return candidate;
            } catch (e) {}
            cur = cur.parentElement;
            if (parts.length >= 6) break;
          }
          return parts.join(' > ');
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

          var selector = computeSelector(target);
          var text = (target.innerText || target.textContent || '').replace(/\\s+/g, ' ').trim();
          window.parent.postMessage({
            type: 'notifme-element-selected',
            selector: selector,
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
 * Evaluates a monitor's primary rule and any extra rules against a single fetched response,
 * combining results using AND or OR logic.
 */
export function evaluateMonitorRules(params: {
  body: string;
  contentType: string;
  rules: MonitorRule[];
  rulesLogic: RulesLogic;
  previousRuleValues?: Array<string | null>;
}): EvaluatedRulesResult {
  const { body, contentType, rules, rulesLogic, previousRuleValues = [] } = params;

  const results: Array<{
    label: string;
    value: string | null;
    rawValue: string | null;
    exists: boolean;
    matchCount: number;
    met: boolean;
    reason: string;
  }> = rules.map((rule, idx) => {
    const label = rule.label?.trim() || `Rule ${idx + 1}`;
    const extracted = extractValue(body, contentType, {
      extractMode: rule.extractMode,
      selector: rule.selector,
      attrName: rule.attrName,
      regexPattern: rule.regexPattern,
      transform: rule.transform,
    });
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
      conditionMet: r.met,
      conditionReason: r.reason,
    })),
  };
}

export async function inspectUrl(
  params: {
    url: string;
    method?: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: string | null;
    fetchMode?: FetchMode;
    extractMode?: ExtractMode;
    selector?: string;
    attrName?: string | null;
    regexPattern?: string | null;
    transform?: ValueTransform;
    conditionOp?: ConditionOperator;
    conditionValue?: string;
    caseSensitive?: boolean;
    extraRules?: MonitorRule[];
    rulesLogic?: RulesLogic;
    includePreview?: boolean;
  },
  config: AppConfig
): Promise<InspectResult> {
  const fetched = await fetchPage(
    params.url,
    {
      method: params.method,
      headers: params.headers,
      body: params.body,
      fetchMode: params.fetchMode,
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
  const evaluated = evaluateMonitorRules({
    body: fetched.body,
    contentType: fetched.contentType,
    rules: allRules,
    rulesLogic: params.rulesLogic ?? 'AND',
  });

  const isHtml = fetched.contentType.includes('html') || fetched.body.trimStart().startsWith('<');
  const previewHtml =
    params.includePreview && isHtml ? buildPreviewHtml(fetched.body, fetched.finalUrl) : undefined;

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
    conditionMet: params.conditionOp || allRules.length > 1 ? evaluated.conditionMet : undefined,
    conditionReason: params.conditionOp || allRules.length > 1 ? evaluated.conditionReason : undefined,
    ruleResults: allRules.length > 1 ? evaluated.ruleResults : undefined,
    previewHtml,
    rawPreview: params.includePreview && !isHtml ? fetched.body.slice(0, 12000) : undefined,
  };
}
