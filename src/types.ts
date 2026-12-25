export type FetchMode = 'http' | 'browser' | 'agent';

export type ExtractMode =
  | 'css_text'
  | 'css_all_text'
  | 'css_html'
  | 'css_attr'
  | 'css_count'
  | 'script_json'
  | 'json_path'
  | 'regex'
  | 'full_text';

export type ValueTransform = 'none' | 'trim' | 'lowercase' | 'number';

export type ConditionOperator =
  | 'equals'
  | 'not_equals'
  | 'contains'
  | 'not_contains'
  | 'regex'
  | 'gt'
  | 'gte'
  | 'lt'
  | 'lte'
  | 'exists'
  | 'not_exists'
  | 'changed';

export type TriggerMode = 'on_transition' | 'always_cooldown' | 'on_change';

export type RulesLogic = 'AND' | 'OR';

export type BrowserStepAction = 'wait_selector' | 'wait_ms' | 'click' | 'fill' | 'scroll';

export interface BrowserStep {
  action: BrowserStepAction;
  selector?: string;
  value?: string;
  timeoutMs?: number;
}

export interface MonitorRule {
  label?: string;
  extractMode: ExtractMode;
  selector: string;
  attrName?: string | null;
  regexPattern?: string | null;
  transform: ValueTransform;
  conditionOp: ConditionOperator;
  conditionValue: string;
  caseSensitive?: boolean;
}

export type ChannelType =
  | 'ntfy'
  | 'discord'
  | 'slack'
  | 'telegram'
  | 'webhook'
  | 'email'
  | 'web_push';

export interface Monitor {
  id: string;
  name: string;
  url: string;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body: string | null;
  fetchMode: FetchMode;
  browserSteps: BrowserStep[];
  interceptUrlPattern: string | null;
  proxyUrl: string | null;
  useConditionalGet: boolean;
  jitterPercent: number;
  quietHoursStart: string | null;
  quietHoursEnd: string | null;
  warnOnMissingSelector: boolean;
  extractMode: ExtractMode;
  selector: string;
  selectorFallbacks: string[];
  attrName: string | null;
  regexPattern: string | null;
  transform: ValueTransform;
  conditionOp: ConditionOperator;
  conditionValue: string;
  caseSensitive: boolean;
  extraRules: MonitorRule[];
  rulesLogic: RulesLogic;
  triggerMode: TriggerMode;
  cooldownMinutes: number;
  intervalSeconds: number;
  notifyOnRecovery: boolean;
  allowHttpError: boolean;
  enabled: boolean;
  channelIds: string[];
  messageTemplate: string | null;
  lastValue: string | null;
  lastRawValue: string | null;
  lastRuleValues: Array<string | null>;
  lastConditionMet: boolean | null;
  lastNotifiedAt: string | null;
  lastCheckedAt: string | null;
  nextCheckAt: string | null;
  lastError: string | null;
  lastStatusCode: number | null;
  lastEtag: string | null;
  lastModified: string | null;
  consecutiveErrors: number;
  createdAt: string;
  updatedAt: string;
}

export interface MonitorInput {
  name: string;
  url: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | null;
  fetchMode?: FetchMode;
  browserSteps?: BrowserStep[];
  interceptUrlPattern?: string | null;
  proxyUrl?: string | null;
  useConditionalGet?: boolean;
  jitterPercent?: number;
  quietHoursStart?: string | null;
  quietHoursEnd?: string | null;
  warnOnMissingSelector?: boolean;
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
  triggerMode?: TriggerMode;
  cooldownMinutes?: number;
  intervalSeconds?: number;
  notifyOnRecovery?: boolean;
  allowHttpError?: boolean;
  enabled?: boolean;
  channelIds?: string[];
  messageTemplate?: string | null;
}

export interface Channel {
  id: string;
  name: string;
  type: ChannelType;
  config: Record<string, unknown>;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CheckLog {
  id: number;
  monitorId: string;
  checkedAt: string;
  durationMs: number;
  statusCode: number | null;
  extractedValue: string | null;
  conditionMet: boolean;
  notified: boolean;
  error: string | null;
}

export interface NotificationLog {
  id: number;
  monitorId: string;
  monitorName: string;
  channelId: string;
  channelName: string;
  channelType: ChannelType;
  title: string;
  message: string;
  extractedValue: string | null;
  success: boolean;
  error: string | null;
  sentAt: string;
}

export interface PushSubscriptionRecord {
  id: string;
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
  userAgent: string | null;
  createdAt: string;
}

export interface RuleInspectBreakdown {
  label: string;
  extractedValue: string | null;
  exists: boolean;
  matchedSelector?: string;
  conditionMet?: boolean;
  conditionReason?: string;
}

export interface InspectResult {
  url: string;
  finalUrl: string;
  statusCode: number;
  contentType: string;
  durationMs: number;
  extractedValue: string | null;
  rawValue: string | null;
  exists: boolean;
  matchCount: number;
  conditionMet?: boolean;
  conditionReason?: string;
  ruleResults?: RuleInspectBreakdown[];
  structuredHints?: string[];
  previewHtml?: string;
  rawPreview?: string;
}
