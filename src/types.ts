export type FetchMode = 'http' | 'browser';

export type ExtractMode =
  | 'css_text'
  | 'css_html'
  | 'css_attr'
  | 'css_count'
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
  extractMode: ExtractMode;
  selector: string;
  attrName: string | null;
  regexPattern: string | null;
  transform: ValueTransform;
  conditionOp: ConditionOperator;
  conditionValue: string;
  caseSensitive: boolean;
  triggerMode: TriggerMode;
  cooldownMinutes: number;
  intervalSeconds: number;
  enabled: boolean;
  channelIds: string[];
  messageTemplate: string | null;
  lastValue: string | null;
  lastRawValue: string | null;
  lastConditionMet: boolean | null;
  lastNotifiedAt: string | null;
  lastCheckedAt: string | null;
  nextCheckAt: string | null;
  lastError: string | null;
  lastStatusCode: number | null;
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
  extractMode?: ExtractMode;
  selector?: string;
  attrName?: string | null;
  regexPattern?: string | null;
  transform?: ValueTransform;
  conditionOp?: ConditionOperator;
  conditionValue?: string;
  caseSensitive?: boolean;
  triggerMode?: TriggerMode;
  cooldownMinutes?: number;
  intervalSeconds?: number;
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
  previewHtml?: string;
  rawPreview?: string;
}
