import type { ConditionOperator, Monitor, TriggerMode, ValueTransform } from './types.js';

export interface ConditionEvaluation {
  met: boolean;
  reason: string;
}

/** Normalizes and converts raw extracted text before condition evaluation. */
export function applyTransform(raw: string | null, transform: ValueTransform): string | null {
  if (raw === null) return null;
  switch (transform) {
    case 'trim':
      return raw.replace(/\s+/g, ' ').trim();
    case 'lowercase':
      return raw.replace(/\s+/g, ' ').trim().toLowerCase();
    case 'number': {
      const num = parseNumericValue(raw);
      return num !== null ? String(num) : null;
    }
    case 'none':
    default:
      return raw;
  }
}

export function parseNumericValue(input: string | null): number | null {
  if (input === null) return null;
  const cleaned = input.replace(/,/g, '').trim();
  const match = cleaned.match(/-?\d+(?:\.\d+)?/);
  if (!match) return null;
  const num = Number(match[0]);
  return Number.isFinite(num) ? num : null;
}

/** Evaluates a monitor's condition operator against the extracted and previous values. */
export function evaluateCondition(params: {
  operator: ConditionOperator;
  expected: string;
  actual: string | null;
  exists: boolean;
  previousValue: string | null;
  caseSensitive: boolean;
}): ConditionEvaluation {
  const { operator, expected, actual, exists, previousValue, caseSensitive } = params;

  if (operator === 'exists') {
    const met = exists && actual !== null && actual !== '';
    return {
      met,
      reason: met ? 'Target element/value exists' : 'Target element/value not found',
    };
  }

  if (operator === 'not_exists') {
    const met = !exists || actual === null || actual === '';
    return {
      met,
      reason: met ? 'Target element/value does not exist' : 'Target element/value still exists',
    };
  }

  if (operator === 'changed') {
    if (previousValue === null) {
      return {
        met: false,
        reason: 'Baseline captured; waiting for subsequent change',
      };
    }
    const current = actual ?? '';
    const prev = previousValue ?? '';
    const met = caseSensitive ? current !== prev : current.toLowerCase() !== prev.toLowerCase();
    return {
      met,
      reason: met ? `Value changed from "${prev}" to "${current}"` : `Value unchanged ("${current}")`,
    };
  }

  if (actual === null) {
    return {
      met: false,
      reason: 'No value extracted to evaluate condition',
    };
  }

  const normActual = caseSensitive ? actual : actual.toLowerCase();
  const normExpected = caseSensitive ? expected : expected.toLowerCase();

  switch (operator) {
    case 'equals': {
      const met = normActual === normExpected;
      return {
        met,
        reason: met ? `"${actual}" equals "${expected}"` : `"${actual}" != "${expected}"`,
      };
    }
    case 'not_equals': {
      const met = normActual !== normExpected;
      return {
        met,
        reason: met ? `"${actual}" does not equal "${expected}"` : `"${actual}" equals "${expected}"`,
      };
    }
    case 'contains': {
      const met = normActual.includes(normExpected);
      return {
        met,
        reason: met ? `"${actual}" contains "${expected}"` : `"${actual}" does not contain "${expected}"`,
      };
    }
    case 'not_contains': {
      const met = !normActual.includes(normExpected);
      return {
        met,
        reason: met ? `"${actual}" does not contain "${expected}"` : `"${actual}" contains "${expected}"`,
      };
    }
    case 'regex': {
      try {
        const flags = caseSensitive ? '' : 'i';
        const re = new RegExp(expected, flags);
        const met = re.test(actual);
        return {
          met,
          reason: met ? `"${actual}" matches /${expected}/${flags}` : `"${actual}" did not match /${expected}/${flags}`,
        };
      } catch (err) {
        return {
          met: false,
          reason: `Invalid regex "${expected}": ${(err as Error).message}`,
        };
      }
    }
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte': {
      const left = parseNumericValue(actual);
      const right = parseNumericValue(expected);
      if (left === null || right === null) {
        return {
          met: false,
          reason: `Numeric comparison requires numbers (got "${actual}" and "${expected}")`,
        };
      }
      const met =
        operator === 'gt'
          ? left > right
          : operator === 'gte'
            ? left >= right
            : operator === 'lt'
              ? left < right
              : left <= right;
      const symbol = operator === 'gt' ? '>' : operator === 'gte' ? '>=' : operator === 'lt' ? '<' : '<=';
      return {
        met,
        reason: `${left} ${symbol} ${right} is ${met}`,
      };
    }
    default:
      return { met: false, reason: `Unknown operator: ${String(operator)}` };
  }
}

/** Determines whether an alert should fire given the monitor's trigger mode, recovery flag, and cooldown. */
export function shouldTriggerNotification(params: {
  monitor: Pick<
    Monitor,
    | 'conditionOp'
    | 'triggerMode'
    | 'cooldownMinutes'
    | 'notifyOnRecovery'
    | 'lastConditionMet'
    | 'lastNotifiedAt'
    | 'lastValue'
  >;
  conditionMet: boolean;
  currentValue: string | null;
  now?: Date;
}): { notify: boolean; isRecovery: boolean; reason: string } {
  const { monitor, conditionMet, currentValue, now = new Date() } = params;

  if (!conditionMet && monitor.notifyOnRecovery && monitor.lastConditionMet === true) {
    return { notify: true, isRecovery: true, reason: 'Condition recovered (True -> False)' };
  }

  if (monitor.conditionOp === 'changed') {
    if (!conditionMet) {
      return { notify: false, isRecovery: false, reason: 'Value did not change' };
    }
    if (!cooldownElapsed(monitor.lastNotifiedAt, monitor.cooldownMinutes, now)) {
      return { notify: false, isRecovery: false, reason: 'In cooldown window' };
    }
    return { notify: true, isRecovery: false, reason: 'Value changed' };
  }

  const mode: TriggerMode = monitor.triggerMode;

  if (mode === 'on_change') {
    if (!conditionMet) {
      return { notify: false, isRecovery: false, reason: 'Condition is false' };
    }
    if (monitor.lastValue !== null && monitor.lastValue === currentValue && monitor.lastConditionMet === true) {
      return { notify: false, isRecovery: false, reason: 'Condition true and value unchanged' };
    }
    if (!cooldownElapsed(monitor.lastNotifiedAt, monitor.cooldownMinutes, now)) {
      return { notify: false, isRecovery: false, reason: 'In cooldown window' };
    }
    return { notify: true, isRecovery: false, reason: 'Condition true on changed value' };
  }

  if (mode === 'always_cooldown') {
    if (!conditionMet) {
      return { notify: false, isRecovery: false, reason: 'Condition is false' };
    }
    if (!cooldownElapsed(monitor.lastNotifiedAt, monitor.cooldownMinutes, now)) {
      return { notify: false, isRecovery: false, reason: 'In cooldown window' };
    }
    return { notify: true, isRecovery: false, reason: 'Condition is true and cooldown elapsed' };
  }

  // Default: 'on_transition' (false/null -> true)
  if (!conditionMet) {
    return { notify: false, isRecovery: false, reason: 'Condition is false' };
  }
  if (monitor.lastConditionMet === true) {
    return { notify: false, isRecovery: false, reason: 'Already notified while condition remained true' };
  }
  if (!cooldownElapsed(monitor.lastNotifiedAt, monitor.cooldownMinutes, now)) {
    return { notify: false, isRecovery: false, reason: 'In cooldown window' };
  }
  return { notify: true, isRecovery: false, reason: 'Condition transitioned to true' };
}

function cooldownElapsed(lastNotifiedAt: string | null, cooldownMinutes: number, now: Date): boolean {
  if (!lastNotifiedAt || cooldownMinutes <= 0) return true;
  const lastMs = Date.parse(lastNotifiedAt);
  if (!Number.isFinite(lastMs)) return true;
  return now.getTime() - lastMs >= cooldownMinutes * 60_000;
}
