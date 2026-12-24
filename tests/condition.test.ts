import assert from 'node:assert/strict';
import test from 'node:test';
import {
  applyTransform,
  evaluateCondition,
  parseNumericValue,
  shouldTriggerNotification,
} from '../src/condition.js';

test('parseNumericValue extracts numbers from prices and formatted strings', () => {
  assert.equal(parseNumericValue('$1,299.50'), 1299.5);
  assert.equal(parseNumericValue('Price: -42.5 USD'), -42.5);
  assert.equal(parseNumericValue('Out of stock'), null);
});

test('applyTransform handles trim, lowercase, and number', () => {
  assert.equal(applyTransform('  In   Stock \n', 'trim'), 'In Stock');
  assert.equal(applyTransform('  In Stock ', 'lowercase'), 'in stock');
  assert.equal(applyTransform('€49.90', 'number'), '49.9');
});

test('evaluateCondition supports string, numeric, regex, exists, and changed', () => {
  assert.equal(
    evaluateCondition({
      operator: 'contains',
      expected: 'in stock',
      actual: 'Item is IN STOCK today',
      exists: true,
      previousValue: null,
      caseSensitive: false,
    }).met,
    true
  );

  assert.equal(
    evaluateCondition({
      operator: 'lt',
      expected: '50',
      actual: '$39.99',
      exists: true,
      previousValue: null,
      caseSensitive: false,
    }).met,
    true
  );

  assert.equal(
    evaluateCondition({
      operator: 'regex',
      expected: '^v\\d+\\.\\d+$',
      actual: 'v2.4',
      exists: true,
      previousValue: null,
      caseSensitive: false,
    }).met,
    true
  );

  assert.equal(
    evaluateCondition({
      operator: 'not_exists',
      expected: '',
      actual: null,
      exists: false,
      previousValue: null,
      caseSensitive: false,
    }).met,
    true
  );

  // changed: baseline returns false, subsequent difference returns true
  assert.equal(
    evaluateCondition({
      operator: 'changed',
      expected: '',
      actual: '100',
      exists: true,
      previousValue: null,
      caseSensitive: false,
    }).met,
    false
  );
  assert.equal(
    evaluateCondition({
      operator: 'changed',
      expected: '',
      actual: '95',
      exists: true,
      previousValue: '100',
      caseSensitive: false,
    }).met,
    true
  );
});

test('shouldTriggerNotification respects on_transition, recovery, and cooldown', () => {
  const now = new Date('2026-12-24T12:00:00Z');
  // Transition from null -> true triggers
  assert.equal(
    shouldTriggerNotification({
      monitor: {
        conditionOp: 'contains',
        triggerMode: 'on_transition',
        cooldownMinutes: 60,
        notifyOnRecovery: false,
        lastConditionMet: null,
        lastNotifiedAt: null,
        lastValue: null,
      },
      conditionMet: true,
      currentValue: 'In Stock',
      now,
    }).notify,
    true
  );

  // Staying true in on_transition does not re-notify
  assert.equal(
    shouldTriggerNotification({
      monitor: {
        conditionOp: 'contains',
        triggerMode: 'on_transition',
        cooldownMinutes: 60,
        notifyOnRecovery: false,
        lastConditionMet: true,
        lastNotifiedAt: '2026-12-24T10:00:00Z',
        lastValue: 'In Stock',
      },
      conditionMet: true,
      currentValue: 'In Stock',
      now,
    }).notify,
    false
  );

  // Recovery notification fires when true -> false and notifyOnRecovery is enabled
  const recovery = shouldTriggerNotification({
    monitor: {
      conditionOp: 'contains',
      triggerMode: 'on_transition',
      cooldownMinutes: 60,
      notifyOnRecovery: true,
      lastConditionMet: true,
      lastNotifiedAt: '2026-12-24T11:55:00Z',
      lastValue: 'In Stock',
    },
    conditionMet: false,
    currentValue: 'Out of Stock',
    now,
  });
  assert.equal(recovery.notify, true);
  assert.equal(recovery.isRecovery, true);

  // always_cooldown triggers again after cooldown
  assert.equal(
    shouldTriggerNotification({
      monitor: {
        conditionOp: 'contains',
        triggerMode: 'always_cooldown',
        cooldownMinutes: 30,
        notifyOnRecovery: false,
        lastConditionMet: true,
        lastNotifiedAt: '2026-12-24T11:00:00Z',
        lastValue: 'In Stock',
      },
      conditionMet: true,
      currentValue: 'In Stock',
      now,
    }).notify,
    true
  );
});
