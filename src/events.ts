import { EventEmitter } from 'node:events';

export interface AppEvent {
  type: 'monitor_checked' | 'notification_sent' | 'monitor_changed' | 'channel_changed';
  data: Record<string, unknown>;
  timestamp: string;
}

class AppEventBus extends EventEmitter {
  publish(type: AppEvent['type'], data: Record<string, unknown>): void {
    const event: AppEvent = {
      type,
      data,
      timestamp: new Date().toISOString(),
    };
    this.emit('app_event', event);
  }
}

export const eventBus = new AppEventBus();
