import { Injectable, signal } from '@angular/core';
import { Subject } from 'rxjs';
import { LiveMessage } from '../core/api';
import { demoBackend } from './demo-interceptor';

const STEP_MS = 9000;

/** No lugar do stream da API: solta aos poucos os últimos alertas do ataque gravado. */
@Injectable()
export class DemoLive {
  private timer?: ReturnType<typeof setInterval>;
  readonly connected = signal(false);
  readonly messages = new Subject<LiveMessage>();

  async start(): Promise<void> {
    this.stop();
    const backend = await demoBackend();
    this.connected.set(true);
    this.timer = setInterval(() => {
      const alert = backend.releaseNext();
      if (alert) this.messages.next({ kind: 'alert', data: alert });
      else clearInterval(this.timer);
    }, STEP_MS);
  }

  stop(): void {
    clearInterval(this.timer);
    this.connected.set(false);
  }
}
