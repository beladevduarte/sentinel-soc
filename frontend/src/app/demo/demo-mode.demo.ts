import { HttpInterceptorFn } from '@angular/common/http';
import { Provider } from '@angular/core';
import { Live } from '../core/api';
import { demoInterceptor } from './demo-interceptor';
import { DemoLive } from './demo-live';

export const DEMO = true;
export const demoInterceptors: HttpInterceptorFn[] = [demoInterceptor];
export const demoProviders: Provider[] = [{ provide: Live, useClass: DemoLive }];
