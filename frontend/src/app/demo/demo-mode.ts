import { HttpInterceptorFn } from '@angular/common/http';
import { Provider } from '@angular/core';

/** Build normal: sem demonstração. O build `demo` troca este arquivo por demo-mode.demo.ts. */
export const DEMO = false;
export const demoInterceptors: HttpInterceptorFn[] = [];
export const demoProviders: Provider[] = [];
