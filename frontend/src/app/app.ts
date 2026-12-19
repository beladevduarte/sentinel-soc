import {
  ApplicationConfig,
  ChangeDetectionStrategy,
  Component,
  inject,
  provideBrowserGlobalErrorListeners,
  provideZonelessChangeDetection,
} from '@angular/core';
import { provideHttpClient, withFetch, withInterceptors } from '@angular/common/http';
import { CanActivateFn, Router, RouterOutlet, Routes, provideRouter, withComponentInputBinding } from '@angular/router';
import { Session } from './core/api';
import { DEMO, demoInterceptors, demoProviders } from './demo/demo-mode';
import { Shell } from './layout/shell';

const signedIn: CanActivateFn = () => {
  const session = inject(Session);
  if (DEMO && !session.analyst()) session.login('', 'visitante');
  return session.analyst() ? true : inject(Router).createUrlTree(['/entrar']);
};

const routes: Routes = [
  { path: 'entrar', loadComponent: () => import('./pages/login').then((m) => m.Login) },
  {
    path: '',
    component: Shell,
    canActivate: [signedIn],
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'visao-geral' },
      { path: 'visao-geral', loadComponent: () => import('./pages/overview').then((m) => m.OverviewPage) },
      { path: 'alertas', loadComponent: () => import('./pages/alerts').then((m) => m.AlertsPage) },
      { path: 'incidentes', loadComponent: () => import('./pages/incidents').then((m) => m.IncidentsPage) },
      { path: 'incidentes/:id', loadComponent: () => import('./pages/incident-detail').then((m) => m.IncidentDetail) },
      { path: 'eventos', loadComponent: () => import('./pages/events').then((m) => m.EventsPage) },
      { path: 'regras', loadComponent: () => import('./pages/rules').then((m) => m.RulesPage) },
    ],
  },
  { path: '**', redirectTo: '' },
];

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideZonelessChangeDetection(),
    provideHttpClient(withFetch(), withInterceptors(demoInterceptors)),
    provideRouter(routes, withComponentInputBinding()),
    ...demoProviders,
  ],
};

@Component({
  selector: 'app-root',
  imports: [RouterOutlet],
  template: `<router-outlet />`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {}
