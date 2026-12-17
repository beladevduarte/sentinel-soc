import {
  ApplicationConfig,
  ChangeDetectionStrategy,
  Component,
  inject,
  provideBrowserGlobalErrorListeners,
  provideZonelessChangeDetection,
} from '@angular/core';
import { provideHttpClient, withFetch } from '@angular/common/http';
import { CanActivateFn, Router, RouterOutlet, Routes, provideRouter, withComponentInputBinding } from '@angular/router';
import { Session } from './core/api';
import { Shell } from './layout/shell';

const signedIn: CanActivateFn = () => {
  const session = inject(Session);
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
    provideHttpClient(withFetch()),
    provideRouter(routes, withComponentInputBinding()),
  ],
};

@Component({
  selector: 'app-root',
  imports: [RouterOutlet],
  template: `<router-outlet />`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {}
