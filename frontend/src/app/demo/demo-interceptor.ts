import { HttpErrorResponse, HttpHeaders, HttpInterceptorFn, HttpResponse } from '@angular/common/http';
import { from, of, switchMap, throwError } from 'rxjs';
import { DemoBackend, DemoError, DemoReply } from './demo-backend';

let backend: Promise<DemoBackend> | undefined;

export function demoBackend(): Promise<DemoBackend> {
  return (backend ??= fetch(new URL('demo-data/snapshot.json', document.baseURI))
    .then((r) => r.text())
    .then((text) => new DemoBackend(text)));
}

/** Responde no lugar da API com o que foi gravado dela. Só entra no build `demo`. */
export const demoInterceptor: HttpInterceptorFn = (req, next) => {
  if (!req.url.startsWith('/api/')) return next(req);
  const path = req.url.replace('/api/v1', '');
  const reply: Promise<DemoReply | DemoError> = demoBackend()
    .then((b) => b.handle(req.method, path, req.params, req.body))
    .catch((e: unknown) => {
      if (e instanceof DemoError) return e;
      throw e;
    });
  return from(reply).pipe(
    switchMap((r) =>
      r instanceof DemoError
        ? throwError(() => new HttpErrorResponse({ status: r.status, url: req.url, error: { detail: r.message } }))
        : of(new HttpResponse({ status: 200, body: r.body, headers: new HttpHeaders(r.headers ?? {}) })),
    ),
  );
};
