import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { SEVERITY_LABEL } from '../core/format';
import { Severity } from '../core/models';

@Component({
  selector: 'app-sev',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<span [class]="'sev sev-' + severity()">{{ label() }}</span>`,
  styles: `
    .sev { display: inline-flex; align-items: center; gap: 6px; font-family: var(--mono); font-size: 11px;
      text-transform: uppercase; letter-spacing: .06em; color: var(--sev); white-space: nowrap; }
    .sev::before { content: ''; width: 8px; height: 8px; background: var(--sev); }
  `,
})
export class SevBadge {
  readonly severity = input.required<Severity>();
  protected readonly label = computed(() => SEVERITY_LABEL[this.severity()] ?? this.severity());
}
