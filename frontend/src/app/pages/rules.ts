import { ChangeDetectionStrategy, Component, OnInit, computed, inject, signal } from '@angular/core';
import { Api } from '../core/api';
import { TACTIC_LABEL, attackUrl } from '../core/format';
import { Rule } from '../core/models';
import { SevBadge } from '../shared/sev-badge';

@Component({
  selector: 'app-rules',
  imports: [SevBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head">
      <div>
        <h1>Regras de detecção</h1>
        <p>{{ rules().length }} regras: assinaturas em YAML (formato Sigma), correlações entre eventos e anomalias de comportamento.</p>
      </div>
    </div>
    @for (group of groups(); track group.kind) {
      <h2>{{ group.kind }} · {{ group.items.length }}</h2>
      <div class="panel flush">
        <table class="grid">
          <tbody>
            @for (r of group.items; track r.id) {
              <tr>
                <td class="mono id">{{ r.id }}</td>
                <td>{{ r.title }}</td>
                <td><app-sev [severity]="r.severity" /></td>
                <td class="muted">{{ tacticLabel[r.tactic] ?? r.tactic }}</td>
                <td>@for (t of r.mitre; track t) { <a class="tag" [href]="attackUrl(t)" target="_blank" rel="noopener">{{ t }}</a> }</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    }
  `,
  styles: `
    .flush { padding: 0; margin-bottom: 22px; overflow-x: auto; }
    .id { width: 90px; color: var(--accent); }
  `,
})
export class RulesPage implements OnInit {
  private readonly api = inject(Api);
  protected readonly tacticLabel = TACTIC_LABEL;
  protected readonly attackUrl = attackUrl;
  protected readonly rules = signal<Rule[]>([]);
  protected readonly groups = computed(() => {
    const kinds = [...new Set(this.rules().map((r) => r.kind))];
    return kinds.map((kind) => ({ kind, items: this.rules().filter((r) => r.kind === kind) }));
  });

  ngOnInit(): void {
    this.api.rules().subscribe((r) => this.rules.set(r));
  }
}
