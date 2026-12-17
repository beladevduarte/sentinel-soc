import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

/** Barras de alertas por hora, da mais antiga (esquerda) para a atual. */
@Component({
  selector: 'app-hour-bars',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <svg [attr.viewBox]="'0 0 ' + width + ' ' + height" preserveAspectRatio="none" role="img"
         [attr.aria-label]="'Alertas por hora nas últimas ' + data().length + ' horas'">
      @for (line of grid(); track line.y) {
        <line [attr.x1]="0" [attr.x2]="width" [attr.y1]="line.y" [attr.y2]="line.y" class="grid" />
      }
      @for (bar of bars(); track bar.x) {
        <rect [attr.x]="bar.x" [attr.y]="bar.y" [attr.width]="bar.w" [attr.height]="bar.h" [class.now]="bar.last">
          <title>{{ bar.label }}</title>
        </rect>
      }
    </svg>
    <div class="axis"><span>-{{ data().length }} h</span><span>-{{ data().length / 2 }} h</span><span>agora</span></div>
  `,
  styles: `
    :host { display: block; }
    svg { width: 100%; height: 140px; display: block; }
    rect { fill: color-mix(in srgb, var(--accent) 55%, transparent); }
    rect.now { fill: var(--accent); }
    .grid { stroke: var(--line); stroke-width: 1; stroke-dasharray: 2 4; }
    .axis { display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; color: var(--muted); margin-top: 6px; }
  `,
})
export class HourBars {
  readonly data = input.required<{ hours_ago: number; count: number }[]>();
  protected readonly width = 480;
  protected readonly height = 140;

  private readonly max = computed(() => Math.max(1, ...this.data().map((d) => d.count)));

  protected readonly grid = computed(() => [0.25, 0.5, 0.75].map((f) => ({ y: this.height * f })));

  protected readonly bars = computed(() => {
    const items = this.data();
    const slot = this.width / Math.max(1, items.length);
    return items.map((d, i) => {
      const h = d.count ? Math.max(2, (d.count / this.max()) * (this.height - 4)) : 0;
      return {
        x: i * slot + 1,
        w: Math.max(1, slot - 2),
        y: this.height - h,
        h,
        last: i === items.length - 1,
        label: `${d.count} alerta(s) ${d.hours_ago === 0 ? 'na última hora' : `há ${d.hours_ago} h`}`,
      };
    });
  });
}
