<script>
  import { WORLD_WIDTH, WORLD_HEIGHT, WORLD_SHAPES, WORLD_POINTS } from './worldMap.js';
  import { formatNumber, formatBytes, percentage, originsByCountry, intensityStep } from './analytics.js';
  import { drilldown } from './query.js';
  export let snapshot;
  export let onQuery;
  export let onSource;
  export let onSignals;
  export let onTraffic;

  const STEPS = 5;
  const SIGNAL_LIMIT = 6;
  let metric = 'packets', hovered = '', pointer = null, mapBox;

  $: origins = originsByCountry(snapshot);
  $: values = [...origins.countries.values()].map(c => c[metric]).filter(v => v > 0);
  $: min = Math.min(...values);
  $: max = Math.max(0, ...values);
  $: mapped = [...origins.countries.values()].reduce((sum, c) => sum + c.packets, 0);
  $: active = hovered ? origins.countries.get(hovered) : null;
  $: activeName = active?.name || WORLD_SHAPES.find(s => s.code === hovered)?.name || WORLD_POINTS.find(p => p.code === hovered)?.name || hovered;
  $: recent = origins.signals.slice(0, SIGNAL_LIMIT);
  $: points = WORLD_POINTS.filter(p => origins.countries.has(p.code));

  const step = code => intensityStep(origins.countries.get(code)?.[metric], min, max, STEPS);
  const flagged = code => !!origins.countries.get(code)?.signals.length;
  const value = country => metric === 'bytes' ? formatBytes(country.bytes) : `${formatNumber(country.packets)} packets`;

  function hover(code, event) {
    hovered = code;
    if (!event || !mapBox) return;
    const box = mapBox.getBoundingClientRect();
    pointer = {x: event.clientX - box.left, y: event.clientY - box.top, flip: event.clientX - box.left > box.width * .62};
  }
  function focusCountry(shape) {
    hovered = shape.code;
    const box = mapBox?.getBoundingClientRect();
    if (box) pointer = {x: shape.x / WORLD_WIDTH * box.width, y: shape.y / WORLD_HEIGHT * box.height, flip: shape.x > WORLD_WIDTH * .62};
  }
  function leave() { hovered = ''; pointer = null; }
  function select(code) {
    const filters = origins.countries.has(code) && drilldown('country', code);
    if (filters) onQuery(filters);
  }
  function key(event, code) {
    if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); select(code); }
  }
</script>

<section class="panel">
  <div class="panel-title">
    <div><h2>Traffic origin</h2><small>Live sources by country · outlined countries raised a recent signal</small></div>
    <div class="actions">
      <div class="segmented" role="group" aria-label="Map metric">
        <button class:on={metric === 'packets'} aria-pressed={metric === 'packets'} onclick={() => metric = 'packets'}>Packets</button>
        <button class:on={metric === 'bytes'} aria-pressed={metric === 'bytes'} onclick={() => metric = 'bytes'}>Volume</button>
      </div>
      <button class="text" onclick={onTraffic}>View traffic ↗</button>
    </div>
  </div>
  <div class="body">
    <div class="map" bind:this={mapBox} role="presentation" onmouseleave={leave}>
      <svg viewBox={`0 0 ${WORLD_WIDTH} ${WORLD_HEIGHT}`} aria-label="World map of incoming traffic by country">
        {#each WORLD_SHAPES as shape (shape.code + shape.name)}
          {@const country = origins.countries.get(shape.code)}
          {#if country}
            <path d={shape.d} class={`land s${step(shape.code)}`}
              role="button" tabindex="0" aria-label={`${country.name}: ${value(country)}`}
              onmousemove={e => hover(shape.code, e)} onfocus={() => focusCountry(shape)} onblur={leave}
              onclick={() => select(shape.code)} onkeydown={e => key(e, shape.code)}/>
          {:else}
            <path d={shape.d} class="land s0" class:idle={hovered === shape.code} role="presentation" onmousemove={e => hover(shape.code, e)}/>
          {/if}
        {/each}
        <g class="overlay" aria-hidden="true">
          {#each WORLD_SHAPES.filter(s => flagged(s.code) || s.code === hovered) as shape (shape.code + shape.name)}
            <path d={shape.d} class:flagged={flagged(shape.code)} class:hot={hovered === shape.code}/>
          {/each}
        </g>
        {#each points as point (point.code)}
          {@const country = origins.countries.get(point.code)}
          <circle cx={point.x} cy={point.y} r="3.5" class={`dot s${step(point.code)}`} class:flagged={flagged(point.code)} class:hot={hovered === point.code}
            role="button" tabindex="0" aria-label={`${country.name}: ${value(country)}`}
            onmousemove={e => hover(point.code, e)} onfocus={() => focusCountry(point)} onblur={leave}
            onclick={() => select(point.code)} onkeydown={e => key(e, point.code)}/>
        {/each}
      </svg>
      {#if hovered && pointer}
        <div class="tip" class:flip={pointer.flip} style:left={`${pointer.x}px`} style:top={`${pointer.y}px`}>
          <b>{activeName}</b>
          {#if active?.packets}
            <dl>
              <dt>Packets</dt><dd>{formatNumber(active.packets)} <span>{percentage(active.packets, origins.totals.packets)}</span></dd>
              <dt>Volume</dt><dd>{formatBytes(active.bytes)}</dd>
              <dt>Sources</dt><dd>{active.sources.length}</dd>
            </dl>
            <ul>{#each active.sources.slice(0, 3) as source (source.ip)}<li class="mono">{source.ip}<span>{formatNumber(source.packets)}</span></li>{/each}</ul>
          {:else}
            <small>No live sources tracked</small>
          {/if}
          {#if active?.signals.length}<em>{active.signals.length} recent signal{active.signals.length === 1 ? '' : 's'}</em>{/if}
          {#if active?.packets}<small class="hint">Click to query this country</small>{/if}
        </div>
      {/if}
      <div class="legend" aria-hidden="true">
        <span>Less</span>{#each Array(STEPS) as _, i}<i class={`s${i + 1}`}></i>{/each}<span>More {metric === 'bytes' ? 'volume' : 'packets'}</span>
        <i class="signal-key"></i><span>Recent signal</span>
      </div>
    </div>
    <aside>
      <div class="rail-title"><h3>Recent signals</h3><button class="text" onclick={onSignals}>All events ↗</button></div>
      {#each recent as signal (`${signal.at}-${signal.ip}-${signal.kind}`)}
        {@const code = signal.ip_info?.country_code}
        <div class="signal" class:hot={code && hovered === code} role="presentation"
          onmouseenter={() => { hovered = code || ''; pointer = null; }} onmouseleave={leave}>
          <span class="signal-icon">!</span>
          <div>
            <b>{signal.kind.replaceAll('_', ' ')}</b>
            <button class="text mono ip-link" onclick={() => onSource(signal.ip)}>{signal.ip}</button>
            <small>{signal.evidence}</small>
          </div>
          <div class="meta">
            <small>{new Date(signal.at * 1000).toLocaleTimeString()}</small>
            {#if code}<span class="code" title={signal.ip_info.country || code}>{code}</span>{/if}
          </div>
        </div>
      {:else}
        <div class="empty"><span>◈</span>No recent detections.<small>Thresholds are evaluated as traffic arrives.</small></div>
      {/each}
    </aside>
  </div>
  <footer>{percentage(mapped, mapped + origins.unmapped)} of tracked source packets mapped to a country · {snapshot.sources.length} live sources · approximate IP geolocation</footer>
</section>

<style>
  .panel{border:1px solid #e0e7eb;border-radius:9px;background:white;overflow:hidden;margin-bottom:20px}
  .panel-title{display:flex;align-items:center;justify-content:space-between;padding:22px 24px;border-bottom:1px solid #edf1f3;gap:15px;flex-wrap:wrap}
  h2{font-size:15px;font-weight:600;margin:0}
  h3{font-size:13px;font-weight:600;margin:0}
  .panel-title small{display:block;margin-top:7px;font-size:11px;color:#8797a1}
  .actions{display:flex;align-items:center;gap:14px}
  .text{border:0;background:none;padding:4px;font-size:11px;color:#118876}
  .segmented{display:flex;border:1px solid #dbe3e6;border-radius:6px;overflow:hidden}
  .segmented button{border:0;border-radius:0;padding:6px 11px;font-size:11px;color:#6a7d89;background:white}
  .segmented button+button{border-left:1px solid #dbe3e6}
  .segmented button.on{background:#e6f6ef;color:#167d68}
  .body{display:grid;grid-template-columns:minmax(0,1fr) 340px}
  .map{position:relative;display:flex;flex-direction:column;justify-content:center;padding:18px 20px 52px;background:linear-gradient(180deg,#fbfcfc,#f6f9f9);border-right:1px solid #edf1f3;min-width:0}
  svg{display:block;width:100%;height:auto}
  .land{stroke:#fff;stroke-width:.5;stroke-linejoin:round;transition:fill .25s}
  .land[role=button],.dot{cursor:pointer;outline:none}
  .s0{fill:#e3e9ec}.s1{fill:#cdebe3}.s2{fill:#9cdacb}.s3{fill:#5fc0ab}.s4{fill:#279e89}.s5{fill:#0f6f62}
  .dot{stroke:#fff;stroke-width:1}
  .overlay path{fill:none;pointer-events:none;stroke-linejoin:round}
  .flagged{stroke:#d38b1c;stroke-width:1.5}
  .hot{stroke:#14303d;stroke-width:1.5}
  .land.idle{fill:#d5dee2}
  path:focus-visible,circle:focus-visible{stroke:#14303d;stroke-width:2}
  .tip{position:absolute;transform:translate(14px,-50%);pointer-events:none;background:#101e29;color:#e0e9ef;border-radius:7px;padding:11px 13px;font-size:11px;min-width:180px;max-width:240px;box-shadow:0 8px 24px #101e2933;z-index:2}
  .tip.flip{transform:translate(calc(-100% - 14px),-50%)}
  .tip b{display:block;font-size:12px;margin-bottom:8px}
  .tip dl{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;margin:0}
  .tip dt{color:#8ea3b1}.tip dd{margin:0;text-align:right;font-variant-numeric:tabular-nums}
  .tip dd span{color:#74dac7;margin-left:4px}
  .tip ul{list-style:none;margin:9px 0 0;padding:8px 0 0;border-top:1px solid #24404d}
  .tip li{display:flex;justify-content:space-between;gap:12px;padding:2px 0;color:#c4d3dc}
  .tip li span{color:#8ea3b1}
  .tip small{display:block;color:#8ea3b1;font-size:10px}
  .tip em{display:block;font-style:normal;color:#f0b75c;margin-top:8px}
  .tip .hint{margin-top:8px;color:#5f7d8b}
  .legend{position:absolute;left:20px;bottom:18px;display:flex;align-items:center;gap:3px;font-size:10px;color:#82949e;flex-wrap:wrap}
  .legend span{margin:0 5px}
  .legend i{display:block;width:18px;height:8px;border-radius:2px}
  .legend i.s1{background:#cdebe3}.legend i.s2{background:#9cdacb}.legend i.s3{background:#5fc0ab}.legend i.s4{background:#279e89}.legend i.s5{background:#0f6f62}
  .legend .signal-key{margin-left:14px;background:#e3e9ec;border:1.5px solid #d38b1c}
  aside{display:flex;flex-direction:column;min-width:0;max-height:560px;overflow:auto}
  .rail-title{display:flex;justify-content:space-between;align-items:center;padding:16px 20px;border-bottom:1px solid #edf1f3;position:sticky;top:0;background:white}
  .signal{display:flex;align-items:flex-start;gap:12px;padding:15px 20px;border-bottom:1px solid #edf1f3;transition:background .15s}
  .signal.hot{background:#fbf6ec}
  .signal-icon{background:#fbf2df;color:#bd8a2c;padding:3px 8px;border-radius:5px;font-size:11px}
  .signal>div:not(.meta){flex:1;min-width:0}
  .signal b{font-size:12px;display:block;text-transform:capitalize;margin-bottom:5px}
  .signal small{display:block;margin-top:4px;font-size:10px;line-height:1.5;color:#7b8a93}
  .ip-link{padding:0;color:#2e4b5d;text-decoration:underline;text-decoration-color:#9fd2c7;text-underline-offset:3px}
  .mono{font-family:ui-monospace,"SFMono-Regular",Consolas,monospace;font-size:11px}
  .meta{display:flex;flex-direction:column;align-items:flex-end;gap:6px;white-space:nowrap}
  .meta small{margin:0}
  .code{font-size:9px;font-weight:700;letter-spacing:.8px;color:#a8731f;background:#fff5e3;border-radius:4px;padding:3px 6px}
  .empty{padding:60px 24px;display:flex;flex-direction:column;gap:12px;align-items:center;text-align:center;color:#8d9ea7;font-size:12px}
  .empty span{font-size:30px;color:#a0c9c0}
  footer{padding:14px 24px;font-size:11px;color:#8797a1;line-height:1.5;border-top:1px solid #edf1f3}
  @media(max-width:1150px){.body{grid-template-columns:1fr}.map{border-right:0;border-bottom:1px solid #edf1f3}aside{max-height:none}}
  @media(max-width:700px){.panel-title{padding:18px 16px}.map{padding:12px 12px 64px}.legend{left:12px;bottom:12px}.rail-title,.signal{padding-left:16px;padding-right:16px}.tip{display:none}}
</style>
