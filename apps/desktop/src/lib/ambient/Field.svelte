<script lang="ts">
  import { onMount } from 'svelte';
  import { fieldShouldRun, isLowBattery, type BatterySignal } from './field';

  // The host route mounts <Field /> only on Lock and Wallet home; `active`
  // lets the owning page turn it off without unmounting. `obstructed` is set
  // while any sheet / drawer / dialog is open.
  let {
    active = true,
    obstructed = false,
  }: { active?: boolean; obstructed?: boolean } = $props();

  let reducedMotion = $state(false);
  let hidden = $state(false);
  let blurred = $state(false);
  let lowBattery = $state(false);

  let running = $derived(
    fieldShouldRun({ active, reducedMotion, hidden, blurred, obstructed, lowBattery }),
  );

  onMount(() => {
    let disposed = false;
    const teardown: Array<() => void> = [];

    // prefers-reduced-motion — jsdom has no matchMedia, so guard it.
    if (typeof window.matchMedia === 'function') {
      const query = window.matchMedia('(prefers-reduced-motion: reduce)');
      reducedMotion = query.matches;
      const onChange = (event: MediaQueryListEvent) => {
        reducedMotion = event.matches;
      };
      if (typeof query.addEventListener === 'function') {
        query.addEventListener('change', onChange);
        teardown.push(() => query.removeEventListener('change', onChange));
      } else if (typeof query.addListener === 'function') {
        // Older WebKitGTK exposes only the deprecated listener methods.
        query.addListener(onChange);
        teardown.push(() => query.removeListener(onChange));
      }
    }

    // document.hidden — webview/tab not visible.
    hidden = document.hidden;
    const onVisibilityChange = () => {
      hidden = document.hidden;
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    teardown.push(() => document.removeEventListener('visibilitychange', onVisibilityChange));

    // Window focus — the app lost focus (blurred) or regained it (focus).
    const onBlur = () => {
      blurred = true;
    };
    const onFocus = () => {
      blurred = false;
    };
    window.addEventListener('blur', onBlur);
    window.addEventListener('focus', onFocus);
    teardown.push(() => window.removeEventListener('blur', onBlur));
    teardown.push(() => window.removeEventListener('focus', onFocus));

    // Battery: host signal when available, omitted otherwise (see field.ts).
    const nav = navigator as unknown as { getBattery?: () => Promise<BatterySignal> };
    if (typeof nav.getBattery === 'function') {
      let battery: BatterySignal | null = null;
      const onBatteryChange = () => {
        if (battery) lowBattery = isLowBattery(battery);
      };
      nav
        .getBattery()
        .then((signal) => {
          if (disposed) return;
          battery = signal;
          lowBattery = isLowBattery(signal);
          signal.addEventListener?.('chargingchange', onBatteryChange);
          signal.addEventListener?.('levelchange', onBatteryChange);
          teardown.push(() => {
            signal.removeEventListener?.('chargingchange', onBatteryChange);
            signal.removeEventListener?.('levelchange', onBatteryChange);
          });
        })
        .catch(() => {
          // No usable battery signal — the input stays omitted.
        });
    }

    return () => {
      disposed = true;
      for (const undo of teardown) undo();
    };
  });
</script>

<!--
  One element, one composited layer. Only transform (the ellipse drift) and
  opacity (the on/off switch) ever change; the radial gradient itself is
  static and never animated. When off, opacity is 0 and the animation is
  removed inline so no loop is running.
-->
<div
  class="field"
  class:field-running={running}
  aria-hidden="true"
  data-field-state={running ? 'running' : 'off'}
  style:opacity={running ? 1 : 0}
  style:animation={running ? 'field-drift 32s linear infinite' : 'none'}
  style:will-change={running ? 'transform, opacity' : 'auto'}
></div>

<style>
  .field {
    position: fixed;
    /* Shell trust region is 40px min + 1px hairline; the drift amplitude
       (+24px base offset) keeps the glow inside the content area. */
    inset-block-start: calc(41px + 24px);
    /* Content area starts after the rail; the +40px base offset keeps the
       horizontal drift (40px amplitude) from crossing over the rail. */
    inset-inline-start: calc(var(--rail-width, 0px) + 40px);
    inline-size: 1200px;
    block-size: 1200px;
    z-index: -1;
    pointer-events: none;
    background-image: radial-gradient(
      circle 600px at 0 0,
      color-mix(in srgb, var(--g-accent) 5%, transparent) 0%,
      transparent 100%
    );
    background-repeat: no-repeat;
    opacity: 1;
    /* No permanent will-change: the inline style directive below only sets it
       while the drift loop is actually running (auto when off). */
    animation: field-drift 32s linear infinite;
  }

  /* The shell's content wrapper is not positioned, so isolate it to let the
     negative-z field paint behind the page content but above the canvas.
     No shell file is touched. */
  :global(.content-inner) {
    isolation: isolate;
  }

  /* Ellipse drift: 40px horizontal / 24px vertical amplitude, 32s, linear,
     looping. Transform only — no blur, colour or gradient animation. */
  @keyframes field-drift {
    0% {
      transform: translate3d(-40px, 0, 0);
    }
    25% {
      transform: translate3d(0, -24px, 0);
    }
    50% {
      transform: translate3d(40px, 0, 0);
    }
    75% {
      transform: translate3d(0, 24px, 0);
    }
    100% {
      transform: translate3d(-40px, 0, 0);
    }
  }
</style>
