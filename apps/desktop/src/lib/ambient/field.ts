/**
 * Ambient "Field" — the single sanctioned looping layer (design v2 §3).
 *
 * Field is present on Lock and Wallet home only. The host route decides that
 * by mounting <Field /> on those routes and nowhere else; the remaining inputs
 * are observed by the component:
 *
 *   active        route is Lock or Wallet home (host prop)
 *   reducedMotion prefers-reduced-motion: reduce
 *   hidden        document.hidden (tab/webview not visible)
 *   blurred       window blur
 *   obstructed    any sheet / drawer / dialog is open (host prop)
 *   lowBattery    battery discharging below 30%, or host low-power signal
 *
 * Battery / low-power: there is no web API for OS low-power mode, and
 * `navigator.getBattery()` is only present when the host exposes it. When no
 * battery signal is available the battery input is OMITTED — it stays false
 * and the Field keeps running. The omission is recorded here per the U10
 * owner spec; no synthetic low-battery state is ever invented.
 */

export interface FieldConditions {
  active: boolean;
  reducedMotion: boolean;
  hidden: boolean;
  blurred: boolean;
  obstructed: boolean;
  lowBattery: boolean;
}

/** The subset of BatteryManager the Field subscribes to. */
export interface BatterySignal {
  charging: boolean;
  level: number;
  addEventListener?(type: string, listener: () => void): void;
  removeEventListener?(type: string, listener: () => void): void;
}

/** Ratified cut-off: discharging below 30% turns the Field off. */
export function isLowBattery(status: Pick<BatterySignal, 'charging' | 'level'>): boolean {
  return !status.charging && status.level < 0.3;
}

/** True only when every condition allows the single ambient layer to run. */
export function fieldShouldRun(c: FieldConditions): boolean {
  return (
    c.active &&
    !c.reducedMotion &&
    !c.hidden &&
    !c.blurred &&
    !c.obstructed &&
    !c.lowBattery
  );
}
