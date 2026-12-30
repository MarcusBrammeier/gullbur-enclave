/**
 * Inline SVG geometry for the UI Icon primitive. Rendering happens in Icon.svelte
 * as real Svelte elements (no {@html}). Feather-style 24x24 paths, 1.5 stroke.
 */

export interface IconShape {
  tag: 'path' | 'line' | 'polyline' | 'polygon' | 'circle' | 'rect';
  attrs: Record<string, string>;
}

export const ICON_PATHS = {
  wallet: [
    { tag: "path", attrs: { "d": "M21 12v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4m18 0V8a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v4m18 0h-3a2 2 0 0 0-2 2v0a2 2 0 0 0 2 2h3M13 8h2" } },
  ],
  globe: [
    { tag: "path", attrs: { "d": "M22 12c0 5.52-4.48 10-10 10S2 17.52 2 12 6.48 2 12 2s10 4.48 10 10z" } },
    { tag: "path", attrs: { "d": "M2 12h20" } },
    { tag: "path", attrs: { "d": "M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" } },
  ],
  bolt: [
    { tag: "path", attrs: { "d": "M13 2L3 14h9l-1 8 10-12h-9l1-8z" } },
  ],
  layout: [
    { tag: "rect", attrs: { "x": "3", "y": "3", "width": "18", "height": "18", "rx": "2", "ry": "2" } },
    { tag: "line", attrs: { "x1": "3", "y1": "9", "x2": "21", "y2": "9" } },
    { tag: "line", attrs: { "x1": "9", "y1": "21", "x2": "9", "y2": "9" } },
  ],
  send: [
    { tag: "line", attrs: { "x1": "12", "y1": "5", "x2": "12", "y2": "19" } },
    { tag: "polyline", attrs: { "points": "19 12 12 5 5 12" } },
  ],
  receive: [
    { tag: "line", attrs: { "x1": "12", "y1": "5", "x2": "12", "y2": "19" } },
    { tag: "polyline", attrs: { "points": "5 12 12 19 19 12" } },
  ],
  settings: [
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "3" } },
    { tag: "path", attrs: { "d": "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" } },
  ],
  lock: [
    { tag: "rect", attrs: { "x": "3", "y": "11", "width": "18", "height": "11", "rx": "2", "ry": "2" } },
    { tag: "path", attrs: { "d": "M7 11V7a5 5 0 0 1 10 0v4" } },
  ],
  close: [
    { tag: "line", attrs: { "x1": "18", "y1": "6", "x2": "6", "y2": "18" } },
    { tag: "line", attrs: { "x1": "6", "y1": "6", "x2": "18", "y2": "18" } },
  ],
  plus: [
    { tag: "line", attrs: { "x1": "12", "y1": "5", "x2": "12", "y2": "19" } },
    { tag: "line", attrs: { "x1": "5", "y1": "12", "x2": "19", "y2": "12" } },
  ],
  refresh: [
    { tag: "polyline", attrs: { "points": "23 4 23 10 17 10" } },
    { tag: "path", attrs: { "d": "M20.49 15a9 9 0 1 1-2.12-9.36L23 10" } },
  ],
  scan: [
    { tag: "path", attrs: { "d": "M3 7V5a2 2 0 0 1 2-2h2" } },
    { tag: "path", attrs: { "d": "M17 3h2a2 2 0 0 1 2 2v2" } },
    { tag: "path", attrs: { "d": "M21 17v2a2 2 0 0 1-2 2h-2" } },
    { tag: "path", attrs: { "d": "M7 21H5a2 2 0 0 1-2-2v-2" } },
    { tag: "line", attrs: { "x1": "7", "y1": "12", "x2": "17", "y2": "12" } },
  ],
  book: [
    { tag: "path", attrs: { "d": "M4 19.5A2.5 2.5 0 0 1 6.5 17H20" } },
    { tag: "path", attrs: { "d": "M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z" } },
  ],
  check: [
    { tag: "polyline", attrs: { "points": "20 6 9 17 4 12" } },
  ],
  copy: [
    { tag: "rect", attrs: { "x": "9", "y": "9", "width": "13", "height": "13", "rx": "2", "ry": "2" } },
    { tag: "path", attrs: { "d": "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" } },
  ],
  chevronRight: [
    { tag: "polyline", attrs: { "points": "9 18 15 12 9 6" } },
  ],
  alertCircle: [
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "10" } },
    { tag: "line", attrs: { "x1": "12", "y1": "8", "x2": "12", "y2": "12" } },
    { tag: "line", attrs: { "x1": "12", "y1": "16", "x2": "12.01", "y2": "16" } },
  ],
  externalLink: [
    { tag: "path", attrs: { "d": "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" } },
    { tag: "polyline", attrs: { "points": "15 3 21 3 21 9" } },
    { tag: "line", attrs: { "x1": "10", "y1": "14", "x2": "21", "y2": "3" } },
  ],
  disconnect: [
    { tag: "line", attrs: { "x1": "1", "y1": "1", "x2": "23", "y2": "23" } },
    { tag: "path", attrs: { "d": "M16.72 7.76A6.5 6.5 0 0 1 21 12a6.5 6.5 0 0 1-5.18 6.33" } },
    { tag: "path", attrs: { "d": "M6.22 6.22A6.5 6.5 0 0 0 3 12a6.5 6.5 0 0 0 4.31 6.1" } },
    { tag: "path", attrs: { "d": "M12 15a3 3 0 0 0 2.12-5.12" } },
    { tag: "line", attrs: { "x1": "12", "y1": "2", "x2": "12", "y2": "6" } },
    { tag: "line", attrs: { "x1": "12", "y1": "18", "x2": "12", "y2": "22" } },
  ],
  eye: [
    { tag: "path", attrs: { "d": "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" } },
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "3" } },
  ],
  eyeOff: [
    { tag: "path", attrs: { "d": "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" } },
    { tag: "path", attrs: { "d": "M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" } },
    { tag: "line", attrs: { "x1": "1", "y1": "1", "x2": "23", "y2": "23" } },
  ],
  heart: [
    { tag: "path", attrs: { "d": "M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z" } },
  ],
  download: [
    { tag: "path", attrs: { "d": "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" } },
    { tag: "polyline", attrs: { "points": "7 10 12 15 17 10" } },
    { tag: "line", attrs: { "x1": "12", "y1": "15", "x2": "12", "y2": "3" } },
  ],
  upload: [
    { tag: "path", attrs: { "d": "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" } },
    { tag: "polyline", attrs: { "points": "17 8 12 3 7 8" } },
    { tag: "line", attrs: { "x1": "12", "y1": "3", "x2": "12", "y2": "15" } },
  ],
  terminal: [
    { tag: "polyline", attrs: { "points": "4 17 10 11 4 5" } },
    { tag: "line", attrs: { "x1": "12", "y1": "19", "x2": "20", "y2": "19" } },
  ],
  search: [
    { tag: "circle", attrs: { "cx": "11", "cy": "11", "r": "8" } },
    { tag: "line", attrs: { "x1": "21", "y1": "21", "x2": "16.65", "y2": "16.65" } },
  ],
  bug: [
    { tag: "rect", attrs: { "x": "8", "y": "2", "width": "8", "height": "4", "rx": "1" } },
    { tag: "path", attrs: { "d": "M4 4h16" } },
    { tag: "path", attrs: { "d": "M4 10h16" } },
    { tag: "path", attrs: { "d": "M4 16h16" } },
    { tag: "path", attrs: { "d": "M8 19v4" } },
    { tag: "path", attrs: { "d": "M16 19v4" } },
    { tag: "path", attrs: { "d": "M12 10v10" } },
  ],
  shield: [
    { tag: "path", attrs: { "d": "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" } },
  ],
  shieldOff: [
    { tag: "path", attrs: { "d": "M19.69 14a6.9 6.9 0 0 0 .31-2V5l-8-3-3.16 1.18" } },
    { tag: "path", attrs: { "d": "M4.73 4.73 4 5v7c0 6 8 10 8 10a20.29 20.29 0 0 0 5.62-4.38" } },
    { tag: "line", attrs: { "x1": "1", "y1": "1", "x2": "23", "y2": "23" } },
  ],
  star: [
    { tag: "polygon", attrs: { "points": "12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" } },
  ],
  folder: [
    { tag: "path", attrs: { "d": "M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" } },
  ],
  folderPlus: [
    { tag: "path", attrs: { "d": "M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" } },
    { tag: "line", attrs: { "x1": "12", "y1": "11", "x2": "12", "y2": "17" } },
    { tag: "line", attrs: { "x1": "9", "y1": "14", "x2": "15", "y2": "14" } },
  ],
  alertTriangle: [
    { tag: "path", attrs: { "d": "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" } },
    { tag: "line", attrs: { "x1": "12", "y1": "9", "x2": "12", "y2": "13" } },
    { tag: "line", attrs: { "x1": "12", "y1": "17", "x2": "12.01", "y2": "17" } },
  ],
  camera: [
    { tag: "path", attrs: { "d": "M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z" } },
    { tag: "circle", attrs: { "cx": "12", "cy": "13", "r": "4" } },
  ],
  moon: [
    { tag: "path", attrs: { "d": "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" } },
  ],
  sun: [
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "5" } },
    { tag: "line", attrs: { "x1": "12", "y1": "1", "x2": "12", "y2": "3" } },
    { tag: "line", attrs: { "x1": "12", "y1": "21", "x2": "12", "y2": "23" } },
    { tag: "line", attrs: { "x1": "4.22", "y1": "4.22", "x2": "5.64", "y2": "5.64" } },
    { tag: "line", attrs: { "x1": "18.36", "y1": "18.36", "x2": "19.78", "y2": "19.78" } },
    { tag: "line", attrs: { "x1": "1", "y1": "12", "x2": "3", "y2": "12" } },
    { tag: "line", attrs: { "x1": "21", "y1": "12", "x2": "23", "y2": "12" } },
    { tag: "line", attrs: { "x1": "4.22", "y1": "19.78", "x2": "5.64", "y2": "18.36" } },
    { tag: "line", attrs: { "x1": "18.36", "y1": "5.64", "x2": "19.78", "y2": "4.22" } },
  ],
  zap: [
    { tag: "polygon", attrs: { "points": "13 2 3 14 12 14 11 22 21 10 12 10 13 2" } },
  ],
  target: [
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "10" } },
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "6" } },
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "2" } },
  ],
  sparkles: [
    { tag: "path", attrs: { "d": "M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9z" } },
    { tag: "path", attrs: { "d": "M20.2 5.8l.8.8" } },
    { tag: "path", attrs: { "d": "M18 2h1v1" } },
    { tag: "path", attrs: { "d": "M21 5h1v1" } },
  ],
  barChart: [
    { tag: "line", attrs: { "x1": "12", "y1": "20", "x2": "12", "y2": "10" } },
    { tag: "line", attrs: { "x1": "18", "y1": "20", "x2": "18", "y2": "4" } },
    { tag: "line", attrs: { "x1": "6", "y1": "20", "x2": "6", "y2": "16" } },
  ],
  rocket: [
    { tag: "path", attrs: { "d": "M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z" } },
    { tag: "path", attrs: { "d": "M12 15l-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z" } },
    { tag: "path", attrs: { "d": "M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0" } },
    { tag: "path", attrs: { "d": "M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5" } },
  ],
  info: [
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "10" } },
    { tag: "line", attrs: { "x1": "12", "y1": "16", "x2": "12", "y2": "12" } },
    { tag: "line", attrs: { "x1": "12", "y1": "8", "x2": "12.01", "y2": "8" } },
  ],
  trash: [
    { tag: "polyline", attrs: { "points": "3 6 5 6 21 6" } },
    { tag: "path", attrs: { "d": "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" } },
  ],
  menu: [
    { tag: "line", attrs: { "x1": "3", "y1": "6", "x2": "21", "y2": "6" } },
    { tag: "line", attrs: { "x1": "3", "y1": "12", "x2": "21", "y2": "12" } },
    { tag: "line", attrs: { "x1": "3", "y1": "18", "x2": "21", "y2": "18" } },
  ],
  sidebar: [
    { tag: "rect", attrs: { "x": "3", "y": "3", "width": "18", "height": "18", "rx": "2", "ry": "2" } },
    { tag: "line", attrs: { "x1": "9", "y1": "3", "x2": "9", "y2": "21" } },
  ],
  home: [
    { tag: "path", attrs: { "d": "M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 0 0 1 1h3m10-11l2 2m-2-2v10a1 1 0 0 1-1 1h-3m-4 0a1 1 0 0 0 1-1v-4a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v4a1 1 0 0 0 1 1m-6 0h6" } },
  ],
  activity: [
    { tag: "polyline", attrs: { "points": "22 12 18 12 15 21 9 3 6 12 2 12" } },
  ],
  grid: [
    { tag: "rect", attrs: { "x": "3", "y": "3", "width": "7", "height": "7" } },
    { tag: "rect", attrs: { "x": "14", "y": "3", "width": "7", "height": "7" } },
    { tag: "rect", attrs: { "x": "14", "y": "14", "width": "7", "height": "7" } },
    { tag: "rect", attrs: { "x": "3", "y": "14", "width": "7", "height": "7" } },
  ],
  fileText: [
    { tag: "path", attrs: { "d": "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" } },
    { tag: "polyline", attrs: { "points": "14 2 14 8 20 8" } },
    { tag: "line", attrs: { "x1": "16", "y1": "13", "x2": "8", "y2": "13" } },
    { tag: "line", attrs: { "x1": "16", "y1": "17", "x2": "8", "y2": "17" } },
    { tag: "polyline", attrs: { "points": "10 9 9 9 8 9" } },
  ],
  fingerprint: [
    { tag: "path", attrs: { "d": "M12 11a4 4 0 0 1 4 4v1a7 7 0 0 1-14 0v-1a4 4 0 0 1 3-3.86V11a4 4 0 0 1 7 0z" } },
    { tag: "path", attrs: { "d": "M14 6a5 5 0 0 0-9 3v2" } },
    { tag: "path", attrs: { "d": "M18 14a5 5 0 0 1-3 4.6" } },
    { tag: "path", attrs: { "d": "M8.5 6.5A5 5 0 0 1 18 11" } },
  ],
  chevronDown: [
    { tag: "polyline", attrs: { "points": "6 9 12 15 18 9" } },
  ],
  chevronLeft: [
    { tag: "polyline", attrs: { "points": "15 18 9 12 15 6" } },
  ],
  chevronUp: [
    { tag: "polyline", attrs: { "points": "18 15 12 9 6 15" } },
  ],
  checkCircle: [
    { tag: "path", attrs: { "d": "M22 11.08V12a10 10 0 1 1-5.93-9.14" } },
    { tag: "polyline", attrs: { "points": "22 4 12 14.01 9 11.01" } },
  ],
  xCircle: [
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "10" } },
    { tag: "line", attrs: { "x1": "15", "y1": "9", "x2": "9", "y2": "15" } },
    { tag: "line", attrs: { "x1": "9", "y1": "9", "x2": "15", "y2": "15" } },
  ],
  clock: [
    { tag: "circle", attrs: { "cx": "12", "cy": "12", "r": "10" } },
    { tag: "polyline", attrs: { "points": "12 6 12 12 16 14" } },
  ],
  minus: [
    { tag: "line", attrs: { "x1": "5", "y1": "12", "x2": "19", "y2": "12" } },
  ],
  filter: [
    { tag: "polygon", attrs: { "points": "22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3" } },
  ],
  key: [
    { tag: "path", attrs: { "d": "M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.78 7.78 5.5 5.5 0 0 1 7.78-7.78zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" } },
  ],
  qr: [
    { tag: "rect", attrs: { "x": "3", "y": "3", "width": "7", "height": "7" } },
    { tag: "rect", attrs: { "x": "14", "y": "3", "width": "7", "height": "7" } },
    { tag: "rect", attrs: { "x": "3", "y": "14", "width": "7", "height": "7" } },
    { tag: "line", attrs: { "x1": "14", "y1": "14", "x2": "14", "y2": "21" } },
    { tag: "line", attrs: { "x1": "21", "y1": "14", "x2": "21", "y2": "21" } },
    { tag: "line", attrs: { "x1": "14", "y1": "21", "x2": "21", "y2": "21" } },
  ],
} as const;

export type IconName = keyof typeof ICON_PATHS;
