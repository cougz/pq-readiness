// Brand artwork for the report, inlined so the page works offline.
// The cloud is the two-tone Cloudflare mark used on cloudflare.com (and the deck hub). The loading mark is the hatched
// flare cut through four dashed construction rings that the Cloudflare dashboard shows while it loads; the geometry is
// the one from immersive-deck-builder/lib/loader.js. Every line of the loading mark is currentColor.

export const CLOUD = '<svg class="cf-cloud" viewBox="0 0 57 26" aria-label="Cloudflare" role="img">'
  + '<path class="b" d="M45.9415 11.375C52.0052 11.375 56.9207 16.3223 56.9207 22.425C56.9207 23.5128 56.7645 24.5642 56.4735 25.5572C56.3953 25.8238 56.1478 26 55.8717 26H40.5967C40.3702 26 40.214 25.7713 40.2952 25.5585L40.5872 24.7933C41.5198 22.3383 44.1807 20.3272 46.6425 20.2093L51.309 19.9688C51.5583 19.956 51.754 19.7487 51.754 19.4975C51.754 19.2475 51.5603 19.0408 51.3125 19.0262L46.9305 18.7668C44.5747 18.6462 43.4237 16.5489 44.0573 14.3632L44.7865 11.8478C44.8607 11.5919 45.0825 11.4057 45.3468 11.3913C45.5437 11.3805 45.742 11.375 45.9415 11.375Z"/>'
  + '<path class="a" d="M30.7629 0C37.0859 0 42.3973 4.35495 43.8996 10.2471C43.9626 10.4945 43.9429 10.7556 43.8528 10.9944L42.6498 14.1816C41.7171 16.6366 39.3203 18.7655 36.6083 18.7655L15.7181 19.0072C15.466 19.0102 15.2631 19.2167 15.263 19.4705C15.263 19.724 15.4655 19.9308 15.7174 19.9342L36.3134 20.208C38.6744 20.208 39.8203 22.426 39.1869 24.6118L38.9211 25.5315C38.8409 25.8092 38.5883 26 38.3011 26H0.737419C0.416063 26 0.141062 25.7623 0.115327 25.44C0.0958467 25.1958 0.0859375 24.9492 0.0859375 24.7C0.0859375 19.9538 3.69622 16.0567 8.3036 15.6378C8.20905 15.207 8.15885 14.7594 8.15885 14.3C8.15885 10.8897 10.9058 8.125 14.2943 8.125C15.6428 8.125 16.8896 8.56315 17.9021 9.30535C19.7053 3.89677 24.7819 0 30.7629 0Z"/>'
  + '</svg>';

const FLARE = 'M23.87556708 29.83797797C23.97926118 29.52689566 24.29034349 29.29358393 24.62734932 29.26766040 L56.82436811 28.85288399 C60.63512638 28.67141931 64.78289047 25.58651977 66.23460791 21.80168503 L68.07517822 17.00583279 C68.53960162 15.79571550 70.01457029 16.53779857 69.65651329 17.78353856 L68.41218406 22.11276734 C67.86779002 23.97926118 68.07517822 25.69021387 68.98250162 26.96046662 C69.81205444 28.12702528 71.21192482 28.80103694 72.89695399 28.87880752 L79.68891769 29.29358393 C79.89630590 29.29358393 80.07777058 29.39727803 80.18146468 29.55281918 C80.28515878 29.70836034 80.31108231 29.94167207 80.25923526 30.12313675 C80.15554115 30.43421905 79.84445885 30.66753078 79.50745301 30.69345431 L72.43033052 31.10823072 C68.59364874 31.28969540 64.47180817 34.37459494 63.02009073 38.15942968 L62.50162022 39.48152949 C62.02840243 40.68823487 60.05384545 40.67827780 60.40181465 39.42968244 L60.84251458 37.84834738 C61.38690862 35.98185353 61.17952041 34.27090084 60.27219702 33.00064809 C59.44264420 31.83408944 58.04277382 31.16007777 56.35774465 31.08230719 L24.44588464 30.66753078 C24.23849644 30.66753078 24.05703176 30.56383668 23.95333765 30.40829553 C23.84964355 30.25275437 23.82372003 30.04536617 23.87556708 29.83797797Z';
const SQUASH = 'matrix(1 0 0 .95 0 1.49838)';
const RINGS = [
  { cx: 13.4, cy: 37.48, r: 13.4, k: '' },
  { cx: 22.123, cy: 21.767, r: 9.407, k: ' b' },
  { cx: 47.626, cy: 20.95, r: 20.95, k: ' c' },
  { cx: 70.953, cy: 34.776, r: 17.418, k: ' d' },
];

export function loadingMark(uid, cls = 'lm') {
  const hatch = uid + '-hatch', cut = uid + '-cut';
  return '<svg class="' + cls + '" viewBox="-22 -19 132.45 84" aria-hidden="true" focusable="false"><defs>'
    + '<pattern id="' + hatch + '" patternUnits="userSpaceOnUse" width="1.4" height="1.4" patternTransform="rotate(35)"><path d="M0 -1V4" fill="none" stroke="currentColor" stroke-width=".16"/></pattern>'
    + '<mask id="' + cut + '" maskUnits="userSpaceOnUse" x="-22" y="-19" width="132.45" height="84" style="mask-type:luminance"><rect x="-22" y="-19" width="132.45" height="84" fill="white"/>'
    + '<path transform="' + SQUASH + '" fill="black" stroke="black" stroke-width=".5" stroke-linejoin="round" d="' + FLARE + '"/></mask></defs>'
    + '<g mask="url(#' + cut + ')"><g transform="' + SQUASH + '"><path class="lm-guides" fill="none" stroke="currentColor" d="M-22 29.96759559L110.45 29.96759559M81.16973097 -19L52.77200370 65"/></g>'
    + RINGS.map((c) => '<circle class="lm-ring' + c.k + '" pathLength="100" cx="' + c.cx + '" cy="' + c.cy + '" r="' + c.r + '" fill="none" stroke="currentColor"/>').join('')
    + '</g><path class="lm-flare" transform="' + SQUASH + '" fill="url(#' + hatch + ')" stroke="currentColor" d="' + FLARE + '"/></svg>';
}

// Line icons in the Kumo style (24px grid, 1.5 stroke, round caps).
const ico = (d) => '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">' + d + '</svg>';
export const ICONS = {
  visitors: ico('<rect x="3" y="4.5" width="18" height="12" rx="1.5"/><path d="M8 20h8M12 16.5V20"/>'),
  origin: ico('<rect x="4" y="3.5" width="16" height="7" rx="1.2"/><rect x="4" y="13.5" width="16" height="7" rx="1.2"/><path d="M8 7h.01M8 17h.01M12 7h4M12 17h4"/>'),
  one: ico('<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.6 2.4 3.8 5.2 3.8 8.5s-1.2 6.1-3.8 8.5c-2.6-2.4-3.8-5.2-3.8-8.5s1.2-6.1 3.8-8.5Z"/>'),
  logs: ico('<path d="M4 19.5V5M4 19.5h16"/><path d="m7.5 15 3.5-4 3 2.5 5-6"/>'),
  dns: ico('<path d="M12 3.5 19.5 7v5c0 4.3-3.2 7.5-7.5 8.5-4.3-1-7.5-4.2-7.5-8.5V7L12 3.5Z"/><path d="m9 12 2 2 4-4"/>'),
  cert: ico('<rect x="4" y="4" width="16" height="12" rx="1.2"/><path d="M8 8.5h8M8 11.5h5"/><circle cx="15.5" cy="17.5" r="2.5"/><path d="m14.3 19.6-.8 2.4 2-1 2 1-.8-2.4"/>'),
  key: ico('<circle cx="8" cy="12" r="3.5"/><path d="M11.5 12h9M17.5 12v3M20.5 12v2"/>'),
};

// Status glyphs: never colour alone, each status also has its own shape.
export const STATUS_ICON = {
  Green: '<svg class="si" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7"/><path d="m4.8 8.2 2.1 2.1 4.3-4.5" fill="none"/></svg>',
  Amber: '<svg class="si" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.6 15 14H1L8 1.6Z"/><path d="M8 6.2v3.6M8 11.9h.01" fill="none"/></svg>',
  Red: '<svg class="si" viewBox="0 0 16 16" aria-hidden="true"><rect x="1.2" y="1.2" width="13.6" height="13.6" rx="2"/><path d="m5.2 5.2 5.6 5.6m0-5.6-5.6 5.6" fill="none"/></svg>',
  Unverified: '<svg class="si" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 .9 15.1 8 8 15.1.9 8 8 .9Z"/><path d="M6.3 6.4a1.75 1.75 0 1 1 2.6 1.5c-.6.35-.9.65-.9 1.2M8 11.3h.01" fill="none"/></svg>',
  Info: '<svg class="si" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7"/><path d="M8 7.2v4.3M8 4.6h.01" fill="none"/></svg>',
  'Not checked': '<svg class="si" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="6.6" stroke-dasharray="2 2"/></svg>',
};
