// The Qrypt brand, drawn from the files in branding/. The ring and letters take
// the text colour; the tail and "VPN" are always the brand copper.

import { useId } from "react";

/** The Q. Origin at the ring's centre; the tail's gap is cut out of the ring,
 *  so it works on any background. */
function Q({ ringClass }: { ringClass?: string }) {
  const gap = useId();
  return (
    <>
      <mask id={gap} maskUnits="userSpaceOnUse" x="-110" y="-110" width="240" height="240">
        <rect x="-110" y="-110" width="240" height="240" fill="#fff" />
        <rect x="20" y="-26" width="137" height="52" transform="rotate(45)" fill="#000" />
      </mask>
      <g mask={`url(#${gap})`}>
        <circle className={ringClass} r="84" fill="none" stroke="currentColor" strokeWidth="32" />
      </g>
      <rect className="logo__tail" x="30" y="-16" width="117" height="32" transform="rotate(45)" />
    </>
  );
}

/** The mark alone. */
export function LogoMark({ size, ringClass }: { size: number; ringClass?: string }) {
  return (
    <svg className="logo" width={size} height={size} viewBox="-104 -104 224 224" aria-hidden>
      <Q ringClass={ringClass} />
    </svg>
  );
}

/** The full "Qrypt VPN" wordmark. */
export function Wordmark({ width }: { width: number }) {
  return (
    <svg className="logo" width={width} viewBox="-100 -100 738 314" role="img" aria-label="Qrypt VPN">
      <Q />
      <path fill="currentColor" transform="translate(144 100)" d="M15 0H48.9V-80.3C48.9 -102.5 61.4 -113.6 77.5 -113.6C84.2 -113.6 90.9 -113 93.5 -112.6V-142.7C90.8 -142.9 87 -143.2 82.5 -143.2C64.2 -143.2 53.3 -134.6 48.1 -118.3H47.7V-141.9H15Z M112.2 56.1H134.4C154.9 56.1 168.9 45.5 177.4 23.4L240.8 -141.9H205.3L179.4 -68C175.8 -57.5 172.4 -47 169.2 -36.5C166 -47 162.5 -57.5 159 -68L132.9 -141.9H97L151.7 -0.8L146.5 12.9C142.4 24 138.1 28.6 129 28.6H112.2Z M254.9 56.1H288.8V-21.4H289.2C298.1 -5.2 313 2.8 331.5 2.8C368.6 2.8 392.9 -26.9 392.9 -71.1C392.9 -114.7 368.2 -144.7 331.6 -144.7C313.2 -144.7 297.5 -137.1 288.6 -122.1H288.2V-141.9H254.9ZM323.6 -25.5C301.4 -25.5 286.9 -43.4 286.9 -71.1C286.9 -98.6 301.4 -116.6 323.6 -116.6C344.5 -116.6 358.6 -100.3 358.6 -71.1C358.6 -41.6 344.5 -25.5 323.6 -25.5Z M487.9 -141.9H459V-180.5H425V-141.9H400.3V-114.6H425V-35.7C425 -11.4 438.6 0 467.5 0H487.9V-27.3H473.4C462.4 -27.3 459 -30.6 459 -40.7V-114.6H487.9Z" />
      <path className="logo__tail" transform="translate(520.1 212)" d="M12 0H17.7L29.2 -32H24.1L17.9 -14C17.2 -11.6 16.2 -8.6 14.9 -4.3C13.6 -8.6 12.6 -11.6 11.8 -14L5.5 -32H0.3Z M47.4 0H52.2V-12.1H59.1C66 -12.1 70.4 -15.9 70.4 -22C70.4 -28.2 66.1 -32 59.3 -32H47.4ZM52.2 -16.2V-27.9H59C63.1 -27.9 65.7 -25.7 65.7 -22C65.7 -18.4 63.1 -16.2 59 -16.2Z M89.6 0H94.3V-17.3C94.3 -18.7 94.3 -21.5 94.2 -25.3C96.3 -21.6 98 -18.7 98.9 -17.3L109.9 0H115.2V-32H110.4V-13C110.4 -11.8 110.4 -9.1 110.5 -6.7C109.2 -9 107.8 -11.5 107.1 -12.7L94.8 -32H89.6Z" />
    </svg>
  );
}
