// Inline SVG icons (paths from docs/design/mockups.html). No icon font, no remote images, no extra dependency.
import { cn } from '../lib/cn';

const paths = {
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
  all: 'M4 6h16M4 12h16M4 18h16',
  star: 'm12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9z',
  clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2',
  code: 'm8 9-4 3 4 3M16 9l4 3-4 3M14 5l-4 14',
  shield: 'M12 3 20 6v6c0 5-3.4 8.4-8 9.8C7.4 20.4 4 17 4 12V6z',
  shieldCheck: 'M12 3 20 6v6c0 5-3.4 8.4-8 9.8C7.4 20.4 4 17 4 12V6zM9 12l2 2 4-4',
  lock: 'M5 11h14v10H5zM8 11V8a4 4 0 0 1 8 0v3',
  plus: 'M12 5v14M5 12h14',
  users: 'M9 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM3 19c0-3 3-5 6-5s6 2 6 5M17 6.5a2.5 2.5 0 1 0 0 5M15 15c3 0 6 1.5 6 4',
  history: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2',
  external: 'M10 14 21 3M21 3h-6M21 3v6M19 14v6H4V5h6',
  edit: 'M4 20h4L19 9l-4-4L4 16zM14 6l4 4',
  key: 'M8 15a4 4 0 1 1 3.5-6H21v3h-2v3h-3v-3h-4.5A4 4 0 0 1 8 15z',
  device: 'M7 7h10v10H7zM10 4v3M14 4v3M10 17v3M14 17v3M4 10h3M4 14h3M17 10h3M17 14h3',
  monitor: 'M3 4h18v12H3zM8 20h8M12 16v4',
  alert: 'M12 3 2 20h20zM12 10v4M12 17h.01',
  move: 'M3 7V5h6l2 2h10v12H3v-4M3 11h9M9 8l3 3-3 3',
  trash: 'M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3',
  image: 'M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M15 9h.01',
  copy: 'M11 9h7a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2h-7a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2zM5 15V6a2 2 0 0 1 2-2h8',
  show: 'M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM9.2 12a2.8 2.8 0 1 0 5.6 0 2.8 2.8 0 1 0-5.6 0z',
  hide: 'M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM4.5 19.5l15-15',
  check: 'm5 12.5 4.5 4.5L19 7.5',
  renew: 'M20 11a8 8 0 0 0-14-4L4 9M4 4v5h5M4 13a8 8 0 0 0 14 4l2-2M20 20v-5h-5',
  download: 'M12 4v11M7 10l5 5 5-5M5 20h14',
} as const;

export type IconName = keyof typeof paths;

export function Icon({ name, className }: { name: IconName; className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      focusable="false"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn('size-4 flex-none', className)}
    >
      <path d={paths[name]} />
    </svg>
  );
}
