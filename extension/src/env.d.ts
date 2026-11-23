/** Files imported as text by the tests (Vite's ?raw suffix). */
declare module '*?raw' {
  const content: string;
  export default content;
}

/** Vite's import.meta.glob, as the corpus test uses it. */
interface ImportMeta {
  glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
}
