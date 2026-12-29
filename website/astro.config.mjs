import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  site: 'https://fareedfauzi.github.io',
  base: '/MANTIS',
  output: 'static',
  integrations: [sitemap()],
  vite: {
    plugins: [tailwindcss()],
    // The screenshots are read from ../docs/screenshots.
    server: { fs: { allow: ['..'] } },
  },
});
