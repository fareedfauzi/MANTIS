import type { ImageMetadata } from 'astro';

export const repo = 'https://github.com/fareedfauzi/MANTIS';
export const base = `${import.meta.env.BASE_URL.replace(/\/$/, '')}/`;

/** Link to a page of the documentation, for example guide('features/yara.md'). */
export const guide = (path: string) => `${repo}/blob/main/docs/${path}`;

// The only screenshots of the project. Astro makes the smaller WebP versions during the build.
const files = import.meta.glob<{ default: ImageMetadata }>('../../../docs/screenshots/**/*.{png,jpg}');

/** Screenshot by its path without the extension, for example shot('investigation/ioc-search'). */
export async function shot(name: string): Promise<ImageMetadata> {
  const key = Object.keys(files).find((file) => file.replace(/\.(png|jpg)$/, '').endsWith(`/screenshots/${name}`));
  if (!key) throw new Error(`Screenshot not found: ${name}`);
  return (await files[key]()).default;
}

// The provider logos of the application. Their origin is in frontend/assets/provider-logos/SOURCES.md.
const logos = import.meta.glob<string>('../../../frontend/assets/provider-logos/*.{png,svg}', { eager: true, query: '?url', import: 'default' });

/** Address of a provider logo by its file name, for example logo('shodan.png'). */
export function logo(file: string): string {
  const url = logos[`../../../frontend/assets/provider-logos/${file}`];
  if (!url) throw new Error(`Provider logo not found: ${file}`);
  return url;
}
