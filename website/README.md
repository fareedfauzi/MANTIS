# MANTIS website

Static Astro website of [MANTIS](https://github.com/fareedfauzi/MANTIS), published at <https://fareedfauzi.github.io/MANTIS/>.

## Development

```bash
pnpm install
pnpm dev
```

The site is at <http://localhost:4321/MANTIS/>. Run the commands in a checkout of the whole repository, because the screenshots come from `docs/` and the provider logos from `frontend/`.

## Build

```bash
pnpm build
pnpm preview
```

`pnpm build` checks the types and writes the site to `website/dist/`.

## Where the content is

| Content | File |
| --- | --- |
| Page and order of the sections | `src/pages/index.astro` |
| Sections | `src/components/`, one file each |
| Screenshot tabs and small pictures | `src/components/ScreenshotGallery.astro` |
| Providers | `src/components/Integrations.astro`. The logos come from `frontend/assets/provider-logos/` |
| Colors and fonts | `src/styles/global.css` |

## Screenshots

`docs/screenshots/` is the only collection. The website has no copies. `shot('investigation/ioc-search')` in `src/lib/site.ts` reads `docs/screenshots/investigation/ioc-search.png` or `.jpg`, and the build writes WebP versions in several widths to `dist/_astro/`. Their names start with the name of the original.

To replace a screenshot, change the file in `docs/screenshots/`. Use only real screenshots with invented data.

## Publication

`.github/workflows/deploy-website.yml` publishes the site after a change in `website/` reaches `main`, or when it is started by hand. A change only in `docs/screenshots/` or in the logos does not start it, so start it by hand then.

In **Repository settings > Pages**, **Source** must be **GitHub Actions**.
