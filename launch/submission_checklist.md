# ProtocolLens v0.5.0 — Release & Store Submission Checklist

## 1. Local Verification Gates
- [ ] `npm test` exits 0 (all unit, exporter `node --check`, CLI, and MCP JSON-RPC tests pass).
- [ ] `npm run build:seo` exits 0 (12 HTML files in `landing/tools/`, 13 URLs in `landing/sitemap.xml`, cards injected into `landing/index.html`).
- [ ] `npm run build:pkg` exits 0 (`dist/protocollens-v0.5.0-chrome-edge.zip`, `dist/protocollens-v0.5.0-firefox-amo.zip`, and 6 PNGs in `dist/store_assets/`).
- [ ] Secret scan: verify zero real API keys, tokens, cookies, or local machine paths exist anywhere in the repository.

## 2. GitHub Repository & GitHub Pages ($0)
- [ ] Push to `https://github.com/3444170875qqcom-blip/protocol-lens` (`main` branch).
- [ ] Confirm `.github/workflows/ci.yml` passes green.
- [ ] Enable GitHub Pages (Source: GitHub Actions) so `.github/workflows/pages.yml` publishes `landing/` to `https://3444170875qqcom-blip.github.io/protocol-lens/`.
- [ ] Verify `privacy.html`, `sitemap.xml`, and all 12 `tools/*.html` pages load with zero console errors.

## 3. Firefox Add-ons / AMO ($0)
- [ ] Upload `dist/protocollens-v0.5.0-firefox-amo.zip` at https://addons.mozilla.org/developers/
- [ ] Confirm `browser_specific_settings.gecko.id` = `protocollens@zhiqiangli.dev` and `data_collection_permissions.required` = `["none"]`.
- [ ] Upload the 5 `1280x800` screenshots from `dist/store_assets/`.
- [ ] Paste listing copy from `launch/store_listing.md` and link `privacy.html`.

## 4. Microsoft Edge Add-ons ($0)
- [ ] Upload `dist/protocollens-v0.5.0-chrome-edge.zip` at Partner Center Edge Add-ons.
- [ ] Upload the 5 `1280x800` screenshots + `promo_tile_440x280.png`.
- [ ] Declare zero user data collection; link `privacy.html`.

## 5. Chrome Web Store ($5 one-time developer account)
- [ ] Upload `dist/protocollens-v0.5.0-chrome-edge.zip`.
- [ ] Confirm description <= 132 chars (129 chars verified).
- [ ] Fill Single Purpose & Permission Justifications from `launch/store_listing.md`.
- [ ] Upload 5 `1280x800` screenshots + `promo_tile_440x280.png`.

## 6. Community Launch
- [ ] Post Show HN & Reddit threads from `launch/reddit_hn_posts.md` once Pages + AMO/Edge links are live.
