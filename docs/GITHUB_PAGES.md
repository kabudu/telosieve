# GitHub Pages Website

## Plain-language copy

The Post-M70 rewrite starts with the problem of an authentic but incorrect
instruction. It explains the three inputs, configured fault checks, separate
checker, and result or refusal before linking to technical integration guides.
The hero explicitly states that the current tool writes reports and does not
automatically stop other tools. The quickstart runs local examples, not a
production deployment. Shared architecture labels use the same vocabulary.
Desktop and 390-pixel mobile previews retain readable text and no page overflow.
No runtime dependency, permission, telemetry, or safety claim is added.

## Current status

The Telosieve website is live at <https://telosieve.deliberium.ai/> and
deploys from reviewed `master` to Cloudflare Pages (see `../CLOUDFLARE.md`).
GitHub Pages publishes only legacy redirects through `.github/workflows/pages.yml`.

The launch deployment was verified from source commit
`08df159a6ddbcdf4e3784d01a84dd90c6beb5125`: Pages run `31324873576` and
portable CI run `31324873617` both passed. Live inspection at 1440 by 1000 and
390 by 844 CSS pixels found no broken images or page-level horizontal overflow;
the intentionally wide mobile architecture region exposes a visible scroll
affordance, keyboard focus, and its full claim-boundary description. The page,
stylesheet, manifest, symbol, architecture illustration, favicon, and social
card each returned HTTP 200.

The website contains no telemetry, cookies, remote fonts, client-side scripts,
third-party runtime assets, forms, credentials, private handoff material, or
production claims. Its architecture illustration and copy use the same claim
boundary as the README and product documentation.

## Local build and preview

Build and validate the exact static output:

```sh
python3 scripts/build-pages-site.py
python3 scripts/validate-pages-site.py
python3 -m http.server 8080 --directory target/pages
```

The build is dependency-free, byte-deterministic on the same source tree, and
bounded to an explicit file allowlist. `target/pages/site-manifest.json` binds
every published byte. The output includes `.nojekyll` so a future branch-based
deployment serves the validated files without Jekyll transformation.

## Deployment controls

The public-launch pull request and explicit owner instruction satisfied the
activation gate. Future deployment must:

1. confirm the repository is ready for public website exposure and rerun the
   final public-history and prohibited-content audits;
2. update `docs/RELEASE.md` with the exact Pages source branch and deployment
   authorization;
3. review workflow permissions, deployment provenance, public visibility,
   secrets, cost, dependency, supply-chain, and untrusted-contribution behavior;
4. build the exact site locally and bind its output manifest to the reviewed
   source commit;
5. configure GitHub Pages to deploy from reviewed `master` only after the
   authorizing change is merged and visibility is public;
6. verify the live URL, TLS, asset paths, narrow and desktop rendering, metadata,
   and absence of private content without describing the website as production
   assurance.

The workflow uses only commit-pinned GitHub-owned actions, grants read-only
content access to the build job, and grants `pages: write` plus `id-token: write`
only to the deployment job. It receives no repository secrets.

GitHub's current publishing-source documentation is retained as the operational
reference: <https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site>.
