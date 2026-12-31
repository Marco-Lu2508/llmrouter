# Third-party software

- mermaid 11.17, minified build `app/static/vendor/mermaid.min.js`
  SHA-256 `581ed7d74bd9048d0e3a91363927d72ef22942d7722546b27f7cc29e35390eb8`, MIT licence (see `app/static/vendor/mermaid.LICENSE.txt`),
  source https://www.npmjs.com/package/mermaid (file `dist/mermaid.min.js`
  in the npm tarball). Embedded into sandbox artifacts only; the artifact
  CSP stays without network access.

- three.js 0.188, bundled in `app/static/vendor/viewer3d.js`, MIT licence (see `app/static/vendor/LICENSE-three.txt`).
  Source and build command: `tools/viewer3d/`.
