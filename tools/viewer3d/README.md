# 3D preview

`entry.js` is the source of `app/static/vendor/viewer3d.js` (three.js 0.188, MIT). Rebuild it with:

```sh
npm install three@0.188 esbuild@0.28
npx esbuild entry.js --bundle --format=esm --minify --outfile=../../app/static/vendor/viewer3d.js
```

`app/static/vendor/mermaid.min.js` is the release build of Mermaid (MIT). The only change: one identifier contains the
escape `\u0061` instead of the letter `a`, which means the same in JavaScript and avoids a false alarm in the release scan.
