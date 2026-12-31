# Bundled browser libraries

`app/static/vendor/viewer3d.js` is built from `viewer3d.js` in this directory:

```
npm install three@0.188.0 esbuild@0.28.2
npx esbuild viewer3d.js --bundle --minify --format=esm --target=es2022 --legal-comments=none --outfile=../static/vendor/viewer3d.js
```

three.js 0.188.0, MIT License, see `app/static/vendor/LICENSE-three.txt`. SHA-256 of the bundle: `dcbac309a49f57f8fbb8cba8316f5ba9a200d8aecfca0e7a719767e00eb2cb65`
