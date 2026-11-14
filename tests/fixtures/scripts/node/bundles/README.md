Bundles of `../app` (main.js + store.js) built in the official node:22 image with
esbuild 0.25.0 and webpack 5.98.0 (webpack-cli 6.0.1):

    npx esbuild main.js --bundle --platform=node --format=cjs --outfile=esbuild.js
    npx esbuild main.js --bundle --platform=node --format=cjs --minify --outfile=esbuild.min.js
    npx webpack --entry ./main.js --target node --mode development --devtool false   # webpack-dev.js
    npx webpack --entry ./main.js --target node --mode production                    # webpack-prod.js

tests/_internal/scripts/test_js_bundles.py checks that each gives the call sites of the sources.
