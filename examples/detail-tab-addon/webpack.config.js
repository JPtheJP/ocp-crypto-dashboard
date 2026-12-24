/**
 * Webpack config for the example add-on. Run from the repository root so
 * the add-on reuses the root node_modules:
 *
 *   NODE_ENV=production npx webpack --config examples/detail-tab-addon/webpack.config.js
 *
 * The plugin metadata and extensions are passed explicitly because the
 * SDK plugin would otherwise read the root package.json and
 * console-extensions.json (those of the core plugin).
 */

import { readFileSync } from 'fs';
import { resolve } from 'path';
import { ConsoleRemotePlugin } from '@openshift-console/dynamic-plugin-sdk-webpack';

const here = import.meta.dirname;
const json = (name) => JSON.parse(readFileSync(resolve(here, name), 'utf8'));
const production = process.env.NODE_ENV === 'production';

export default {
  mode: production ? 'production' : 'development',
  context: resolve(here, 'src'),
  entry: {},
  output: {
    path: resolve(here, 'dist'),
    filename: production ? '[name]-bundle-[hash].min.js' : '[name]-bundle.js',
    chunkFilename: production ? '[name]-chunk-[chunkhash].min.js' : '[name]-chunk.js',
  },
  resolve: { extensions: ['.ts', '.tsx', '.js'] },
  module: {
    rules: [
      {
        test: /\.(js|tsx?)$/,
        exclude: /node_modules/,
        use: [{ loader: 'ts-loader', options: { configFile: resolve(here, 'tsconfig.json') } }],
        type: 'javascript/auto',
      },
    ],
  },
  plugins: [
    new ConsoleRemotePlugin({
      pluginMetadata: json('plugin.json'),
      extensions: json('console-extensions.json'),
    }),
  ],
  devtool: false,
  optimization: { chunkIds: production ? 'deterministic' : 'named', minimize: production },
};
