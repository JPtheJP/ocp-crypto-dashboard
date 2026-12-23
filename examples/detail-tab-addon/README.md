# Example add-on: contributing detail tabs

A minimal second console plugin, `crypto-dashboard-example`, that adds
tabs to the Cryptography page through the `crypto-dashboard.detail-tab`
extension type (see [docs/EXTENDING.md](../../docs/EXTENDING.md)). It has
no navigation entry and no page of its own.

What it shows:

- `plugin.json`: the add-on's plugin metadata, with a dependency on
  `crypto-dashboard`.
- `console-extensions.json`: three tabs. One is always shown, one requires
  a feature flag set when the `OpenStackControlPlane` resource type exists
  on the cluster, and one requires a flag that is never set (it must stay
  hidden).
- `src/store.ts`: state shared between the tab title and the tab body,
  loaded from the add-on's own Service through the console plugin proxy
  (`/api/proxy/plugin/crypto-dashboard-example/backend/...`).
- `src/ExampleTabLabel.tsx`: a title with a count and a spinner, rendered
  with the `TabLabel` component the core plugin hands over.

Build, from the repository root (the add-on reuses the root
`node_modules`):

```bash
NODE_ENV=production npx webpack --config examples/detail-tab-addon/webpack.config.js
```

The output in `examples/detail-tab-addon/dist` is served like any console
plugin: a Service with a serving certificate, and a `ConsolePlugin`
resource named `crypto-dashboard-example` with a `proxy` entry whose alias
is `backend`. The backend only has to answer `GET /data/hello.json` with
`{"items": ["..."]}`.

Exercised on OpenShift 4.22.25 on 2026-12-23: the console loaded the
add-on, resolved both code references from the Cryptography page and
fetched the backend document through the proxy.
