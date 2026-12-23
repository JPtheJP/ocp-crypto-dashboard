# Extending the dashboard from another console plugin

The Cryptography page shows its detail views as tabs: **Live TLS Liveness
Scan** and **Certificate Inventory**. A second console plugin can add tabs
after these two, without adding a navigation entry or a page of its own.

This is how content that only some clusters need (for example, a product
that runs on OpenShift and has its own cryptographic surface) is kept out
of the core plugin: a cluster that does not install the add-on carries none
of its code, images, service accounts or roles.

## The extension type

Declare one entry per tab in the add-on's `console-extensions.json`:

```json
{
  "type": "crypto-dashboard.detail-tab",
  "properties": {
    "id": "example",
    "name": "Example Cryptography",
    "component": { "$codeRef": "ExampleTab" },
    "label": { "$codeRef": "ExampleTabLabel" }
  },
  "flags": { "required": ["EXAMPLE_PRESENT"] }
}
```

| Property | Required | Meaning |
|---|---|---|
| `id` | yes | Tab key: lower-case letters, digits and dashes, at most 63 characters. `live` and `certificates` are reserved. The first extension with a given id wins. |
| `name` | yes | Plain-text tab title. Also shown if `label` is absent or fails. |
| `component` | yes | The tab body, a React component taking no props. It is mounted when the tab is first selected and then stays mounted. |
| `label` | no | A React component for the tab title. It receives `{ name, TabLabel }`; render `<TabLabel text={name} count={n} countLabel="things" busy={scanning} />` to get the same count badge and spinner as the built-in tabs. |
| `insertAfter` | no | Id of another contributed tab to follow. Built-in tabs always come first. |

The TypeScript definition is `src/extensions/detailTab.ts`.

## What the add-on owns

- **When the tab is shown.** Use the console's feature flags: set a flag
  from a `console.flag/model` or `console.flag/hookProvider` extension and
  list it under `flags.required`, as in the example. The core plugin never
  decides whether an add-on's tab is relevant.
- **Its data and backend.** The add-on has its own `ConsolePlugin`
  resource, so the console proxies requests to the add-on's own Service
  (`/api/proxy/plugin/<add-on name>/<alias>/`). Nothing is routed through
  this plugin's prober, and the add-on's service account and RBAC are its
  own.
- **Shared state between its title and its body.** They are separate
  components; keep the state in a module-level store or a context of the
  add-on.

## What the core plugin guarantees

- Contributed tabs are rendered after the built-in tabs.
- A contributed body or title that throws while rendering is contained:
  the tab shows an inline error naming the add-on plugin, the title falls
  back to `name`, and the rest of the page keeps working.
- If the selected contributed tab disappears (plugin disabled, flag turned
  off), the page returns to the live scan tab.
- Malformed entries are ignored.

## Declaring the dependency

In the add-on's `package.json`:

```json
"consolePlugin": {
  "name": "crypto-dashboard-example",
  "dependencies": {
    "@console/pluginAPI": "*",
    "crypto-dashboard": "*"
  }
}
```

The console then loads `crypto-dashboard` first and refuses to load the
add-on without it. The extension point exists from the first release after
0.2.11; once that release is numbered, pin a range instead of `*`.

## Security note

A contributed tab is code from another console plugin running in the
administrator's browser session, with the same reach as any enabled console
plugin. Enabling an add-on is therefore the same trust decision as enabling
any plugin; this extension point adds no new privilege and no new path into
this plugin's backend.
