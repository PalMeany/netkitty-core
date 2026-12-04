# Design source

One source of design tokens and terminal themes for every NetKitty client.

- `tokens.json`: colors (dark and light), spacing, radii, sizes, font sizes, motion.
- `terminal-themes.json`: the terminal themes clients ship. Third-party palettes keep their names and open licenses.
- `build.mjs`: writes `generated/` — Swift (macOS, iOS), CSS (web), Kotlin (Android), XAML (Windows), GTK CSS (Linux), and the theme JSON.

```sh
node design/build.mjs          # after editing a source
node design/build.mjs --check  # in CI: fails when generated/ is stale
```

Clients copy from `generated/` at the core commit they pin. The macOS client does it with
`scripts/sync-design.sh`. See `docs/redesign-termius.md` in the NetKitty workspace for the
layout and component rules these tokens serve.
