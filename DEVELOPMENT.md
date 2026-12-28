# Development
## Decisions
- Portable-folder mode will store secrets in a master-password vault (approved). Built in Phase 2; DPAPI is used otherwise.
- `portable.flag` beside the exe selects portable-folder mode.
- Built-in WPF Fluent theme (experimental `ThemeMode`, WPF0001 suppressed).
- Projects are added in the phase that first needs them.
## Status
Phase 1 code written, **not yet restored, built or tested**. Package versions need confirming at first restore.
Commit the generated `Migrations` folder.
