# SpaceStory / Design Studio — working rules

The whole app is one file: `index.html` (HTML + CSS + JS, no build step). It is published with GitHub Pages from `main`.

## Rule: every change updates the documentation

Whenever anything in the tool changes — a new feature, a removed feature, a simplification, a renamed control, a changed default — update in the **same change**:

1. **Static documentation**: the `#docView` section in `index.html` (the "1. Documentation" tab).
   - Update the section for that feature (or add one).
   - Add a line to **What's new** with the version number.
2. **Guided tours** (`TOURS` in the `V16.3: Guided tours` script block): fix any step whose target, wording or order no longer matches, and add steps for new controls when they belong in a tour.
3. **Version**: bump the version in the `<title>` and the `.betaTag` in the header.

A change is not done until the documentation and the tours match the tool.

## Testing

Test in a headless browser (Playwright) before pushing: no page errors, and every guided-tour step finds its target element.
