# kfik Documentation Site Generator

This directory contains the static site generator that builds the bilingual (English / 简体中文) KUI documentation site for `kfik`, aligned with the Kense KUI design system shared with `KBoot` and `klang`.

## Local Build & Verification

```sh
# Regenerate bilingual light SVGs (6 EN + 6 ZH)
python3 docs/diagrams/generate_diagrams.py

# Build the static site and verify zero broken internal links/fragments
python3 docs/site/build.py --out build/site --check

# Serve locally
python3 -m http.server --directory build/site 8080
```

## Architecture

- **`build.py`**: Discovers Markdown docs (`README.md`, `README.zh-CN.md`, `docs/*.md`, `docs/zh/*.md`, `docs/ops/*.md`) and core K/KCL/C source files, invokes Pandoc with `klang.xml` / `kcl.xml` highlighting and `links.lua`, emits native dark-mode SVGs, preserves `install.sh` at site root, and runs the `--check` link & fragment verifier.
- **`landing.py`**: Generates the Code-First Split Hero, 6-step FLIP scroll-morphing code spotlight, interactive 5-dimension benchmark explorer, 12-subsystem filterable grid, deployment cards, and KUI footer.
- **`kui_shell.py` & `template.html`**: Shared KUI topbar, 6 accent presets + 2D HSV custom color picker, reversible theme toggle, `⌘K` search modal, diagram lightbox, and 1:1 EN↔中文 switcher.
- **`interactive_labs.py` & `interactive_labs.js`**: 6 zero-dependency interactive simulators covering `kfik`'s compiled RPN router, HTTP/1.1 anti-smuggling guard, HTTP/2 single-write coalescing, 4-worker L4 tunnel spill, `k verify` 3-phase gate, and 3-tier budget/delegation conservation.
- **`code_links.py`**: Build-time K inline syntax highlighter and clickable Go-to-Definition symbol linker into highlighted source files.
