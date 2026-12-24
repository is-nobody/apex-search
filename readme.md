<div align="center">
 <picture>
 <img alt="Sinter Search" src="resources/sinter-search-logo.svg" width="75%">
 </picture>
</div>

![License](https://img.shields.io/badge/License-MIT-yellow.svg)
![Language](https://img.shields.io/badge/Language-C-blue)
![Available](https://img.shields.io/badge/Available-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20WASM-red)

This is the official repository for [Sinter Search](https://github.com/is-nobody/sinter-search) — a tiered meta-search engine over public search engines. No APIs, no ads, no keys.

## Why Sinter Search?
- **Privacy by Design:** Every engine attempt starts from a fresh, coherent browser persona (User-Agent, client hints, Accept-Language, platform) drawn from real entropy. No cookie ever outlives its own request. Nothing links one search to the next.

- **Tiered Fallback Race:** Three tiers of engines fire in parallel with staggered windows. Whichever engine answers first wins — automatic fallback ensures results even when individual engines are blocked or slow.

- **Zero Dependencies:** A self-contained C11 implementation with its own TLS 1.2/1.3 stack (X25519, AES-GCM, ChaCha20-Poly1305), HTTP/2 with HPACK, HTML DOM parser, JSON parser, gzip/deflate inflater, and URL handling — no external libraries required.

- **Runs Everywhere:** Native CLI binary for desktop, or compile to WebAssembly for browser-based usage with a JavaScript relay hook.

- **Engine Coverage:** `brave`, `duckduckgo`, `startpage`, `qwant`, `mojeek`, `ecosia`, `lilo`, `yep`, `google`, `bing`, `yandex`, `yahoo` — with automatic redirect unwrapping, bot-wall detection, and layout-agnostic fallback parsers.

## Quick Start
### Build from Source
Build the bleeding-edge version directly from the repository:

```bash
git clone https://github.com/is-nobody/sinter-search.git
cd sinter-search
cmake -S . -B build/ -DCMAKE_BUILD_TYPE=Release
cmake --build build/ --parallel
```

### Build WebAssembly
Requires [Emscripten SDK](https://emscripten.org/) sourced first:

```bash
./build-wasm.sh
```

## Search Tiers
Tiers fire on a strict stagger; whichever engine answers first wins:

| Tier | Engines                                                | Window |
|------|--------------------------------------------------------|--------|
| 1    | brave.com, duckduckgo.com, startpage.com               | ~1s    |
| 2    | qwant.com, mojeek.com, ecosia.org, lilo.org, yep.com   | ~1s    |
| 3    | google.com, bing.com, yandex.com, yahoo.com            | ~5s    |

After tier 3, the cycle loops back to tier 1 (up to `--cycles` times).

## Getting Help
See [Issues](https://github.com/is-nobody/sinter-search/issues) for bug reports and feature requests.

## Contributing
Sinter Search is created and maintained by one person, but contributions are welcome!

Please see [contributing](contributing.md) and remember about [Code of Conduct](code_of_conduct.md).

## License
Sinter Search is distributed under the terms of the MIT license.

See [license](license) for details.