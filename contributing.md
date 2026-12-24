# Contributing to Sinter Search
![Platform](https://img.shields.io/badge/Platform-GitHub-green)
![Sinter](https://img.shields.io/badge/Sinter-Search-blue)

Thank you for your interest in contributing to Sinter Search! This guide will help you understand our development process and how to submit changes effectively. Whether you're fixing a typo or adding a new engine, your contribution matters.

Please note that by participating in this project, you agree to abide by our [Code of Conduct](code_of_conduct.md). We expect all contributors to help us maintain a welcoming and respectful community.

## Table of Contents
- [License](#license)
- [Development Setup](#development-setup)
- [Understanding the Project](#understanding-the-project)
- [Finding a Task](#finding-a-task)
- [Code Style Rules](#code-style-rules)
- [Using AI Agents](#using-ai-agents)
- [Making Changes](#making-changes)
- [Testing Your Changes](#testing-your-changes)
- [Submitting Changes](#submitting-changes)
- [Review Process](#review-process)
- [Getting Help](#getting-help)
- [What Makes a Good Contribution](#what-makes-a-good-contribution)

## License
By contributing to Sinter Search, you agree that your contributions will be licensed under the [MIT License](license). You still own your code. However, you allow the project to use, modify, and distribute it forever, anywhere in the world, without excluding anyone else from using it too.

## Development Setup
### Prerequisites
- **C11 Compiler** — GCC or Clang for compiling the code
- **CMake ≥ 3.16** — For bundling the project
- **Git** — For version control
- **pthreads** — Required for the native CLI build (bundled on Linux/macOS, linked via `Threads::Threads` in CMake)
- **Emscripten SDK** *(optional)* — Only for building the WebAssembly target

### Set Up Your Workspace
Create your own copy of the project:

1. Fork the repository on GitHub
2. Clone your fork locally:

```bash
git clone https://github.com/YOUR-USERNAME/sinter-search.git
cd sinter-search
```

3. Add the original repository as upstream (to keep your fork updated):

```bash
git remote add upstream https://github.com/is-nobody/sinter-search
```

4. Create a new branch for your work:

```bash
git checkout -b feature/your-feature-name
```

Branch naming examples:

- `feature/add-new-engine`
- `fix/tls-handshake-timeout`
- `docs/update-privacy-posture`
- `test/add-hpack-coverage`

## Understanding the Project
### Project Structure
| Location                           | Description                            |
|------------------------------------|----------------------------------------|
| [`source/`](source/)               | All C11 source code                    |
| [`source/wasm/`](source/wasm/)     | WASM glue and relay for browser builds |
| [`CMakeLists.txt`](CMakeLists.txt) | Native build configuration             |
| [`build-wasm.sh`](build-wasm.sh)   | Emscripten build script                |
| [`license`](license)               | MIT license text                       |
| [`resources/`](resources/)         | Project resources                      |

### Key Modules
| Module          | Files                                              | Purpose                                                    |
|-----------------|----------------------------------------------------|------------------------------------------------------------|
| Engine scrapers | `engines.c/h`                                      | Per-engine URL builders, HTML parsers, redirect unwrapping |
| Tiered race     | `search.c/h`, `search_runner.c/h`, `search_data.c` | Parallel engine race, fallback tiers, result serialization |
| HTTP stack      | `http.c/h`, `net.c/h`                              | Request/response, redirects, cookie jar, chunked decoding  |
| HTTP/2          | `h2.c/h`, `hpack_tables.inc`                       | Multiplexed framing, HPACK encode/decode, Huffman          |
| TLS             | `tls.c/h`                                          | TLS 1.2/1.3 handshake, record layer, key schedule          |
| Crypto          | `crypto.c/h`, `x25519.c/h`                         | SHA-256, HMAC, HKDF, AES-GCM, ChaCha20-Poly1305, X25519    |
| HTML DOM        | `html.c/h`                                         | Tolerant HTML parser, selectors, entity decoding           |
| JSON            | `json.c/h`                                         | Parser, serializer, builder API                            |
| Inflate         | `inflate.c/h`                                      | gzip/zlib/raw deflate decompression                        |
| URL             | `url.c/h`                                          | Parsing, resolution, canonical keys, breadcrumbs           |
| Identity        | `identity.c/h`                                     | Per-request browser persona generation                     |
| Utilities       | `util.c/h`                                         | Strings, byte buffers, maps, encoding, entropy, threading  |
| CLI             | `main.c`                                           | Argument parsing, output formatting                        |
| Selftest        | `selftest.c/h`                                     | Known-answer tests for every module                        |

## Finding a Task
Before making changes, check these places:

- [Issues](https://github.com/is-nobody/sinter-search/issues) — Look for issues
- [Discussions](https://github.com/is-nobody/sinter-search/discussions) — Ask questions or suggest ideas

## Code Style Rules
### C11 Code Style
Follow the existing style throughout the codebase.

Rules to follow:

- **Indentation:** Use 4 spaces (no tabs)
- **Standard:** C11 (`-std=c11`), no compiler extensions
- **Function names:** Use `snake_case` with a module prefix (e.g., `engines_search`, `tls_client_connect`, `html_node_select`)
- **Variable names:** Use `snake_case` (e.g., `web_n`, `tier_timeout_ms`)
- **Types:** Use `snake_case` with `typedef` (e.g., `search_attempt`, `http_response`)
- **Constants/Macros:** Use `UPPER_SNAKE` for `#define` (e.g., `K_BODY_CAP`, `FLAG_END_STREAM`)
- **Operators:** Add spaces around them (`a + b`, not `a+b`)
- **Parentheses:** No space after function name (`html_parse(doc)`, not `html_parse (doc)`)
- **Comments:** Explain why, not only what. Every file starts with a header comment block
- **Memory:** Every `_init` pairs with a `_free`. Ownership transfers are documented in comments
- **Error handling:** No exceptions. Return `bool` or check for `NULL`. Use `apx_oom()` for allocation failures
- **No external dependencies:** Everything is self-contained. Do not introduce third-party libraries

### File Header
Every source file starts with:

```c
// source/module_name.c
// Implementation of Module Name for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license
```

### Commit Messages
Write clear, descriptive commit messages. Each commit message must include a type prefix:

| Type       | Description                  | Example                                              |
|------------|------------------------------|------------------------------------------------------|
| `feature`  | New feature or functionality | `feature: add mojeek engine parser`                  |
| `fix`      | Bug fix                      | `fix: resolve hpack dynamic table eviction crash`    |
| `docs`     | Documentation updates        | `docs: update privacy posture section`               |
| `refactor` | Code restructuring           | `refactor: extract redirect unwrapping into engines` |

Format:

```
<type>: <description in present tense>
```

Keep commits focused: one logical change per commit with its type prefix.

## Using AI Agents
### Project Policy
Sinter Search permits the use of AI tools to accelerate development, but with restrictions.

### Usage Rules
- **Code Review:** You bear full responsibility for the quality and correctness of AI-generated code
- **Understanding:** You must understand and be able to explain every fragment of code you submit
- **Testing:** AI-generated code must pass the same testing as manually written code

Remember: you are the author of the code, and AI is merely a tool.

**IT IS STRICTLY PROHIBITED** to use AI in any component of `source/tls.c`, `source/crypto.c`, or `source/x25519.c`. Reasons:

- **Performance-critical code paths:** AI-generated code ALWAYS contains redundant operations and unnecessary checks, which, when multiplied across millions of executions, leads to performance degradation by orders of magnitude.
- **Deep contextual understanding required:** The TLS state machine, key schedule and record layer rely on complex invariants, exact byte-level protocol conformance, and subtle interaction mechanisms spanning hundreds of lines of code. AI lacks understanding of these interdependencies even if it has seen the entire project.
- **Security sensitivity:** Any mistake in cryptographic or TLS code can silently weaken security. These paths require manual verification against RFCs.

## Making Changes
### Step-by-Step Process
1. Update your fork before starting:

```bash
git checkout main
git pull upstream main
git push origin main
git checkout -b feature/your-feature
```

2. Make focused changes — one feature or fix per branch
3. Test your changes as you go (see Testing section)
4. Update documentation if you change user-facing behavior
5. Commit your changes with a clear message

### Code Navigation Tips
- Start with `source/main.c` to understand the CLI entry point and argument flow
- Look at `source/engines.c` to see how existing engines are structured before adding a new one
- Use `SINTER_DEBUG_HTTP=1` for verbose HTTP tracing (remove before committing)
- Use `SINTER_DUMP_DIR=/tmp/sinter` to dump raw engine responses for offline parser development
- Check `source/selftest.c` to understand how each module is tested
- Look at `source/search_runner.c` for the WASM-compatible event-driven tier machine

## Testing Your Changes
### Running Tests
Build and run the selftest suite:

```bash
cmake -S . -B build/ -DCMAKE_BUILD_TYPE=Release
cmake --build build/ --parallel
./build/sinter --selftest
```

Or via CTest:

```bash
cd build/
ctest --output-on-failure
```

### Testing a Single Engine Offline
If you have a captured HTML response saved to a file:

```bash
./build/sinter --parse-sample brave captured_page.html
```

### Writing Tests
When adding features or fixing bugs, include or update tests in `source/selftest.c`.

Test requirements:

- All new features must include selftest coverage
- Bug fixes must include regression tests
- Changes should not break existing selftest checks
- Crypto and TLS tests use known-answer vectors from RFCs — never invent expected values

## Submitting Changes
### 1. Save Your Changes
```bash
git add .
git commit -m "fix: description of your change"
git push origin feature/your-feature-name
```

### 2. Create a Pull Request
Go to your fork on GitHub and click "Compare & pull request". Fill in the PR template completely:

```markdown
## Description
What does this PR do?

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] New engine
- [ ] Documentation update
- [ ] Refactor

## Testing
How did you test this? (selftest, manual query, captured page, WASM build)

## Related Issues
Closes #(issue number)
```

## Review Process
Maintainers will review your code:

- They may suggest changes — this is normal and helpful!
- Address feedback by updating your branch
- Push additional commits to the same branch
- Once approved, your changes will be merged

### Review Timeline
- First review within 3–5 days
- Minor changes: faster
- New engines or protocol changes: may take longer

## Getting Help
### Before Asking
- Read the selftest output carefully — most module behavior is documented there
- Search existing issues and discussions
- Look at similar engine implementations in `source/engines.c`
- Check the [readme](readme.md) for architecture overview

### When You Need Help
- Ask in **Discussions** — for general questions
- Comment on **Issues** — for specific problems
- Tag maintainers — if directed in the issue

### Communication Tips
- Be clear about what you're trying to do
- Share what you've already tried
- Include error messages, selftest output or screenshots
- Be patient and respectful

## What Makes a Good Contribution
### Small Contributions
- Fix typos in documentation or comments
- Improve error messages
- Add helpful comments
- Update outdated information
- Add selftest coverage for existing features

### Bigger Contributions
- Add a new search engine (URL builder + HTML parser + tier registration)
- Fix bugs in redirect unwrapping or bot-wall detection
- Improve the HTML DOM parser tolerance
- Add better error diagnostics to `engine_info`
- Improve identity persona rotation coverage
- Add WASM relay improvements
- Implement missing HTTP/2 frame handling edge cases

## Thank You!
Your contributions make Sinter Search better for everyone.

Remember:

- Everyone starts somewhere
- Questions are always welcome
- Your perspective is valuable
- You're making a difference

Happy coding!