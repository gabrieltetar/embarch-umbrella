# embarch-umbrella

Part of the [EmbArch](https://github.com/gabrieltetar/embarch-doc) suite — a set of tools for firmware engineers that spans from software to the physical hardware bench.

This is the binary you download first. `embarch` gets a firmware engineer from *nothing installed* to *`embarch-api build_and_flash my-project` works, from a terminal or from an LLM coding agent* — on whatever topology their machine happens to be: Core native on Windows with the API in WSL2, both native on a Mac, both native on Linux, or Core on a separate box.

> **Status: active.** Current design and status live in [spec.md](https://github.com/gabrieltetar/embarch-doc/blob/main/embarch-umbrella/spec.md).

## What it does

`embarch` installs, configures and checks the suite on one machine: it detects the topology, installs Core as a service, wires a firmware repo to it, and diagnoses the whole chain with a fix for every failure. It carries no list of commands or binaries here, because a list in a README goes stale. The commands and their flags are owned by [the interface docs](https://github.com/gabrieltetar/embarch-doc/tree/main/embarch-umbrella/interfaces) and described for users in [the user guide](https://github.com/gabrieltetar/embarch-doc/blob/main/suite/user-guide.md); `embarch --help` prints the current set.

## What it deliberately isn't

- **Not a process supervisor or daemon.** No restart loop, no health polling, no resident process. `embarch-core`'s own cross-platform service install is what keeps Core running; `up` exists only for when that isn't in place or has died.
- **Not in the runtime path.** Nothing routes through this binary after setup. It is not an MCP server, not a proxy, and specifically not the process an MCP client spawns. Delete it from a working machine and the stack keeps working.
- **Not a hardware or build layer.** It never links `probe-rs` or `serialport` and never runs a build command — every capability it appears to have is a shell-out to `embarch-core`/`embarch-api` or an HTTP call to Core's existing endpoints.
- **Not multi-machine orchestration.** No SSH, no remote install. A Core on a separate box is started by a human on that box; umbrella only detects and verifies it.

The load-bearing design point: **Core is meant to be an installed, autostarting OS service**, so on every same-machine topology there is nothing for a human to start, ever. That's what makes "one button starts everything" a *setup* problem rather than a process-management problem — and it's why this is a setup-and-diagnostics tool rather than a launcher.

```
                          embarch commands
                                    |
                                 embarch
                          /         |          \
        embarch-core CLI  |    embarch-api CLI  |  HTTP+Bearer -> embarch-core
        (install/start)   |    + its config     |

after setup, the runtime path has no umbrella in it:

Claude Code --stdio--> embarch-api --HTTP+Bearer--> embarch-core --> hardware
human ------CLI------> embarch-api ----------------^
```

## Building

**This repo does not build on its own.** Four sibling repos must be cloned into the
same parent directory, because they are depended on by relative path:

| Sibling | Why |
|---|---|
| [`embarch-topology`](https://github.com/gabrieltetar/embarch-topology) | the board registry |
| [`embarch-study-designer`](https://github.com/gabrieltetar/embarch-study-designer) | the shared study/registry type model |
| [`embarch-api`](https://github.com/gabrieltetar/embarch-api) | **not for itself** — for `crates/embarch-core-client`, which lives inside that repo |
| [`embarch-core`](https://github.com/gabrieltetar/embarch-core) | **not for itself** — `embarch-api`'s `crates/embarch-core-client` path-depends on `embarch-core/crates/embarch-core-wire` |

The last two are the trap: nothing in this repo's dependency list reads like
"`embarch-api`" or "`embarch-core`", so a reader checking which siblings are needed will
usually miss them.

So the layout cargo expects is `<parent>/embarch-umbrella`, `<parent>/embarch-topology`,
`<parent>/embarch-study-designer`, `<parent>/embarch-api`, `<parent>/embarch-core`. Clone this repo on its own and
`cargo build` fails with `failed to read ../embarch-topology/Cargo.toml` — an error naming
a path outside this repo, which means nothing more than "the sibling is not there".

Path dependencies rather than git or registry ones is a deliberate choice, not an
oversight: `embarch-study-designer` decision 8 and `embarch-topology` decision 13.

```sh
cargo build --release
cargo clippy --all-targets -- -D warnings
cargo test
```

## Claude Code plugins

This repo is also the suite's `embarch` plugin marketplace ([`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json)): `embarch-api` (the bench plugin), `embarch-atlas`, `embarch-desk` and `embarch-promptu`, each from the `plugin/` folder of its own repo. `embarch setup` adds it to every login it is told about (`--claude-config DIR`, repeatable and recorded) and installs the plugins whose binaries it finds; `--agent-layer-only` does just that step.

```sh
claude plugin marketplace add gabrieltetar/embarch-umbrella
claude plugin install embarch-desk@embarch
```

## Design doc

The full design record — current truth, open questions, and architecture decisions — lives in [embarch-doc/embarch-umbrella/spec.md](https://github.com/gabrieltetar/embarch-doc/blob/main/embarch-umbrella/spec.md) and its linked `decisions/` and `open.md` files, treated as the durable source of truth ahead of any chat history that produced it. The guide it has to satisfy is [the user guide](https://github.com/gabrieltetar/embarch-doc/blob/main/suite/user-guide.md).

## License

MIT — see [LICENSE](LICENSE).
