# Arbella OS

Arbella OS is an operating system for school laptops: an immutable Ubuntu image built with mkosi, with the device
agent, installer and signing tools. A device applies only settings bundles signed by the school's own keys.
The cloud service that manages devices is not open source and is not in this repository.

**School IT:** installing the command line on macOS, Linux or Windows and setting up a school is in English in
[README.md, "Getting started for school IT"](README.md#getting-started-for-school-it-macos-linux-windows); the words
are in [docs/glossary.md](docs/glossary.md).
If the school network filters outbound traffic, allow the address of the school's Arbella OS server (diagnostics uploads are a later phase).

The rest of the main documentation is in Chinese ([README.md](README.md), [image/README.md](image/README.md)). This
page is a short guide for English readers. Design documents and acceptance records are kept private, so some documents mention
paths that are not in this repository.

## Layout

| Path | What it is |
|---|---|
| `core/` | Rust workspace, see below |
| `image/` | System image: mkosi tree, build and publish scripts, A/B update, Secure Boot and TPM |
| `image/docs/` | Installation, hardware, keys, Secure Boot and update channels |
| `kiosk-extension/` | Browser extension for locked exam apps |
| `skills/` | Agent skill for changing a school's settings through the command line |
| `tools/install/` | Installers for the command line (`install.sh` for macOS and Linux, `install.ps1` for Windows) and their tests |

## Rust crates

- `bundle`: the settings format and its checker, the signed package (Ed25519, sealed to a school key), the
  platform descriptor and the wire types of protocol v2. Shared by the agent and `arbella-os`.
- `agent`: runs on each device. It fetches, verifies and applies settings.
- `cli`: the `arbella-os` command line. It has one command, `check`, which validates a settings package against the
  settings format; settings are edited and published on the platform.
- `installer`: USB installer and first-boot user setup for unmanaged devices.

## Trust model in brief

A computer applies only a package signed with one of the platform keys listed in the platform descriptor that the
image carries, and sealed to the content key of the school it joined. A person joins by signing in with a school
account; there is no seed and no school key file. The platform signs and distributes settings and cannot read a
recovery key sealed to the escrow recipient of the descriptor. See
`docs/specs/2026-12-18-settings-and-binding-design.md` and `docs/protocol.md`.

## Build and test

```bash
# Rust (toolchain pinned in core/rust-toolchain.toml)
cd core && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings
cd core && cargo test --workspace

# Static checks for the image tree (no image build)
bash image/tests/check-tree.sh

# The installers, against a fake release served on this computer
bash tools/install/test-install.sh
```

## License

MIT, see [LICENSE](LICENSE). The patches in `image/patches/authd-oidc/` are GPL-3.0, see [NOTICE](NOTICE).
