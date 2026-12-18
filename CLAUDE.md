# Arbella OS

Open source education laptop OS (Ubuntu + mkosi). This repository is the only home of the system source; commits are public as soon as they land and cannot be taken back.

## Rules

- Nothing private here: no hosts, account ids, school data or keys. `python3 -I tools/check-private.py` and gitleaks run in CI; run the first before committing.
- Fix high-severity security issues through a GitHub Security Advisory private fork, not a public commit.
- The cloud lives elsewhere and pins a commit of this repository. Nothing here may depend on it.
- Comments, errors and script output are in English; many older files still have Chinese comments, so lines you write or change are in English. End-user text goes through i18n, English first. File system paths are always English.
- `image/patches/authd-oidc/*.patch` are checked byte for byte: do not edit their contents.
- Private keys never enter the tree (`image/tests/check-tree.sh` refuses them).
- Naming: the old product name never comes back (`image/tests/old-name-check.py` lists the wire names that keep it, with reasons). Inside our own directories a name has no prefix (`core/agent`, `/usr/lib/arbella-os/agent`); in a namespace shared with Ubuntu (systemd units, users, dconf, polkit, gettext) it takes `os-`.

## Commands

```bash
cd core && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
cd core && cargo deny --workspace check
bash image/tests/check-tree.sh
bash image/tests/shellcheck.sh   # needs ShellCheck 0.11.0 from image/tests/shellcheck-get.sh
```

Shell tests need Linux and GNU tools and do not run on macOS; `.labtest.yml` holds the remote suites.
Layout and what each crate does: `README.en.md`. Packages are `agent`, `bundle`, `arbella-os` (in `core/cli`) and `installer`.
Release images are built by `.github/workflows/image.yml`, approved through the `release` environment.
