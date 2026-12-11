# SealRun AUR package

This is the Arch User Repository (AUR) package for SealRun. It builds the
`sealrun` command from the PyPI release, so `sealrun` lands on PATH like any
other Arch package. It is kept in this repo so the packaging stays next to
the code it packages; the AUR copy is a submission of these same files.

**Status: not on the AUR yet.** The name `sealrun` was free on the AUR when
this was written (checked 2026-12-06 — no package named `sealrun` or
`python-sealrun`). Nothing here is published until Rob submits it (see
below). Do not tell users to install from the AUR until that is done.

## Build it locally

On an Arch-based system (Omarchy included), from this directory:

```bash
makepkg -s
```

That downloads the PyPI source tarball, verifies its checksum, builds the
wheel, and produces `sealrun-0.6.0-1-any.pkg.tar.zst`.
Install it with:

```bash
sudo pacman -U sealrun-0.6.0-1-any.pkg.tar.zst
```

No tests run at build time — the PKGBUILD has no `check()` step (see Notes below); the suite is verified in CI.
Clean the build directory with `makepkg -c` or by removing the
`pkg/` and `src/` directories it creates.

## Submit it to the AUR (Rob's step)

The AUR is a community repository; submitting needs your own AUR account.
This cannot be done by an agent — it is your click and your key.

1. **Create an AUR account** at https://aur.archlinux.org/register
   if you do not have one. The account name is the package's maintainer
   name on the AUR.
2. **Add an SSH key.** In your AUR account settings, paste the public key
   of an SSH key you control (the AUR only accepts SSH, no HTTPS push).
   If you do not have one, generate it with:
   `ssh-keygen -t ed25519 -C "your@email"`, then paste the `.pub` contents.
3. **Clone the empty AUR repo** for the package (it is created the first
   time you push):
   `git clone ssh://aur@aur.archlinux.org/sealrun.git aur-sealrun`
4. **Copy these files in** (`PKGBUILD` and `.SRCINFO` — nothing else):
   `cp packaging/aur/PKGBUILD packaging/aur/.SRCINFO aur-sealrun/`
5. **Regenerate `.SRCINFO` on an Arch machine** before pushing, so it is
   byte-identical to what `makepkg` produces:
   `cd aur-sealrun && makepkg --printsrcinfo > .SRCINFO`
6. **Commit and push:**
   `git add PKGBUILD .SRCINFO && git commit -m "sealrun 0.6.0-1" && git push`
7. The package appears at https://aur.archlinux.org/packages/sealrun
   (it can take a few minutes). Users then install it with an AUR helper,
   e.g. `yay -S sealrun` or `paru -S sealrun`.

## On each new release

1. Bump `pkgver` in the `PKGBUILD` to the new version (e.g. `0.6.1`).
2. Update the `source` URL to the new PyPI sdist. The PyPI file URL is
   `https://files.pythonhosted.org/packages/<hash-path>/sealrun-<version>.tar.gz`
   — get the exact URL and checksum from
   `https://pypi.org/pypi/sealrun/<version>/json` (the `sdist` entry).
3. Update `sha256sums` to the new sdist's sha256. Get it with:
   `sha256sum` on the downloaded file, or `updpkgsums` (from `pacman-contrib`).
4. Reset `pkgrel` to `1` (a new upstream version always starts at 1).
5. Regenerate `.SRCINFO` (`makepkg --printsrcinfo > .SRCINFO`).
6. Build and test locally (`makepkg -s`), then push the new `PKGBUILD`
   and `.SRCINFO` to the AUR repo (step 6 above). A packaging-only change
   with no new upstream version bumps `pkgrel` instead (1 → 2 → 3…).

## Notes

- **Package name:** `sealrun`, not `python-sealrun`. The `python-` prefix
  is for Python libraries imported by other Python code. SealRun is a
  user-facing CLI application (the `sealrun` command), so it takes the
  application name — the same convention as `youtube-dl`, `httpie`,
  and other Python CLIs on the AUR.
- **Source:** the PyPI sdist, not the GitHub release tarball. The sdist
  is the canonical Python distribution: it carries a stable,
  PyPI-published sha256, contains the full source plus `pyproject.toml`,
  and builds with the project's own setuptools backend. A GitHub tag
  tarball is auto-generated and its checksum can change if the tag is
  ever re-created.
- **Maintainer line:** the `PKGBUILD` lists
  `Rob Ganon <RobGanon@users.noreply.github.com>` (the GitHub noreply
  address). Confirm that is the address you want shown before
  submitting, and change it if you prefer another.
- **Tests:** the `PKGBUILD` deliberately has no `check()` step. The full
  test suite cannot run from the PyPI sdist: the sdist omits `scripts/`
  and `tests/fixtures/`, which 16 tests need, so the suite fails from an
  sdist even though the package is fine (verified 2026-12-06 — the
  failures are `FileNotFoundError` for those missing files, plus 5
  umask-sensitive journal tests that fail when the build umask makes
  directories group-writable). The suite is verified in CI on every
  commit, where the full repo is present. If the sdist is ever made
  test-complete (a `MANIFEST.in` including `scripts/` and
  `tests/fixtures/`), a `check()` step can be added back. After
  installing, verify with `sealrun --version` (should print the
  release) and `sealrun setup`.
- **This directory is the source of truth for the AUR files.** If the
  AUR copy and this directory ever drift, this directory wins — copy
  from here and push again.
