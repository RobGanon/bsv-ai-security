#!/usr/bin/env bash
# SealRun one-command installer.
#
# What it does:
#   1. Makes sure `uv` is installed (installs it first if it is missing).
#   2. Installs SealRun with `uv tool install sealrun==1.0.0`.
#   3. Makes sure ~/.local/bin is on your PATH.
#   4. Runs `sealrun setup`, which guides you through your first
#      verified launch (keys, artifacts, manifest, manual signing,
#      verification, first launch).
#
# How to use it — download, read, run. Never pipe this to a shell:
#   curl -O https://raw.githubusercontent.com/RobGanon/bsv-ai-security/main/install.sh
#   less install.sh        # read it first
#   bash install.sh
#
# NOTE: the version below is pinned to the current release (1.0.0).
# It must be updated on each release. There is no version detection
# here on purpose, so this script stays short enough to read and audit.
#
# SealRun is Linux only (Python 3.10+). This installer does not
# support Windows or macOS.

set -euo pipefail

VERSION="1.0.0"
UV_INSTALL_URL="https://astral.sh/uv/install.sh"
SEALRUN_BIN="$HOME/.local/bin/sealrun"

fail() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

# --- 1. Make sure `uv` is installed -------------------------------------

if command -v uv >/dev/null 2>&1; then
    echo "Found uv: $(command -v uv)"
else
    echo "uv is not installed. Installing it now."
    echo "Downloading the official uv installer from:"
    echo "  $UV_INSTALL_URL"
    tmp_installer="$(mktemp)"
    trap 'rm -f "$tmp_installer"' EXIT
    curl -LsSf "$UV_INSTALL_URL" -o "$tmp_installer" \
        || fail "could not download the uv installer"
    echo "Saved it to: $tmp_installer ($(wc -c < "$tmp_installer") bytes)."
    echo "That is the official installer from Astral (the makers of uv)."
    echo "You can read it at that path. Running it now:"
    sh "$tmp_installer" || fail "the uv installer failed"
    rm -f "$tmp_installer"
    trap - EXIT
    # The uv installer puts uv in ~/.local/bin (or ~/.cargo/bin), but the
    # current shell does not have it on PATH yet. Add it for this run.
    if ! command -v uv >/dev/null 2>&1; then
        for dir in "$HOME/.local/bin" "$HOME/.cargo/bin"; do
            if [ -x "$dir/uv" ]; then
                export PATH="$dir:$PATH"
                break
            fi
        done
    fi
    command -v uv >/dev/null 2>&1 \
        || fail "uv was installed but is not callable; add its directory to your PATH and re-run this installer"
    echo "Installed uv: $(command -v uv)"
fi

# --- 2. Install SealRun --------------------------------------------------

echo "Installing SealRun $VERSION with uv..."
# --with pip: setup Stage 1 requires pip, and uv tool environments do not
# ship it. Without this, `sealrun setup` stops at Stage 1 on a fresh machine.
uv tool install "sealrun==$VERSION" --with pip \
    || fail "uv tool install sealrun==$VERSION failed"

# --- 3. Make sure ~/.local/bin is on PATH -------------------------------

[ -x "$SEALRUN_BIN" ] \
    || fail "sealrun was not found at $SEALRUN_BIN after install"

case ":${PATH}:" in
    *":${HOME}/.local/bin:"*)
        echo "$HOME/.local/bin is already on your PATH."
        ;;
    *)
        echo "$HOME/.local/bin is not on your PATH yet."
        shell_name="$(basename "${SHELL:-}")"
        profile=""
        line=""
        case "$shell_name" in
            bash)
                profile="$HOME/.bashrc"
                line='export PATH="$HOME/.local/bin:$PATH"'
                ;;
            zsh)
                profile="$HOME/.zshrc"
                line='export PATH="$HOME/.local/bin:$PATH"'
                ;;
            fish)
                profile="$HOME/.config/fish/config.fish"
                line='fish_add_path "$HOME/.local/bin"'
                ;;
            *)
                profile=""
                ;;
        esac
        if [ -z "$profile" ]; then
            echo "I could not tell which shell you use (SHELL is '${SHELL:-}'),"
            echo "so I did not change any file. Add this to your shell's"
            echo "startup file yourself:"
            echo '  export PATH="$HOME/.local/bin:$PATH"'
            echo "Then restart your shell (or source that file) so that"
            echo "\`sealrun\` works by name. This installer will still"
            echo "finish setup now, using the full path."
        else
            mkdir -p "$(dirname "$profile")"
            if grep -qsF '.local/bin' "$profile" 2>/dev/null; then
                echo "Your $profile already mentions .local/bin, so I did not change it."
            else
                printf '\n# Added by the SealRun installer so `sealrun` is on your PATH.\n%s\n' \
                    "$line" >> "$profile"
                echo "Added ~/.local/bin to your PATH in $profile."
            fi
            echo "Restart your shell, or run: source $profile"
            echo "(This installer will still finish setup now, using the full path.)"
        fi
        ;;
esac

# --- 4. Verify SealRun, then run setup -----------------------------------
#
# Use the full path here on purpose: the current shell may not have
# ~/.local/bin on PATH yet, even after step 3 edited the profile.

echo "Verifying SealRun..."
"$SEALRUN_BIN" --version || fail "sealrun is installed but does not run"

echo
echo "Starting guided setup (sealrun setup)..."
echo "This walks you through keys, artifacts, your manifest, manual"
echo "signing, verification, and your first launch."
"$SEALRUN_BIN" setup
