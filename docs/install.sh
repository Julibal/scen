#!/bin/sh
# SCEN installer for macOS and Linux.
#   curl -fsSL https://scen.buildonhq.org/install.sh | sh
# Downloads one file (scen.pyz) into ~/.scen, adds a `scen` command, then runs a safe demo.
# Needs only Python 3.8+. No pip, no git, no admin rights.
set -e

URL="${SCEN_URL:-https://scen.buildonhq.org/scen.pyz}"
DIR="${SCEN_HOME:-$HOME/.scen}"
BIN="$HOME/.local/bin"

say() { printf '%s\n' "$*"; }
say ""
say "  SCEN installer"
say "  --------------"

PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
    PY="$c"; break
  fi
done
if [ -z "$PY" ]; then
  say "  SCEN needs Python 3.8 or newer, and it isn't installed yet."
  case "$(uname -s)" in
    Darwin) say "  On a Mac, run:   xcode-select --install"
            say "  or download it:  https://www.python.org/downloads/" ;;
    *)      say "  On Ubuntu/Debian: sudo apt install python3"
            say "  On Fedora:        sudo dnf install python3"
            say "  Other systems:    https://www.python.org/downloads/" ;;
  esac
  say "  Then run this installer again."
  exit 1
fi

mkdir -p "$DIR" "$BIN"
say "  Downloading SCEN..."
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$URL" -o "$DIR/scen.pyz"
elif command -v wget >/dev/null 2>&1; then
  wget -q "$URL" -O "$DIR/scen.pyz"
else
  say "  Please install curl or wget, then run this again."; exit 1
fi

PYPATH="$(command -v "$PY")"
cat > "$BIN/scen" <<EOF
#!/bin/sh
exec "$PYPATH" "$DIR/scen.pyz" "\$@"
EOF
chmod +x "$BIN/scen"

case ":$PATH:" in
  *":$BIN:"*) ;;
  *)
    case "$(basename "${SHELL:-sh}")" in
      zsh)  RCS="$HOME/.zshrc" ;;
      bash) RCS="$HOME/.bashrc $HOME/.bash_profile" ;;
      *)    RCS="$HOME/.profile" ;;
    esac
    for rc in $RCS; do
      grep -qs 'SCEN installer' "$rc" || printf '\n# Added by SCEN installer\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$rc"
    done ;;
esac

say "  Installed. Version: $("$PY" "$DIR/scen.pyz" version)"
say ""
say "  Running a safe demo on a fake project (none of your files are read)..."
cd "$DIR" && "$PY" "$DIR/scen.pyz" demo
say ""
say "  Done. Open a new terminal window, then scan your own project with:"
say "    scen scan /path/to/your/project"
say ""
