#!/usr/bin/env bash
# heystackitsover installer. No pip, no venv, no network. Python stdlib only.
#   ./install.sh [--yes] [--dry-run] [--prefix DIR] [--bin-dir DIR] [--no-path] [--model PROVIDER/MODEL]
#   Use an exact provider/model ID from opencode models, e.g. openai/gpt-5.
#   ./install.sh status
#   ./install.sh uninstall [--purge-workspaces] [--yes]
set -eu

SRC="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${HSO_PREFIX:-$HOME/.local/share/heystackitsover}"
BIN_DIR="${HSO_BIN_DIR:-$HOME/.local/bin}"
WORKSPACES="${HSO_WORKSPACES:-$HOME/hso-workspaces}"
YES=0; DRY=0; NOPATH=0; PURGE=0
CMD="install"
MODEL=""
MARK_A="# >>> heystackitsover >>>"
MARK_B="# <<< heystackitsover <<<"

while [ "$#" -gt 0 ]; do
  case "$1" in
    install|status|uninstall) CMD="$1" ;;
    --yes|-y) YES=1 ;;
    --dry-run) DRY=1 ;;
    --no-path) NOPATH=1 ;;
    --purge-workspaces) PURGE=1 ;;
    --prefix=*) PREFIX="${1#*=}" ;;
    --bin-dir=*) BIN_DIR="${1#*=}" ;;
    --model=*) MODEL="${1#*=}" ;;
    --prefix|--bin-dir|--model)
      if [ "$#" -lt 2 ] || [[ "$2" == --* ]] || [ -z "$2" ]; then
        say_missing="missing value for $1"
        printf '%s\n' "$say_missing" >&2
        exit 2
      fi
      case "$1" in
        --prefix) PREFIX="$2" ;;
        --bin-dir) BIN_DIR="$2" ;;
        --model) MODEL="$2" ;;
      esac
      shift ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
  shift
done

LIB="$PREFIX/lib"; SHARE="$PREFIX/share"; AHOME="$PREFIX/home"; PBIN="$PREFIX/bin"
LAUNCHER="$PBIN/hso"; LINK="$BIN_DIR/hso"; MANIFEST="$PREFIX/install-manifest.json"
PINS="$PREFIX/models.json"

say(){ printf '%s\n' "$*"; }
run(){ if [ "$DRY" = 1 ]; then printf "DRY:"; printf " %q" "$@"; printf "\n"; else "$@"; fi; }
ask(){ # ask yes/no; returns 0 for yes. Non-interactive -> default no.
  [ "$YES" = 1 ] && return 0
  [ -t 0 ] || return 1
  printf '%s [y/N] ' "$1"; read -r a || true; case "$a" in y|Y|yes) return 0;; *) return 1;; esac
}

refuse_unsafe(){
  case "$1" in ""|"/"|"$HOME") say "refusing unsafe path: '$1'"; exit 1;; esac
}

check_env(){
  if ! command -v python3 >/dev/null 2>&1; then say "ERROR: python3 not found"; exit 1; fi
  python3 - <<'PY' || { echo "ERROR: Python 3.9+ required"; exit 1; }
import sys; sys.exit(0 if sys.version_info[:2] >= (3,9) else 1)
PY
  command -v git >/dev/null 2>&1 || say "warning: git not found (needed for hso init)"
  if command -v opencode >/dev/null 2>&1; then
    ov="$(opencode --version 2>/dev/null | head -1 | awk '{print $1}')"
    case "$ov" in 2.*) : ;; 1.*) say "warning: opencode $ov is V1; OpenCode 2.x required at run time" ;;
      *) say "warning: could not determine opencode version ($ov)";; esac
  else
    say "warning: opencode not found (install OpenCode 2.x before running an audit)"
  fi
}

valid_model_id(){
  [[ "$1" =~ ^[^/[:space:]#]+/[^[:space:]#]+$ ]]
}

do_install(){
  refuse_unsafe "$PREFIX"; refuse_unsafe "$BIN_DIR"
  check_env
  local upgrade=0
  [ -f "$MANIFEST" ] && upgrade=1
  if [ "$upgrade" = 0 ]; then
    for owned in "$LIB/hso" "$SHARE/schemas" "$SHARE/agents" "$SHARE/skills" "$LAUNCHER"; do
      if [ -e "$owned" ] || [ -L "$owned" ]; then
        say "ERROR: refusing to overwrite $owned without an install manifest"
        exit 1
      fi
    done
  fi
  # safe overwrite: an existing hso link we did not create blocks install
  if [ -e "$LINK" ] || [ -L "$LINK" ]; then
    tgt="$(python3 -c "import os,sys;print(os.path.realpath(sys.argv[1]))" "$LINK")"
    case "$tgt" in "$LAUNCHER") : ;; *) say "ERROR: $LINK exists and was not created by this installer"; exit 1;; esac
  fi
  say "$([ "$upgrade" = 1 ] && echo Upgrading || echo Installing) heystackitsover"
  say "  source : $SRC"
  say "  prefix : $PREFIX"
  say "  link   : $LINK -> $LAUNCHER"
  [ "$upgrade" = 1 ] && say "  (upgrade in place; saved model pins preserved)"
  if [ "$DRY" = 0 ] && [ "$YES" = 0 ] && [ -t 0 ]; then
    ask "Proceed?" || { say "aborted"; exit 1; }
  fi

  if [ -z "$MODEL" ] && [ "$DRY" = 0 ] && [ "$YES" = 0 ] && [ -t 0 ]; then
    say "Enter an exact OpenCode model ID in provider/model format, for example openai/gpt-5.
Copy the ID from opencode models to confirm it is available."
    while true; do
      printf '%s' "Default model for new workspaces [Enter to skip]: "
      read -r MODEL || MODEL=""
      if [ -z "$MODEL" ] || valid_model_id "$MODEL"; then break; fi
      say "Invalid model ID format. Use provider/model, without a #variant."
    done
  fi
  if [ -n "$MODEL" ]; then
    if ! valid_model_id "$MODEL"; then
      say "Invalid model ID format. Use a valid provider/model ID from opencode models."
      exit 2
    fi
    say "Default model for new workspaces: $MODEL"
    say "OpenCode checks availability when the provider is connected."
  fi

  run mkdir -p "$LIB" "$SHARE" "$AHOME" "$PBIN" "$BIN_DIR"
  # copy code + templates (preserve pins file if upgrading)
  run rm -rf "$LIB/hso"
  run cp -R "$SRC/hso" "$LIB/hso"
  for d in schemas agents skills; do
    run rm -rf "$SHARE/$d"; run cp -R "$SRC/$d" "$SHARE/$d"
  done
  # audit home minimal global config (never touch ~/.config/opencode)
  run mkdir -p "$AHOME/.config/opencode"
  if [ "$DRY" = 0 ] && [ ! -f "$AHOME/.config/opencode/opencode.jsonc" ]; then
    cat > "$AHOME/.config/opencode/opencode.jsonc" <<'J'
// minimal audit-home global config: no model, no AGENTS.md
{ "$schema": "https://opencode.ai/config.json", "snapshots": false }
J
  fi
  # launcher
  if [ "$DRY" = 0 ]; then
    cat > "$LAUNCHER" <<SH
#!/bin/sh
export PYTHONPATH="$LIB\${PYTHONPATH:+:\$PYTHONPATH}"
export HSO_SHARE="$SHARE"
export HSO_DATA_DIR="$PREFIX"
exec python3 -m hso "\$@"
SH
    chmod +x "$LAUNCHER"
    ln -sf "$LAUNCHER" "$LINK"
  else
    say "DRY: write launcher $LAUNCHER and symlink $LINK"
  fi
  # manifest
  path_edited="false"; path_file=""
  if [ "$NOPATH" = 0 ] && ! printf '%s' ":$PATH:" | grep -q ":$BIN_DIR:"; then
    if ask "Add $BIN_DIR to your PATH?"; then
      path_file="$(path_rc)"
      if [ "$DRY" = 0 ]; then
        { printf '\n%s\n' "$MARK_A"; printf 'export PATH="%s:$PATH"\n' "$BIN_DIR"; printf '%s\n' "$MARK_B"; } >> "$path_file"
      fi
      path_edited="true"
      say "added PATH block to $path_file (open a new shell or 'source $path_file')"
    else
      say "not editing PATH. add manually: export PATH=\"$BIN_DIR:\$PATH\""
    fi
  fi
  if [ "$DRY" = 0 ]; then
    python3 - "$MANIFEST" "$PREFIX" "$LINK" "$path_edited" "$path_file" <<'PY'
import json,sys
m,prefix,link,pe,pf=sys.argv[1:6]
json.dump({"version":"0.1.0","prefix":prefix,"link":link,
           "path_edited":pe=="true","path_file":pf},open(m,"w"),indent=2)
PY
  fi
  if [ "$DRY" = 0 ] && [ -n "$MODEL" ]; then
    printf '%s\n' "$MODEL" > "$PREFIX/default-model"
  fi
  # verify
  if [ "$DRY" = 0 ]; then
    say "installed: $("$LINK" --version)"
  else
    say "DRY: would run '$LINK --version'"
  fi
}

path_rc(){
  case "${SHELL:-}" in
    *zsh) echo "$HOME/.zshrc" ;;
    *bash) [ -f "$HOME/.bashrc" ] && echo "$HOME/.bashrc" || echo "$HOME/.profile" ;;
    *) echo "$HOME/.profile" ;;
  esac
}

do_status(){
  if [ ! -f "$MANIFEST" ]; then say "heystackitsover: not installed (no manifest at $MANIFEST)"; return 0; fi
  say "heystackitsover installed:"
  python3 - "$MANIFEST" <<'PY'
import json,sys; m=json.load(open(sys.argv[1]))
for k in ("version","prefix","link","path_edited","path_file"):
    print("  %-12s %s"%(k,m.get(k)))
PY
  [ -e "$LINK" ] && say "  link ok : $LINK" || say "  link MISSING: $LINK"
  printf '%s' ":$PATH:" | grep -q ":$BIN_DIR:" && say "  on PATH : yes" || say "  on PATH : no"
  [ -f "$PINS" ] && say "  pins    : $(cat "$PINS")" || say "  pins    : none"
  command -v opencode >/dev/null 2>&1 && say "  opencode: $(opencode --version 2>/dev/null|head -1)" || say "  opencode: not found"
}

do_uninstall(){
  if [ ! -f "$MANIFEST" ]; then say "nothing to uninstall (no manifest)"; else
    say "Removing heystackitsover per manifest:"
    pf="$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('path_file') or '')" "$MANIFEST")"
    pe="$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('path_edited'))" "$MANIFEST")"
    owned_link="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["link"])' "$MANIFEST")"
    if [ -L "$owned_link" ] && [ "$(readlink "$owned_link")" = "$LAUNCHER" ]; then
      run rm -f -- "$owned_link"
    fi
    if [ "$pe" = "True" ] && [ -n "$pf" ] && [ -f "$pf" ]; then
      if [ "$DRY" = 0 ]; then
        python3 - "$pf" "$MARK_A" "$MARK_B" <<'PY'
import sys
f,a,b=sys.argv[1:4]; lines=open(f).read().splitlines(); out=[]; skip=False
for l in lines:
    if l.strip()==a: skip=True; continue
    if l.strip()==b: skip=False; continue
    if not skip: out.append(l)
open(f,"w").write("\n".join(out)+("\n" if out else ""))
PY
        say "  removed PATH block from $pf"
      else say "DRY: remove PATH block from $pf"; fi
    fi
    refuse_unsafe "$PREFIX"
    refuse_unsafe "$(cd "$PREFIX" && pwd -P)"
    run rm -rf -- "$LIB/hso" "$SHARE/schemas" "$SHARE/agents" "$SHARE/skills"
    run rm -f -- "$LAUNCHER" "$MANIFEST"
    say "  kept audit home, model pins, and other prefix contents"
  fi
  if [ "$PURGE" = 1 ]; then
    say "Scanning workspaces under $WORKSPACES ..."
    found=()
    if [ -d "$WORKSPACES" ]; then
      for d in "$WORKSPACES"/*; do
        [ -f "$d/.hso/state.json" ] && { say "  workspace: $d"; found+=("$d"); }
      done
    fi
    if [ "${#found[@]}" -gt 0 ]; then
      if [ "$YES" = 1 ]; then conf="yes"; else printf 'Type "yes" to delete the workspaces above: '; read -r conf || true; fi
      if [ "$conf" = "yes" ]; then
        for d in "${found[@]}"; do
          [ -f "$d/.hso/state.json" ] && run rm -rf "$d"  # only dirs with a state file
        done
        say "  workspaces purged"
      else say "  kept workspaces"; fi
    else say "  no workspaces found"; fi
  else
    say "audit workspaces kept (use --purge-workspaces to remove them)"
  fi
}

case "$CMD" in
  install) do_install ;;
  status) do_status ;;
  uninstall) do_uninstall ;;
esac
