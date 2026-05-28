#!/usr/bin/env bash
set -ue

REPO_ROOT=$( cd "$(dirname "$0")/.." && pwd )
SKILLS_DEST="$REPO_ROOT/.claude/skills"

# Relative path from $SKILLS_DEST back to the repo root, so the symlinks are
# portable across machines (they don't bake in an absolute checkout path).
REL_TO_ROOT="../.."

mkdir -p "$SKILLS_DEST"
cd "$SKILLS_DEST"

link_skill () {
  local SKILL_DIR="$1"   # path under vendor/, e.g. mattpocock-skills/skills/...
  local DEST_NAME="$2"

  local SRC="$REL_TO_ROOT/vendor/$SKILL_DIR"

  # assert: source resolves to a directory
  if [ ! -d "$SRC" ]; then
    echo "skip $DEST_NAME: source 'vendor/$SKILL_DIR' is not a directory"
    return
  fi

  # already the symlink we want -> nothing to do
  if [ -L "$DEST_NAME" ]; then
    if [ "$( readlink "$DEST_NAME" )" = "$SRC" ]; then
      echo "ok   $DEST_NAME: already linked"
    else
      echo "skip $DEST_NAME: symlink exists but points to '$( readlink "$DEST_NAME" )'"
    fi
    return
  fi

  # a non-symlink already occupies the destination -> don't clobber it
  if [ -e "$DEST_NAME" ]; then
    echo "skip $DEST_NAME: '$DEST_NAME' already exists and is not a symlink"
    return
  fi

  ln -s "$SRC" "$DEST_NAME"
  echo "link $DEST_NAME -> $SRC"
}

link_skill mattp-skills/skills/engineering/grill-with-docs mattp-grill-with-docs
link_skill mattp-skills/skills/productivity/grill-me mattp-grill-me
link_skill mattp-skills/skills/productivity/write-a-skill mattp-write-a-skill
