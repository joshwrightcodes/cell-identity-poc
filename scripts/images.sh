#!/usr/bin/env bash
# Build and push in-cluster images with ko, then record the reference that ko printed for each
# image in build/images.env, one IMAGE_<NAME>=<repo>@sha256:<digest> line each. Renders pin these
# references and never resolve a tag, so a tag that another client pushes cannot change a render.
# With no argument, the script builds every image. With image names, it builds and pushes only those
# images and replaces only their lines, so each other image keeps its digest, and the checks of the
# deployed images stay green. It keeps the `# commit` line too, unless the names cover every image.
# It replaces the file only when an image line changes, so the time of the file moves only with a digest.
# A run of every image that succeeds touches build/images.stamp, which ko_image compares with the Go sources. A run of some images does not.
# POC_IMAGES_OVERLAY is the absolute path of a go build -overlay JSON file. A run of every image appends ` -overlay=<path>` to the GOFLAGS that
# mise sets, and writes the line `# overlay <SHA-256 of the file>` into build/images.env. A run with no variable writes no such line, and a
# run of some images keeps the line of the file. The variable is refused with image names, with a relative path, with a path to no file, and
# while GOFLAGS carries an overlay already.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out_file="$root/build/images.env"
stamp_file="$root/build/images.stamp"
full=1
: "${KO_DOCKER_REPO:?}"
all=(netprobe cluster-jwt-server cluster-jwt-agent celld attestprobe cell-proxy viewkeys relay mgmtd envd cell-controller cellgw kms-plugin)

die() { printf 'error: images: %s\n' "$*" >&2; exit 1; }

overlay="${POC_IMAGES_OVERLAY:-}"
overlay_sha=""
if [[ -n "$overlay" ]]; then
  (($# == 0)) || die "POC_IMAGES_OVERLAY builds every image, so it takes no image names. Run: POC_IMAGES_OVERLAY=$overlay mise run images"
  [[ "$overlay" == /* ]] || die "POC_IMAGES_OVERLAY must be an absolute path, and it is '$overlay'"
  [[ "$overlay" != *[[:space:]]* ]] || die "POC_IMAGES_OVERLAY holds a space, and GOFLAGS splits at spaces, so the path is '$overlay'. Use a path with no space"
  [[ -f "$overlay" ]] || die "POC_IMAGES_OVERLAY names no file: $overlay"
  [[ "${GOFLAGS:-}" != *-overlay* ]] || die "GOFLAGS carries an overlay already. Set POC_IMAGES_OVERLAY and leave GOFLAGS as mise sets it"
  overlay_sha="$(shasum -a 256 "$overlay" | cut -d' ' -f1)" || die "could not read $overlay"
  export GOFLAGS="${GOFLAGS:+$GOFLAGS }-overlay=$overlay"
fi

images=("$@")
if ((${#images[@]} == 0)); then
  images=("${all[@]}")
  named=0
else
  named=1
  for name in "${images[@]}"; do
    [[ " ${all[*]} " == *" $name "* ]] || die "unknown image '$name'. Known: ${all[*]}"
  done
  [[ -f "$out_file" ]] || die "no $out_file to update. Run mise run images with no argument first"
fi

cd "$root"
paths=()
for name in "${images[@]}"; do paths+=("./cmd/$name"); done
# ko prints one reference for each image on standard output, and its progress on standard error.
refs="$(ko build --base-import-paths --tags latest "${paths[@]}")" || die "ko build failed"

mkdir -p "$root/build"
tmp="$(mktemp "$root/build/.images.env.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
# The binaries carry no VCS stamp, so the commit is a note for people. Readers skip comment lines.
commit="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
git -C "$root" diff --quiet HEAD -- 2>/dev/null || commit+=" with local changes"
# A build of some images keeps the commit line of the file, because the other digests come from that commit.
old_commit=""
if ((named)); then
  old_commit="$(grep -m1 '^# commit ' "$out_file" || true)"
  all_named=1
  for name in "${all[@]}"; do [[ " ${images[*]} " == *" $name "* ]] || all_named=0; done
  ((all_named)) && old_commit=""
  ((all_named)) || full=0
fi
if [[ -n "$old_commit" ]]; then printf '%s\n' "$old_commit" >"$tmp"; else printf '# commit %s\n' "$commit" >"$tmp"; fi
# A build of some images keeps the overlay line of the file, because the other digests come from that build.
new_overlay=""
if [[ -n "$overlay_sha" ]]; then new_overlay="# overlay $overlay_sha"; elif [[ -n "$old_commit" ]]; then new_overlay="$(grep -m1 '^# overlay ' "$out_file" || true)"; fi
if [[ -n "$new_overlay" ]]; then printf '%s\n' "$new_overlay" >>"$tmp"; fi
# line_for <name> prints the new IMAGE_<NAME>=<reference> line.
line_for() {
  local ref var
  ref="$(grep -E "^${KO_DOCKER_REPO}/${1}@sha256:[0-9a-f]{64}$" <<<"$refs" || true)"
  [[ -n "$ref" && "$(wc -l <<<"$ref")" -eq 1 ]] || die "ko printed no single reference for $1: $refs"
  var="IMAGE_$(tr 'a-z-' 'A-Z_' <<<"$1")"
  printf '%s=%s\n' "$var" "$ref"
}
if ((named)); then
  # Keep the old lines in their order. An image that the old file lacks goes at the end.
  seen=" "
  while IFS= read -r line; do
    case "$line" in
      "#"* | "") continue ;;
    esac
    replaced=0
    for name in "${images[@]}"; do
      if [[ "${line%%=*}" == "IMAGE_$(tr 'a-z-' 'A-Z_' <<<"$name")" ]]; then
        line_for "$name" >>"$tmp"
        seen+="$name "
        replaced=1
      fi
    done
    ((replaced)) || printf '%s\n' "$line" >>"$tmp"
  done <"$out_file"
  for name in "${images[@]}"; do
    [[ "$seen" == *" $name "* ]] || line_for "$name" >>"$tmp"
  done
else
  for name in "${images[@]}"; do line_for "$name" >>"$tmp"; done
fi
# The render pins these lines, and bundle.sh publish refuses a build that is older than build/images.env. So the file keeps its time when no digest changed.
# Only the image lines count: the note of the commit changes with every commit, and the old file keeps its note.
if [[ -f "$out_file" ]] && [[ "$(grep -v '^#' "$out_file" | sed '/^$/d')" == "$(grep -v '^#' "$tmp" | sed '/^$/d')" ]] \
  && [[ "$(grep -m1 '^# overlay ' "$out_file" || true)" == "$new_overlay" ]]; then
  rm -f "$tmp"
  trap - EXIT
  ((!full)) || touch "$stamp_file"
  printf '==> %s is unchanged: no image digest changed\n' "$out_file" >&2
  exit 0
fi
mv "$tmp" "$out_file"
((!full)) || touch "$stamp_file"
trap - EXIT
printf '==> wrote %s\n' "$out_file" >&2
cat "$out_file" >&2
