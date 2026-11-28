#!/usr/bin/env bash
# Deploys one overlay with images pinned by digest and waits for the rollout; rolls back if it fails.
# Used by .github/workflows/deploy.yml:
#   deploy.sh <staging|production> <eks-cluster-name> <api-image@sha256:...> <web-image@sha256:...>
# Needs AWS credentials (the workflow's OIDC role), aws, kubectl and python3.
set -euo pipefail

overlay="$1"; cluster="$2"; api_image="$3"; web_image="$4"
case "$overlay" in
  staging) namespace=cybersoc-staging ;;
  production) namespace=cybersoc ;;
  *) echo "unknown overlay: $overlay" >&2; exit 2 ;;
esac
for image in "$api_image" "$web_image"; do
  [[ "$image" == *@sha256:* ]] || { echo "images must be pinned by digest: $image" >&2; exit 2; }
done

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
cp -r "$here/." "$work/k8s"
cd "$work/k8s/overlays/$overlay"

# Pin the overlay's images to the digests just built (replaces the newName/newTag placeholders).
python3 - kustomization.yaml "$api_image" "$web_image" <<'PY'
import re, sys
path, api, web = sys.argv[1:]
text = open(path).read()
for name, ref in (("cybersoc-api", api), ("cybersoc-web", web)):
    repo, digest = ref.split("@", 1)
    pattern = r"(- name: " + name + r"\n)\s+newName: [^\n]+\n\s+newTag: [^\n]+\n"
    text, n = re.subn(pattern, lambda m: m.group(1) + "    newName: " + repo + "\n    digest: " + digest + "\n", text)
    if n != 1:
        sys.exit("could not pin " + name)
open(path, "w").write(text)
PY

aws eks update-kubeconfig --name "$cluster" --kubeconfig "$work/kubeconfig" >/dev/null
export KUBECONFIG="$work/kubeconfig"

kubectl apply --server-side -k .
for d in cybersoc-api cybersoc-web; do
  if ! kubectl -n "$namespace" rollout status "deployment/$d" --timeout=10m; then
    echo "Rollout of $d failed: rolling back" >&2
    kubectl -n "$namespace" rollout undo "deployment/$d"
    exit 1
  fi
done
echo "Deployed $overlay: $api_image $web_image"
