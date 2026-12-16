#!/bin/sh
# Run the resolver jobs on the cluster. Results land in /out/run-<N>/ on the volume,
# so an earlier run is not overwritten.
# Usage:  cluster/run.sh 10000        (uses data/sample-10000.json)
# Needs:  ssh access to the control node ($DEPSTUDY_HOST) with kubectl through sudo.
set -e
N=$1
HOST=${DEPSTUDY_HOST:?set DEPSTUDY_HOST to the ssh name of the control node}
K="sudo -n k3s kubectl -n depstudy"
cd "$(dirname "$0")/.."

mkdir -p cluster/in
python3 - "$N" <<'PY'
import json, sys
sample = json.load(open(f"data/sample-{sys.argv[1]}.json"))
for eco, d in sample["ecosystems"].items():
    with open(f"cluster/in/{eco}.txt", "w") as f:
        f.writelines(f"{name} -\n" for name in d["packages"])
PY

ssh $HOST 'mkdir -p ~/depstudy/in'
sed "s/run-SAMPLE/run-$N/" cluster/jobs.yaml > cluster/in/jobs.yaml
scp -q cluster/resolve.py cluster/in/jobs.yaml cluster/reader.yaml $HOST:depstudy/
scp -q cluster/in/*.txt $HOST:depstudy/in/
ssh $HOST "cd ~/depstudy && sudo -n k3s kubectl apply -f jobs.yaml --dry-run=client >/dev/null \
  && sudo -n k3s kubectl create namespace depstudy --dry-run=client -o yaml | sudo -n k3s kubectl apply -f - \
  && $K delete job resolve-pypi resolve-npm resolve-cargo --ignore-not-found \
  && $K create configmap code --from-file=resolve.py --dry-run=client -o yaml | $K apply -f - \
  && $K delete configmap inputs --ignore-not-found \
  && $K create configmap inputs --from-file=in/ \
  && $K apply -f reader.yaml && $K wait --for=condition=Ready pod/reader --timeout=180s \
  && $K exec reader -- rm -rf /out/run-$N \
  && $K apply -f jobs.yaml"
echo "started. watch with:  ssh $HOST '$K get jobs'"
