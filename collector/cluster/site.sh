#!/bin/sh
# Copy the explorer page to the cluster and (re)start the web server.
# Run from the repository root after `python3 site/build.py 10000 pypi npm`.
set -e
HOST=${DEPSTUDY_HOST:?set DEPSTUDY_HOST to the ssh name of the control node}
K="sudo -n k3s kubectl -n depstudy"

python3 site/split.py                  # site/out/index.json + site/out/eco-<name>.json.gz
ssh $HOST 'mkdir -p ~/depstudy/site/out'
scp -q site/index.html $HOST:~/depstudy/site/
scp -q site/out/* $HOST:~/depstudy/site/out/
scp -q cluster/site.yaml $HOST:~/depstudy/
ssh $HOST "$K exec reader -- mkdir -p /out/site/out &&
  $K cp ~/depstudy/site/index.html reader:/out/site/index.html &&
  for f in ~/depstudy/site/out/*; do $K cp \"\$f\" reader:/out/site/out/\$(basename \"\$f\"); done &&
  $K apply -f ~/depstudy/site.yaml &&
  $K rollout status deploy/site --timeout=120s"
