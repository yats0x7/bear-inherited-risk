#!/bin/sh
# Start GUAC in the depstudy namespace and check that GraphQL answers.
set -e
HOST=${DEPSTUDY_HOST:?set DEPSTUDY_HOST to the ssh name of the control node}
K="sudo -n k3s kubectl -n depstudy"
cd "$(dirname "$0")"
scp -q guac.yaml $HOST:depstudy/
ssh $HOST "$K apply -f ~/depstudy/guac.yaml && $K rollout status deploy/graphql --timeout=300s && $K get pods --no-headers"
