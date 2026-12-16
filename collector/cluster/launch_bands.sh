#!/bin/bash
# Launch a resolver job on the cluster for every band input file in cluster/in-bands/.
# Each file cluster/in-bands/<eco>-<band>.txt becomes:
#   configmap inputs-<eco>-<band>  (holding one file named <eco>.txt, which resolve.py reads)
#   job       resolve-<eco>-<band> (output to PVC subPath run-<eco>-<band>)
# Usage (run from repo root):  bash cluster/launch_bands.sh [eco-band ...]
#   no args -> every file in cluster/in-bands/ ;  args -> only those (e.g. cargo-deep go-mid)
set -e
HOST=${DEPSTUDY_HOST:?set DEPSTUDY_HOST to the ssh name of the control node}
K="sudo -n k3s kubectl -n depstudy"
image_for(){ case "$1" in
  pypi) echo "python:3.12-slim|sh -c 'pip install -q --root-user-action=ignore uv && python3 /code/resolve.py pypi 24'";;
  npm)  echo "node:22|python3 /code/resolve.py npm 24";;
  cargo) echo "rust:1|python3 /code/resolve.py cargo 16";;
  rubygems) echo "ruby:3.3|python3 /code/resolve.py rubygems 6";;   # 6 workers: bundler is memory-hungry
  go) echo "golang:1|python3 /code/resolve.py go 40";;
esac; }

for f in "${@:-$(cd cluster/in-bands && ls *.txt)}"; do
  f="${f%.txt}"; eco="${f%-*}"; band="${f##*-}"
  src="cluster/in-bands/${eco}-${band}.txt"
  [ -f "$src" ] || { echo "skip $f (no file)"; continue; }
  cm="inputs-${eco}-${band}"; job="resolve-${eco}-${band}"; sub="run-${eco}-${band}"
  spec="$(image_for "$eco")"; img="${spec%%|*}"; cmd="${spec#*|}"
  # configmap: copy the band file to a temp named <eco>.txt so resolve.py finds /in/<eco>.txt
  tmp="$(mktemp -d)"; cp "$src" "$tmp/${eco}.txt"
  ssh -o ConnectTimeout=30 $HOST "$K delete configmap $cm --ignore-not-found" >/dev/null 2>&1 || true
  scp -q "$tmp/${eco}.txt" "$HOST:/tmp/${eco}.txt"
  ssh -o ConnectTimeout=30 $HOST "$K create configmap $cm --from-file=/tmp/${eco}.txt" >/dev/null
  rm -rf "$tmp"
  cat > "/tmp/${job}.yaml" <<YAML
apiVersion: batch/v1
kind: Job
metadata: {name: ${job}, namespace: depstudy}
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 604800
  template:
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      nodeSelector: {kubernetes.io/hostname: node4}
      containers:
        - name: run
          image: ${img}
          command: [sh, -c, "${cmd}"]
          env: [{name: HOME, value: /tmp}]
          resources: {requests: {cpu: "2", memory: 2Gi}, limits: {cpu: "10", memory: $([ "$eco" = rubygems ] && echo 36Gi || echo 14Gi)}}
          volumeMounts:
            - {name: code, mountPath: /code}
            - {name: in, mountPath: /in}
            - {name: out, mountPath: /out, subPath: ${sub}}
      volumes:
        - {name: code, configMap: {name: code}}
        - {name: in, configMap: {name: ${cm}}}
        - {name: out, persistentVolumeClaim: {claimName: out}}
YAML
  scp -q "/tmp/${job}.yaml" "$HOST:/tmp/${job}.yaml"
  ssh -o ConnectTimeout=30 $HOST "$K delete job $job --ignore-not-found >/dev/null 2>&1; $K apply -f /tmp/${job}.yaml"
  echo "launched $job ($(wc -l < "$src") pkgs, $img)"
done
