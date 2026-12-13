# Shared by the scripts in chainsaw-test.yaml, which run from this directory.
zuid() { kubectl get serviceaccounts.iam.miloapis.com "$1" -o jsonpath='{.metadata.uid}'; }
zstate() {
  curl -s -L --insecure -H 'Host: zitadel.zitadel-system.svc.cluster.local' -H 'Accept: application/json' \
    -H "Authorization: Bearer $ZITADEL_TOKEN" "$ZITADEL_DOMAIN/v2/users/$(zuid "$1")" | jq -r '.user.state // empty'
}
# wait_for STATE NAME...: every Zitadel user reaches STATE within 30s.
wait_for() {
  want=$1; shift
  for name in "$@"; do
    got=""
    for i in $(seq 1 15); do
      got=$(zstate "$name")
      [ "$got" = "$want" ] && break
      sleep 2
    done
    [ "$got" = "$want" ] || { echo "ERROR: $name should be $want in Zitadel, got '$got'"; exit 1; }
    echo "$name is $want in Zitadel"
  done
}
# holds SECONDS STATE NAME...: every Zitadel user stays in STATE for SECONDS.
holds() {
  secs=$1; want=$2; shift 2
  for i in $(seq 1 $((secs / 2))); do
    for name in "$@"; do
      got=$(zstate "$name")
      [ "$got" = "$want" ] || { echo "ERROR: $name left $want in Zitadel, got '$got'"; exit 1; }
    done
    sleep 2
  done
  echo "$* stayed $want in Zitadel"
}
# zitadel_set ACTION NAME: deactivate or reactivate the machine user directly
# in Zitadel, behind the controller's back.
zitadel_set() {
  curl -sf -L --insecure -X POST -H 'Host: zitadel.zitadel-system.svc.cluster.local' \
    -H 'Content-Type: application/json' -H "Authorization: Bearer $ZITADEL_TOKEN" \
    "$ZITADEL_DOMAIN/v2/users/$(zuid "$2")/$1" -d '{}' > /dev/null \
    || { echo "ERROR: could not $1 $2 in Zitadel"; exit 1; }
  echo "$2: $1d directly in Zitadel"
}
# nudge NAME: change an annotation so the controller reconciles the account.
nudge() {
  kubectl annotate serviceaccounts.iam.miloapis.com "$1" --overwrite \
    "e2e.miloapis.com/nudge=$(date +%s)-$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')" > /dev/null
}
# suspend NAME: add the Suspended condition Milo sets on a suspended project's
# ServiceAccounts, keeping the other conditions.
suspend() {
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  conds=$(kubectl get serviceaccounts.iam.miloapis.com "$1" -o json | jq -c --arg now "$now" '
    [(.status.conditions // [])[] | select(.type != "Suspended")] + [{
      type: "Suspended", status: "True", reason: "ProjectSuspended",
      message: "Project \"single\" is suspended (e2e).", lastTransitionTime: $now
    }]')
  kubectl patch serviceaccounts.iam.miloapis.com "$1" --subresource=status --type=merge \
    -p "{\"status\":{\"conditions\":$conds}}"
}
# lift NAME: remove the Suspended condition, as Milo does when the project's
# suspension lifts.
lift() {
  conds=$(kubectl get serviceaccounts.iam.miloapis.com "$1" -o json | jq -c '
    [(.status.conditions // [])[] | select(.type != "Suspended")]')
  kubectl patch serviceaccounts.iam.miloapis.com "$1" --subresource=status --type=merge \
    -p "{\"status\":{\"conditions\":$conds}}"
}
