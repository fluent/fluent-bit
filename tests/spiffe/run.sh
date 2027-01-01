#!/usr/bin/env bash
#
# End-to-end test of the tls.spiffe.* options against SPIRE and spiffefs. See
# README.md in this directory.

set -xe

# shellcheck source=tests/spiffe/lib.sh
source "$(dirname "$(readlink -f "$0")")/lib.sh"

spire_setup
start_spiffefs
install_fluent_bit

sudo systemctl start flb-receiver
wait_for 60 "the receiver to listen" logged flb-receiver "listening on 127.0.0.1:24224"
sudo systemctl start flb-sender-a flb-sender-b flb-intruder

echo "=== senders below the allowed SPIFFE ID prefix are accepted ==="
wait_for 90 "records of sender a" has_received a
wait_for 90 "records of sender b" has_received b

echo "=== a sender outside the allowed SPIFFE ID prefix is rejected ==="
wait_for 90 "the receiver to reject the intruder" logged flb-receiver \
  "peer 'spiffe://example.org/fluent-bit/sender-evil' is not in the list of allowed SPIFFE IDs"
[ "$(received intruder)" -eq 0 ]

echo "=== rotated credentials are reloaded from the mount ==="
# The rotation has to be picked up by the processes which are running now: a
# unit which restarts would get the new credentials as well.
declare -A started
for unit in ${FLB_UNITS}; do
  started[${unit}]="$(invocation "${unit}")"
  [ -n "${started[${unit}]}" ]
done

wait_for 300 "the receiver to reload its credentials" logged_by "${started[flb-receiver]}" \
  "spiffe: reloaded credentials from '${SPIFFEFS_MOUNT}'"
wait_for 300 "sender a to reload its credentials" logged_by "${started[flb-sender-a]}" \
  "spiffe: reloaded credentials from '${SPIFFEFS_MOUNT}'"

more_received() {
  [ "$(received "$1")" -gt "$2" ]
}

# Both sides now use credentials which did not exist when they started
count_a="$(received a)"
count_b="$(received b)"
wait_for 60 "records of sender a after the rotation" more_received a "${count_a}"
wait_for 60 "records of sender b after the rotation" more_received b "${count_b}"

[ "$(received intruder)" -eq 0 ]

for unit in ${FLB_UNITS}; do
  systemctl is-active "${unit}"
  [ "$(invocation "${unit}")" = "${started[${unit}]}" ]
done

echo "SPIFFE TLS end-to-end test passed"
