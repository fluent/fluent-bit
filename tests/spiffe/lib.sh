# shellcheck shell=bash
#
# Shared setup for tests/spiffe/run.sh: installs SPIRE and spiffefs from their
# deb packages and starts them. Sourcing this installs the "not on your own
# box" guard and the teardown trap; it does no real work until spire_setup is
# called.
#
# The SPIRE part follows the CI setup of https://github.com/spiffe/spiffefs.

LIBPATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${LIBPATH}/.." && cd .. && pwd)"

SPIRE_SERVER_SOCKET=/run/spire/server/sockets/main/private/api.sock
SPIRE_AGENT_SOCKET=/var/run/spire/agent/sockets/main/public/api.sock
SPIFFEFS_UNIT=spiffefs-test
SPIFFEFS_MOUNT=/run/spiffefs

FLB_BIN_DIR=/usr/libexec/flb-spiffe-test
FLB_CONF_DIR=/etc/flb-spiffe-test
FLB_OUT_DIR=/var/tmp/flb-spiffe-test
FLB_OUT_FILE="${FLB_OUT_DIR}/received.log"
FLB_UNITS="flb-receiver flb-sender-a flb-sender-b flb-intruder"

if [ "x${GITHUB_JOB}" != "x" ]; then
  echo "Running in GitHub"
else
  echo "Do not run this script on your own box: it installs packages and"
  echo "system services."
  exit 1
fi

teardown() {
  echo ---------------------------
  if [ "$1" -ne 0 ]; then
    systemctl status spire-server@main || true
    systemctl status spire-controller-manager@main || true
    systemctl status spire-agent@main || true
    sudo spire-server entry show || true

    for unit in ${SPIFFEFS_UNIT} ${FLB_UNITS}; do
      echo "--- ${unit} ---"
      systemctl status "${unit}" || true
      sudo journalctl -u "${unit}" --no-pager -n 200 || true
    done

    ls -la "${SPIFFEFS_MOUNT}/" || true
    echo "--- tail of ${FLB_OUT_FILE} ---"
    sudo tail -n 20 "${FLB_OUT_FILE}" || true
  fi
}

trap 'EC=$? && trap - SIGTERM && teardown $EC' SIGINT SIGTERM EXIT

wait_for_healthcheck() {
  local app="$1"
  local socket="$2"
  local timeout=30
  local count=0
  while [ "$count" -lt "$timeout" ]; do
    rc=0
    sudo "$app" healthcheck -socketPath "$socket" || rc=$?
    if [ "$rc" -eq 0 ]; then
      return 0
    fi
    sleep 1
    ((count++)) || true
  done
  return 1
}

# wait_for <seconds> <description> <command...>: poll until the command
# succeeds, rather than guessing at a duration.
wait_for() {
  local timeout="$1"
  local what="$2"
  shift 2
  local count=0
  while [ "${count}" -lt "${timeout}" ]; do
    if "$@"; then
      return 0
    fi
    sleep 2
    count=$((count + 2))
  done
  echo "timed out after ${timeout}s waiting for: ${what}"
  return 1
}

# spire_setup installs and starts the SPIRE server, the controller manager,
# the agent and spiffefs, and registers the workloads of this test.
spire_setup() {
  # Get the package repo and install the packages. The package repo is
  # published per architecture, so take it from the machine.
  DEB_ARCH="$(dpkg --print-architecture)"
  sudo curl -s -o /etc/apt/sources.list.d/spire-examples.list "https://raw.githubusercontent.com/spiffe/spire-examples/refs/heads/main/examples/debs/${DEB_ARCH}/spire-examples.list"
  sudo apt-get update
  sudo apt-get install -y spire-common spire-agent spire-server spire-controller-manager spiffefs

  # The packaged agent config authorizes spire-ha-agent as a delegate; it is
  # spiffefs here.
  sudo sed -i 's/spire-ha-agent/spiffefs/' /etc/spire/agent/default.conf

  # Enable the agent's Broker API endpoint and allowlist spiffefs on it. The
  # block goes inside the agent block, so insert it before that block's
  # closing brace: the first line in the file that is a bare "}".
  # ${SPIFFE_TRUST_DOMAIN} is left unexpanded on purpose: the agent runs with
  # -expandEnv and fills it in itself.
  sudo awk '
    !inserted && /^}$/ {
      print "    experimental {"
      print "        broker {"
      print "            socket_path = \"/run/spire/agent/sockets/main/broker/broker.sock\""
      print "            brokers = ["
      print "                {"
      print "                    id = \"spiffe://${SPIFFE_TRUST_DOMAIN}/spiffefs\""
      print "                    allowed_reference_types = ["
      print "                        {"
      print "                            type_url = \"type.googleapis.com/spiffe.broker.WorkloadPIDReference\""
      print "                        },"
      print "                    ]"
      print "                },"
      print "            ]"
      print "        }"
      print "    }"
      inserted = 1
    }
    { print }
  ' /etc/spire/agent/default.conf > /tmp/agent-default.conf
  sudo cp /tmp/agent-default.conf /etc/spire/agent/default.conf
  cat /etc/spire/agent/default.conf

  # Start the server and register the workloads with manifests
  sudo systemctl start spire-server@main spire-controller-manager@main
  sudo mkdir -p /etc/spire/server/main/manifests/
  sudo cp "${LIBPATH}/manifests"/* /etc/spire/server/main/manifests/
  wait_for_healthcheck spire-server "${SPIRE_SERVER_SOCKET}"

  # A join token is enough for a test. Use a real node attestor elsewhere.
  JOIN_TOKEN=$(sudo spire-server token generate -spiffeID spiffe://example.org/agent/node1 | awk '{print "\""$2"\""}')
  export JOIN_TOKEN
  sudo /bin/bash -c "echo JOIN_TOKEN=${JOIN_TOKEN} > /etc/spire/agent/main.env"

  # SPIRE creates the broker socket but not the directory it lives in
  sudo mkdir -p /run/spire/agent/sockets/main/broker
  sudo systemctl start spire-agent@main
  wait_for_healthcheck spire-agent "${SPIRE_AGENT_SOCKET}"

  wait_for 60 "the workload entries to be registered" entries_registered
  sudo spire-server entry show
}

entries_registered() {
  local id
  for id in spiffefs fluent-bit/receiver fluent-bit/sender/a fluent-bit/sender/b fluent-bit/sender-evil; do
    sudo spire-server entry show -spiffeID "spiffe://example.org/${id}" 2>/dev/null \
      | grep -q "spiffe://example.org/${id}\$" || return 1
  done
}

# The package ships the binary only. Run it as its own unit, so the unit name
# is what SPIRE attests it by.
start_spiffefs() {
  sudo mkdir -p "${SPIFFEFS_MOUNT}"
  sudo systemd-run --unit="${SPIFFEFS_UNIT}" --collect \
    "$(command -v spiffefs)" -umount "${SPIFFEFS_MOUNT}"

  # This shell has no identity of its own, so all it can see is hints.json
  wait_for 120 "spiffefs to serve ${SPIFFEFS_MOUNT}" spiffefs_ready
}

spiffefs_ready() {
  mountpoint -q "${SPIFFEFS_MOUNT}" && [ -e "${SPIFFEFS_MOUNT}/hints.json" ]
}

# Install the Fluent Bit under test with one systemd unit per workload
install_fluent_bit() {
  sudo mkdir -p "${FLB_BIN_DIR}" "${FLB_CONF_DIR}" "${FLB_OUT_DIR}"
  sudo install -m 0755 "${REPO_ROOT}/build/bin/fluent-bit" "${FLB_BIN_DIR}/fluent-bit"
  sudo cp "${LIBPATH}/conf"/*.yaml "${FLB_CONF_DIR}/"

  sudo cp "${LIBPATH}/systemd/flb-receiver.service" /etc/systemd/system/
  sed 's/@NAME@/a/' "${LIBPATH}/systemd/flb-sender.service.in" | sudo tee /etc/systemd/system/flb-sender-a.service > /dev/null
  sed 's/@NAME@/b/' "${LIBPATH}/systemd/flb-sender.service.in" | sudo tee /etc/systemd/system/flb-sender-b.service > /dev/null
  sed 's/@NAME@/intruder/' "${LIBPATH}/systemd/flb-sender.service.in" | sudo tee /etc/systemd/system/flb-intruder.service > /dev/null
  sudo systemctl daemon-reload
}

# received <sender>: number of records of a sender which reached the receiver
received() {
  local count
  # No output at all while the receiver has not created the file yet
  count="$(sudo grep -c "\"sender\":\"$1\"" "${FLB_OUT_FILE}" 2>/dev/null)" || true
  echo "${count:-0}"
}

has_received() {
  [ "$(received "$1")" -gt 0 ]
}

# logged <unit> <text>: the unit has logged the text
logged() {
  sudo journalctl -u "$1" --no-pager | grep -q -F -- "$2"
}

# invocation <unit>: ID of the current run of the unit, it changes on a restart
invocation() {
  systemctl show -p InvocationID --value "$1"
}

# logged_by <invocation> <text>: that run of a unit has logged the text
logged_by() {
  sudo journalctl "_SYSTEMD_INVOCATION_ID=$1" --no-pager | grep -q -F -- "$2"
}
