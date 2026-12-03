#!/bin/bash -
#
# extract_auth.sh
#
# Description:
# This script extract and normalize authentication events in JSON format (useful for further analysis).
#
# Usage: ./extract_auth.sh <output file>
#   <output file> File to save results in
#



# auth_failed from ssh/sshd
AUTH_FAILED_SSH=$(journalctl -u ssh -u sshd --since "5 minutes ago" -o json | grep 'Failed' | jq '{
timestamp: .SYSLOG_TIMESTAMP,
host: ._HOSTNAME,
service: ._COMM,
pid: ._PID,
message: .MESSAGE,
event_type: "auth_failed",
source_ip: (try (.MESSAGE | capture("(?<ip>[0-9]{1,3}(\\.[0-9]{1,3}){3})").ip) catch null),
user: (try (.MESSAGE | capture("for (?:invalid user )?(?<user>\\S+) from").user) catch null)
}')
echo $AUTH_FAILED_SSH

# auth_success from ssh/sshd
AUTH_SUCCESS_SSH=$(journalctl -u ssh -u sshd --since "5 minutes ago" -o json | grep 'Accepted' | jq '{
timestamp: .SYSLOG_TIMESTAMP,
host: ._HOSTNAME,
service: ._COMM,
pid: ._PID,
message: .MESSAGE,
event_type: "auth_success",
source_ip: (try (.MESSAGE | capture("(?<ip>[0-9]{1,3}(\\.[0-9]{1,3}){3})").ip) catch null),
user: (try (.MESSAGE | capture("for ?(?<user>\\S+) from").user) catch null)
}')
echo $AUTH_SUCCESS_SSH



# Uso di sudo
# Sessioni aperte/chiuse
# Nuovi utenti/chiavi
# Fallimenti di servizi
# Connessioni bloccate
