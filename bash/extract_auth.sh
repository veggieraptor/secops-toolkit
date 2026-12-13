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
timestamp: .SYSLOG_TIMESTAMP, # TODO mettere timestamp in formato iso
host: ._HOSTNAME,
service: ._COMM,
pid: ._PID,
message: .MESSAGE,
event_type: "ssh_auth_failed",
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
event_type: "ssh_auth_success",
source_ip: (try (.MESSAGE | capture("(?<ip>[0-9]{1,3}(\\.[0-9]{1,3}){3})").ip) catch null),
user: (try (.MESSAGE | capture("for ?(?<user>\\S+) from").user) catch null)
}')
echo $AUTH_SUCCESS_SSH

# ssh/ssh inizio/fine sessione
#sudo journalctl -u ssh -u sshd -g "pam_unix\(sshd:session\): session (opened|closed)" --since "24 hours ago" -o short-iso --no-pager
AUTH_OPENED_SESSION_SSH=$(journalctl -u ssh -u sshd --since "5 minutes ago" -g "pam_unix\(sshd:session\): session opened" -o json | jq '{
timestamp: .SYSLOG_TIMESTAMP,
host: ._HOSTNAME,
service: ._COMM,
pid: ._PID,
message: .MESSAGE,
event_type: "ssh_opened_session",
source_ip: (try (.MESSAGE | capture("(?<ip>[0-9]{1,3}(\\.[0-9]{1,3}){3})").ip) catch null),
user: (try (.MESSAGE | capture("for ?(?<user>\\S+) from").user) catch null)
}')
echo $AUTH_OPENED_SESSION_SSH


AUTH_CLOSED_SESSION_SSH=$(journalctl -u ssh -u sshd --since "5 minutes ago" -g "pam_unix\(sshd:session\): session closed" -o json | jq '{
timestamp: .SYSLOG_TIMESTAMP,
service: ._COMM,
pid: ._PID,
message: .MESSAGE,
event_type: "ssh_closed_session",
source_ip: (try (.MESSAGE | capture("(?<ip>[0-9]{1,3}(\\.[0-9]{1,3}){3})").ip) catch null),
user: (try (.MESSAGE | capture("for ?(?<user>\\S+) from").user) catch null)
}')
echo $AUTH_CLOSED_SESSION_SSH




journalctl -u ssh -u sshd -u systemd-logind _COMM=sudo _COMM=su --since "1 hour ago" -o json

sudo journalctl _SYSTEMD_UNIT=ssh.service _SYSTEMD_UNIT=sshd.service _SYSTEMD_UNIT=systemd-logind.service   + _COMM=sudo _COMM=su   --since "5 minutes ago" q

sudo journalctl --since "10 days ago" \
  _SYSTEMD_UNIT=ssh.service _SYSTEMD_UNIT=sshd.service _SYSTEMD_UNIT=systemd-logind.service \
  + _COMM=sudo _COMM=su \
  -o json |
jq -c '
  . + {
    event_type:
      if ._COMM == "sudo" then "sudo"
      elif ._COMM == "su" then "su"
      elif ._SYSTEMD_UNIT == "systemd-logind.service" then "logind"
      elif ._SYSTEMD_UNIT == "ssh.service" or ._SYSTEMD_UNIT == "sshd.service" then "ssh"
      else "other"
      end
  }'




# Uso di sudo
# Sessioni aperte/chiuse
# Nuovi utenti/chiavi
# Fallimenti di servizi
# Connessioni bloccate
