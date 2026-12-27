#!/bin/sh
set -eu
name=$1
lab=/lab
mkdir -p $lab/ssh /run/sshd /root/.ssh
chmod 700 $lab/ssh /root/.ssh

if command -v apk > /dev/null; then
  apk add --quiet openssh > /dev/null
  syslogd -O /var/log/messages
  logs=/var/log/messages
elif command -v apt-get > /dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq openssh-server openssh-client rsyslog > /dev/null 2>&1
  printf '%s\n' 'module(load="imuxsock")' '*.* /var/log/new.log;RSYSLOG_FileFormat' \
    '*.* /var/log/old.log;RSYSLOG_TraditionalFileFormat' > /etc/rsyslog.conf
  rsyslogd
  logs="/var/log/new.log /var/log/old.log"
else
  dnf install -y -q openssh-server openssh-clients rsyslog > /dev/null 2>&1
  printf '%s\n' 'module(load="imuxsock")' '*.* /var/log/secure;RSYSLOG_TraditionalFileFormat' \
    > /etc/rsyslog.conf
  rsyslogd
  logs=/var/log/secure
fi

cd $lab/ssh
make_key() {
  key=$1
  shift
  if ! ssh-keygen -q -N "" -C "made up" -f "$key" "$@" 2> /dev/null; then
    rm -f "$key" "$key.pub"
  fi
}
for use in used idle; do
  make_key $use-ed25519 -t ed25519
  make_key $use-rsa -t rsa -b 2048
  make_key $use-ecdsa -t ecdsa -b 384 -m PEM
  make_key $use-dsa -t dsa -m PEM
  make_key $use-mldsa -t mldsa44-ed25519
  make_key $use-certified -t ed25519
done
make_key ../authority -t ed25519
: > /root/.ssh/authorized_keys
for public in *.pub; do
  case $public in
    *certified*) ssh-keygen -q -s ../authority -I "me, from here" -n root "$public" ;;
    *) printf 'command="echo a, b",no-pty %s\n' "$(cat "$public")" >> /root/.ssh/authorized_keys ;;
  esac
done
printf 'cert-authority %s\n' "$(cat ../authority.pub)" >> /root/.ssh/authorized_keys
cp /root/.ssh/authorized_keys $lab/root@$name.keys

passwd -d root > /dev/null 2>&1 || true
make_key $lab/host -t ed25519
cat > $lab/sshd_config << END
Port 2222
ListenAddress 127.0.0.1
HostKey $lab/host
PermitRootLogin yes
PasswordAuthentication no
END
"$(command -v sshd || echo /usr/sbin/sshd)" -f $lab/sshd_config
sleep 1
for key in used-*; do
  case $key in *.pub) continue ;; esac
  if ssh -F none -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -i "$key" -p 2222 root@127.0.0.1 true > /dev/null 2>&1; then
    echo "$key" >> $lab/logins
  fi
done
sleep 2
for log in $logs; do
  cp "$log" "$lab/$(basename "$log").log"
done
for key in *; do
  case $key in *.pub) continue ;; esac
  echo "$key $(ssh-keygen -l -f "$key" | cut -d ' ' -f 1,2)" >> $lab/truth
done
ssh -V 2>&1 | cut -d , -f 1 > $lab/version
