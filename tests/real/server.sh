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
  apt-get install -y -qq openssh-server openssh-client rsyslog netbase > /dev/null 2>&1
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
if [ -z "$("$(command -v sshd || echo /usr/sbin/sshd)" -t -f $lab/sshd_config -o UsePAM=yes 2>&1)" ]; then
  echo 'UsePAM yes' >> $lab/sshd_config
  touch $lab/pam
fi
"$(command -v sshd || echo /usr/sbin/sshd)" -f $lab/sshd_config
sleep 1
for key in used-*; do
  case $key in *.pub) continue ;; esac
  if ssh -F none -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -i "$key" -p 2222 root@127.0.0.1 true > /dev/null 2>&1; then
    echo "$key" >> $lab/logins
  fi
done

make_key second-factor -t ed25519
make_key quiet -t ed25519
cat second-factor.pub quiet.pub >> /root/.ssh/authorized_keys
cp /root/.ssh/authorized_keys "$lab/root@$name.keys"
echo root:made-up | chpasswd
sed 's/^Port .*/Port 2223/; s/^PasswordAuthentication .*/PasswordAuthentication yes/' \
  $lab/sshd_config > $lab/second_config
echo 'AuthenticationMethods publickey,password' >> $lab/second_config
"$(command -v sshd || echo /usr/sbin/sshd)" -f $lab/second_config
printf '#!/bin/sh\necho made-up\n' > $lab/answer
chmod 700 $lab/answer
sleep 1
DISPLAY=none SSH_ASKPASS=$lab/answer setsid ssh -F none -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=1 \
  -i second-factor -p 2223 root@127.0.0.1 true < /dev/null > /dev/null 2>&1 || echo failed > $lab/second
{ sed 's/^Port .*/Port 2225/' $lab/sshd_config; echo 'LogLevel ERROR'; } > $lab/quiet_config
"$(command -v sshd || echo /usr/sbin/sshd)" -f $lab/quiet_config
sleep 1
ssh -F none -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -i quiet -p 2225 root@127.0.0.1 true > /dev/null 2>&1 \
  || echo failed > $lab/silent
sleep 2
for log in $logs; do
  cp "$log" "$lab/$(basename "$log").log"
done
for key in *; do
  case $key in *.pub) continue ;; esac
  echo "$key $(ssh-keygen -l -f "$key" | cut -d ' ' -f 1,2)" >> $lab/truth
done

mkdir -m 700 $lab/cases
cd $lab/cases
make_key signer -t ed25519
mv signer signer.pub ..
list() {
  printf '%s\n' "$1" >> $lab/cases.keys
}
key() {
  make_key "$1" -t "${2:-ed25519}"
  public=$(cat "$1.pub")
}
list "cert-authority $(cat ../signer.pub)"
key plain; list "$public"
key expired; list "expiry-time=\"20200101\" $public"
key later; list "expiry-time=\"20900101\" $public"
key wrong-end; list "expiry-time=\"ZZZZZZZZ\" $public"
key unknown-option; list "no-ptty $public"
key two-commands; list "command=\"true\",command=\"true\" $public"
key no-quotes; list "command=true $public"
key names-only; list "principals=\"root\" $public"
key odd-commas; list "restrict,,Pty, $public"
key back; list "restrict,pty,port-forwarding $public"
key environment; list "environment=\"A\" $public"
key permit; list "permitopen=\"host\" $public"
key service; list "permitopen=\"localhost:http\",permitopen=\"db:5432\" $public"
key service-ssh; list "permitopen=\"localhost:ssh\" $public"
key slash; list "permitopen=\"localhost/22\",permitopen=\"[::1]/22\" $public"
key no-host; list "permitopen=\":22\" $public"
key odd-number; list "permitopen=\"localhost: +022\" $public"
key no-brackets; list "permitopen=\"::1:22\" $public"
key high-port; list "permitopen=\"localhost:65536\" $public"
key any-port; list "permitopen=\"localhost:*\" $public"
key made-up-service; list "permitopen=\"localhost:made-up\" $public"
key listen; list "permitlisten=\"8080\",permitlisten=\"localhost:http\" $public"
key listen-slash; list "permitlisten=\"localhost/8080\" $public"
key listen-zero; list "permitlisten=\"0\" $public"
key tunnel-any; list "tunnel=\"ANY\" $public"
key tunnel-number; list "tunnel=\" +7\" $public"
key tunnel-pair; list "tunnel=\"0:1\" $public"
key tunnel-high; list "tunnel=\"2147483646\" $public"
key february; list "expiry-time=\"20900231\" $public"
key last-second; list "expiry-time=\"20900101235960\" $public"
key far; list "expiry-time=\"99991231\" $public"
key short-time; list "expiry-time=\"2090010112\" $public"
key empty-command; list "command=\"\",environment=\"A_1=\" $public"
key open-quote; list "command=\"true $public"
key two-from; list "from=\"127.0.0.1\",from=\"127.0.0.1\" $public"
key two-ends; list "expiry-time=\"20900101\",expiry-time=\"20200101\" $public"
key no-restrict; list "no-restrict $public"
key flag-value; list "pty=\"yes\" $public"
key flags; list "No-Agent-Forwarding,x11-forwarding,no-user-rc $public"
key other-name rsa; list "rsa-sha2-512 ${public#ssh-rsa }"
key wrong-name; list "ssh-rsa ${public#ssh-ed25519 }"
key two-lines
list "expiry-time=\"20200101\",command=\"false\" $public"
list "$public"
key two-places
list "from=\"192.0.2.7\",command=\"false\" $public"
list "$public"
key not-listed
key z-plain; list "$public"
sign() {
  key "$1"
  name_of=$1
  shift
  ssh-keygen -q -s ../signer -I "$name_of" "$@" "$name_of.pub"
}
sign signed -n root
sign signed-ended -n root -V 20180101:20190101
sign signed-for-another -n deploy
sign signed-oddly -n root -O critical:made-up=x
sign signed-limited -n root -O force-command=true -O source-address=127.0.0.0/8
sed "s/^Port .*/Port 2224/; \$ a AuthorizedKeysFile $lab/cases.keys" $lab/sshd_config > $lab/cases_config
chmod 600 $lab/cases.keys
# Newer servers stop answering an address after a few refusals.
if "$(command -v sshd || echo /usr/sbin/sshd)" -t -f $lab/cases_config -o PerSourcePenalties=no 2> /dev/null; then
  echo 'PerSourcePenalties no' >> $lab/cases_config
fi
"$(command -v sshd || echo /usr/sbin/sshd)" -f $lab/cases_config
sleep 1
for key in *; do
  case $key in *.pub) continue ;; esac
  if ssh -F none -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -i "$key" -p 2224 root@127.0.0.1 true > /dev/null 2>&1; then
    echo "$key yes" >> $lab/opened
  else
    echo "$key no" >> $lab/opened
  fi
done
if ! grep -q '^z-plain yes' $lab/opened; then
  echo "the server stopped answering" >&2
  exit 1
fi
ssh -V 2>&1 | cut -d , -f 1 > $lab/version
