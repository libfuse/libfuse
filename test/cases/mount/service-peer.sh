#!/usr/bin/env bash
# GROUP: mount
#
# A user who may connect to the service socket must not be able to take the
# place of fuservicemount3 and pass something else as /dev/fuse.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"

_require_linux "fuservicemount3"
_require_root
_require_binary test/test_service
_require_prog setpriv

user=nobody
uid=$(id -u "$user") || _notrun "no user $user"
gid=$(id -g "$user")

. "$TEST_LIB/service.sh"

service_setup "test-peer-$$"

# service_hello [command...]
# Connect with [command...] as prefix, send a hello and print the first four
# bytes of the reply, or nothing if the server hangs up.
service_hello()
{
	"$@" python3 - "$service_sock" <<-'PY'
	import socket, struct, sys

	s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
	s.connect(sys.argv[1])
	try:
	    s.send(struct.pack('!4sHHI', b'SAFT', 1, 1, 0))
	    print(s.recv(64)[:4].decode())
	except (ConnectionResetError, BrokenPipeError):
	    pass
	PY
}

log=$TEST_LOGDIR/fs-root.out
service_start "$log" "$FUSE_TEST_BIN_DIR/test_service" caps
_assert_eq "$(service_hello)" LAST "hello from root"
service_wait_exit

log=$TEST_LOGDIR/fs-user.out
service_start "$log" "$FUSE_TEST_BIN_DIR/test_service" caps
_assert_eq "$(service_hello setpriv --reuid="$uid" --regid="$gid" --clear-groups)" \
	"" "hello from $user"
service_wait_exit
grep -q "service peer has uid $uid" "$log" ||
	_fail "$log does not name the uid of the peer"
