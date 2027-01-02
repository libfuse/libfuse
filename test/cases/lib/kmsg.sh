# lib/kmsg.sh - prepare /dev/kmsg for unprivileged open checks.
#
# Sourced after common.sh. Sourcing this file runs no setup.

# Prepare /dev/kmsg so an unprivileged open is refused.
# kmsg_setup takes no arguments and reads TEST_WORKDIR. It sets kmsg_user,
# kmsg_uid, kmsg_gid and kmsg_run_as; _at_exit adds restoration of
# kernel.dmesg_restrict and the /dev/kmsg mode to _FUSE_ATEXIT.
kmsg_setup()
{
	_require_linux "/dev/kmsg"
	_require_root
	_require_fuse_device
	_require_prog setpriv
	_require_prog findmnt
	_require_prog sysctl

	if [ ! -e /dev/kmsg ]; then
		_notrun "no /dev/kmsg"
	fi
	if [ ! -e /proc/sys/kernel/dmesg_restrict ]; then
		_notrun "kernel has no dmesg_restrict sysctl"
	fi

	kmsg_user=nobody
	if ! kmsg_uid=$(id -u "$kmsg_user"); then
		_notrun "no user $kmsg_user"
	fi
	kmsg_gid=$(id -g "$kmsg_user")
	kmsg_run_as=(setpriv --reuid="$kmsg_uid" --regid="$kmsg_gid" --clear-groups)

	case ",$(findmnt -n -o OPTIONS -T "$TEST_WORKDIR")," in
	*,nosuid,*) _notrun "$TEST_WORKDIR is on a nosuid mount" ;;
	esac

	# Host state this case changes, each restored exactly at exit
	local dmesg_restrict
	dmesg_restrict=$(cat /proc/sys/kernel/dmesg_restrict)
	_at_exit "sysctl -q -w kernel.dmesg_restrict=$dmesg_restrict"
	local kmsg_mode
	kmsg_mode=$(stat -c %a /dev/kmsg)
	_at_exit "chmod $kmsg_mode /dev/kmsg"
	if ! sysctl -q -w kernel.dmesg_restrict=1; then
		_notrun "cannot set kernel.dmesg_restrict"
	fi
	if ! chmod 0666 /dev/kmsg; then
		_notrun "cannot chmod /dev/kmsg"
	fi
}

# Install a setuid helper copy for an unprivileged /dev/kmsg open.
# kmsg_install_helper takes $1 source binary and $2 destination copy. It reads
# kmsg_run_as and kmsg_user and sets no globals directly; _at_exit adds the
# destination removal to _FUSE_ATEXIT.
kmsg_install_helper()
{
	cp "$1" "$2"
	_at_exit "rm -f '$2'"
	chmod 4755 "$2"
	if ! "${kmsg_run_as[@]}" test -x "$2"; then
		_notrun "$kmsg_user cannot reach $2"
	fi
}
