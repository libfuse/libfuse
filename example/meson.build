examples = [ 'passthrough', 'passthrough_fh',
             'hello', 'hello_ll',
             'printcap', 'ioctl_client', 'ioctl_ll_client', 'poll_client',
             'ioctl', 'ioctl_ll', 'cuse', 'cuse_client' ]

if not platform.endswith('bsd') and platform != 'dragonfly'
    executable('passthrough_ll', ['passthrough_ll.c', 'passthrough_ll_common.c'],
               dependencies: [ libfuse_dep ],
               install: false)

    if private_cfg.get('HAVE_CUSTOM_IO', false)
        examples += [ 'hello_ll_uds' ]
    endif

    # According to Conrad Meyer <cem@freebsd.org>, FreeBSD doesn't
    # support mounting files, This is enforced in vfs_domount_first()
    # with the v_type != VDIR check.
    examples += [ 'null' ]

    if platform.endswith('linux')
        configure_file(input: 'null.socket.in',
                       output: 'null.socket',
                       configuration: private_cfg)
    endif
endif

single_file_examples = [ ]

if platform.endswith('linux')
    single_file_examples += [ 'service_ll' ]
    configure_file(input: 'service_ll.socket.in',
                   output: 'service_ll.socket',
                   configuration: private_cfg)

    single_file_examples += [ 'service_hl' ]
    configure_file(input: 'service_hl.socket.in',
                   output: 'service_hl.socket',
                   configuration: private_cfg)

endif

threaded_examples = [ 'notify_inval_inode',
                      'invalidate_path',
                      'notify_store_retrieve',
                      'notify_inval_entry',
                      'poll',
		      'notify_prune' ]

foreach ex : examples
    executable(ex, ex + '.c',
               dependencies: [ libfuse_dep ],
               install: false)
endforeach

foreach ex : single_file_examples
    executable(ex, [ex + '.c', 'single_file.c'],
               dependencies: [ libfuse_dep ],
               install: false)
endforeach

foreach ex : threaded_examples
    executable(ex, ex + '.c',
               dependencies: [ thread_dep, libfuse_dep ],
               install: false)
endforeach

if private_cfg.get('HAVE_URING', false) and cc.has_header('sys/queue.h')
    reactor_args = []
    if cc.has_header_symbol('liburing.h', 'io_uring_prep_ftruncate',
                            args: ['-D_GNU_SOURCE'], dependencies: [liburing])
        reactor_args += ['-DHAVE_URING_FTRUNCATE']
    endif
    executable('passthrough_reactor_ll', ['passthrough_reactor_ll.c', 'passthrough_ll_common.c'],
               c_args: reactor_args,
               dependencies: [ thread_dep, libfuse_dep, liburing ],
               install: false)
endif

if platform != 'dragonfly' and add_languages('cpp', native : false, required : false)
    executable('passthrough_hp', 'passthrough_hp.cc',
               dependencies: [ thread_dep, libfuse_dep ],
               install: false)
    executable('memfs_ll', 'memfs_ll.cc',
               dependencies: [ thread_dep, libfuse_dep ],
               cpp_args : '-std=c++20',
               install: false)
endif

# TODO: Link passthrough_fh with ulockmgr if available
