package syscalls

import (
	"fmt"
	"math"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// SyscallNameMap: syscall 번호 -> 문자열
// 실제로는 모든 syscall 번호를 넣을 수도 있고, 필요한 것만 넣을 수도 있음
var SyscallNameMap = map[int]string{
	int(unix.SYS_CLONE):             "clone",
	int(unix.SYS_CLONE3):            "clone3",
	int(unix.SYS_EXECVE):            "execve",
	int(unix.SYS_EXECVEAT):          "execveat",
	int(unix.SYS_FORK):              "fork",
	int(unix.SYS_VFORK):             "vfork",
	int(unix.SYS_EXIT):              "exit",
	int(unix.SYS_EXIT_GROUP):        "exit_group",
	int(unix.SYS_WAIT4):             "wait4",
	int(unix.SYS_WAITID):            "waitid",
	int(unix.SYS_KILL):              "kill",
	int(unix.SYS_TKILL):             "tkill",
	int(unix.SYS_TGKILL):            "tgkill",
	int(unix.SYS_PTRACE):            "ptrace",
	int(unix.SYS_SCHED_YIELD):       "sched_yield",
	int(unix.SYS_SCHED_SETAFFINITY): "sched_setaffinity",
	int(unix.SYS_SCHED_GETAFFINITY): "sched_getaffinity",

	// 파일 시스템
	int(unix.SYS_OPEN):       "open",
	int(unix.SYS_OPENAT):     "openat",
	int(unix.SYS_OPENAT2):    "openat2",
	int(unix.SYS_CLOSE):      "close",
	int(unix.SYS_READ):       "read",
	int(unix.SYS_PREAD64):    "pread64",
	int(unix.SYS_WRITE):      "write",
	int(unix.SYS_PWRITE64):   "pwrite64",
	int(unix.SYS_READV):      "readv",
	int(unix.SYS_WRITEV):     "writev",
	int(unix.SYS_LSEEK):      "lseek",
	int(unix.SYS_TRUNCATE):   "truncate",
	int(unix.SYS_FTRUNCATE):  "ftruncate",
	int(unix.SYS_CREAT):      "creat",
	int(unix.SYS_LINK):       "link",
	int(unix.SYS_LINKAT):     "linkat",
	int(unix.SYS_SYMLINK):    "symlink",
	int(unix.SYS_SYMLINKAT):  "symlinkat",
	int(unix.SYS_READLINK):   "readlink",
	int(unix.SYS_READLINKAT): "readlinkat",
	int(unix.SYS_UNLINK):     "unlink",
	int(unix.SYS_UNLINKAT):   "unlinkat",
	int(unix.SYS_RENAME):     "rename",
	int(unix.SYS_RENAMEAT):   "renameat",
	int(unix.SYS_RENAMEAT2):  "renameat2",

	// 메모리 관리
	int(unix.SYS_BRK):        "brk",
	int(unix.SYS_MMAP):       "mmap",
	int(unix.SYS_MUNMAP):     "munmap",
	int(unix.SYS_MPROTECT):   "mprotect",
	int(unix.SYS_MREMAP):     "mremap",
	int(unix.SYS_MSYNC):      "msync",
	int(unix.SYS_MADVISE):    "madvise",
	int(unix.SYS_MINCORE):    "mincore",
	int(unix.SYS_MLOCK):      "mlock",
	int(unix.SYS_MUNLOCK):    "munlock",
	int(unix.SYS_MLOCKALL):   "mlockall",
	int(unix.SYS_MUNLOCKALL): "munlockall",

	// 네트워크
	int(unix.SYS_SOCKET):      "socket",
	int(unix.SYS_SOCKETPAIR):  "socketpair",
	int(unix.SYS_BIND):        "bind",
	int(unix.SYS_LISTEN):      "listen",
	int(unix.SYS_ACCEPT):      "accept",
	int(unix.SYS_ACCEPT4):     "accept4",
	int(unix.SYS_CONNECT):     "connect",
	int(unix.SYS_GETSOCKNAME): "getsockname",
	int(unix.SYS_GETPEERNAME): "getpeername",
	int(unix.SYS_SENDTO):      "sendto",
	int(unix.SYS_RECVFROM):    "recvfrom",
	int(unix.SYS_SENDMSG):     "sendmsg",
	int(unix.SYS_RECVMSG):     "recvmsg",
	int(unix.SYS_SHUTDOWN):    "shutdown",
	int(unix.SYS_SETSOCKOPT):  "setsockopt",
	int(unix.SYS_GETSOCKOPT):  "getsockopt",

	// IPC
	int(unix.SYS_PIPE):   "pipe",
	int(unix.SYS_PIPE2):  "pipe2",
	int(unix.SYS_MSGGET): "msgget",
	int(unix.SYS_MSGSND): "msgsnd",
	int(unix.SYS_MSGRCV): "msgrcv",
	int(unix.SYS_MSGCTL): "msgctl",
	int(unix.SYS_SEMGET): "semget",
	int(unix.SYS_SEMOP):  "semop",
	int(unix.SYS_SEMCTL): "semctl",
	int(unix.SYS_SHMGET): "shmget",
	int(unix.SYS_SHMAT):  "shmat",
	int(unix.SYS_SHMCTL): "shmctl",
	int(unix.SYS_SHMDT):  "shmdt",

	// 시그널 처리
	int(unix.SYS_RT_SIGACTION):      "rt_sigaction",
	int(unix.SYS_RT_SIGPROCMASK):    "rt_sigprocmask",
	int(unix.SYS_RT_SIGRETURN):      "rt_sigreturn",
	int(unix.SYS_RT_SIGPENDING):     "rt_sigpending",
	int(unix.SYS_RT_SIGSUSPEND):     "rt_sigsuspend",
	int(unix.SYS_RT_SIGQUEUEINFO):   "rt_sigqueueinfo",
	int(unix.SYS_RT_TGSIGQUEUEINFO): "rt_tgsigqueueinfo",
	int(unix.SYS_SIGALTSTACK):       "sigaltstack",
	int(unix.SYS_SIGNALFD):          "signalfd",
	int(unix.SYS_SIGNALFD4):         "signalfd4",
	int(unix.SYS_PAUSE):             "pause",

	// 시스템 정보
	int(unix.SYS_UNAME):           "uname",
	int(unix.SYS_SYSINFO):         "sysinfo",
	int(unix.SYS_GETRLIMIT):       "getrlimit",
	int(unix.SYS_SETRLIMIT):       "setrlimit",
	int(unix.SYS_PRLIMIT64):       "prlimit64",
	int(unix.SYS_GETRUSAGE):       "getrusage",
	int(unix.SYS_TIMES):           "times",
	int(unix.SYS_GETTIMEOFDAY):    "gettimeofday",
	int(unix.SYS_SETTIMEOFDAY):    "settimeofday",
	int(unix.SYS_CLOCK_GETTIME):   "clock_gettime",
	int(unix.SYS_CLOCK_SETTIME):   "clock_settime",
	int(unix.SYS_CLOCK_GETRES):    "clock_getres",
	int(unix.SYS_CLOCK_NANOSLEEP): "clock_nanosleep",
	int(unix.SYS_NANOSLEEP):       "nanosleep",

	// 프로세스/사용자 정보
	int(unix.SYS_GETPID):      "getpid",
	int(unix.SYS_GETPPID):     "getppid",
	int(unix.SYS_GETUID):      "getuid",
	int(unix.SYS_GETEUID):     "geteuid",
	int(unix.SYS_GETGID):      "getgid",
	int(unix.SYS_GETEGID):     "getegid",
	int(unix.SYS_SETUID):      "setuid",
	int(unix.SYS_SETGID):      "setgid",
	int(unix.SYS_SETREUID):    "setreuid",
	int(unix.SYS_SETREGID):    "setregid",
	int(unix.SYS_SETRESUID):   "setresuid",
	int(unix.SYS_SETRESGID):   "setresgid",
	int(unix.SYS_SETFSUID):    "setfsuid",
	int(unix.SYS_SETFSGID):    "setfsgid",
	int(unix.SYS_SETGROUPS):   "setgroups",
	int(unix.SYS_SETSID):      "setsid",
	int(unix.SYS_SETPGID):     "setpgid",
	int(unix.SYS_GETPGID):     "getpgid",
	int(unix.SYS_GETSID):      "getsid",
	int(unix.SYS_GETPRIORITY): "getpriority",
	int(unix.SYS_SETPRIORITY): "setpriority",

	// 디렉토리 조작
	int(unix.SYS_CHDIR):      "chdir",
	int(unix.SYS_FCHDIR):     "fchdir",
	int(unix.SYS_GETCWD):     "getcwd",
	int(unix.SYS_MKDIR):      "mkdir",
	int(unix.SYS_MKDIRAT):    "mkdirat",
	int(unix.SYS_RMDIR):      "rmdir",
	int(unix.SYS_GETDENTS):   "getdents",
	int(unix.SYS_GETDENTS64): "getdents64",

	// 파일 속성
	int(unix.SYS_STAT):      "stat",
	int(unix.SYS_FSTAT):     "fstat",
	int(unix.SYS_LSTAT):     "lstat",
	int(unix.SYS_STATX):     "statx",
	int(unix.SYS_ACCESS):    "access",
	int(unix.SYS_FACCESSAT): "faccessat",
	int(unix.SYS_CHMOD):     "chmod",
	int(unix.SYS_FCHMOD):    "fchmod",
	int(unix.SYS_FCHMODAT):  "fchmodat",
	int(unix.SYS_CHOWN):     "chown",
	int(unix.SYS_FCHOWN):    "fchown",
	int(unix.SYS_LCHOWN):    "lchown",
	int(unix.SYS_FCHOWNAT):  "fchownat",
	int(unix.SYS_UTIME):     "utime",
	int(unix.SYS_UTIMES):    "utimes",
	int(unix.SYS_FUTIMESAT): "futimesat",
	int(unix.SYS_UTIMENSAT): "utimensat",

	// 기타 시스템 조작
	int(unix.SYS_IOCTL):        "ioctl",
	int(unix.SYS_FCNTL):        "fcntl",
	int(unix.SYS_FSYNC):        "fsync",
	int(unix.SYS_FDATASYNC):    "fdatasync",
	int(unix.SYS_SYNC):         "sync",
	int(unix.SYS_MOUNT):        "mount",
	int(unix.SYS_UMOUNT2):      "umount2",
	int(unix.SYS_PIVOT_ROOT):   "pivot_root",
	int(unix.SYS_SYSLOG):       "syslog",
	int(unix.SYS_ACCT):         "acct",
	int(unix.SYS_PERSONALITY):  "personality",
	int(unix.SYS_PRCTL):        "prctl",
	int(unix.SYS_ARCH_PRCTL):   "arch_prctl",
	int(unix.SYS_QUOTACTL):     "quotactl",
	int(unix.SYS_SETXATTR):     "setxattr",
	int(unix.SYS_LSETXATTR):    "lsetxattr",
	int(unix.SYS_FSETXATTR):    "fsetxattr",
	int(unix.SYS_GETXATTR):     "getxattr",
	int(unix.SYS_LGETXATTR):    "lgetxattr",
	int(unix.SYS_FGETXATTR):    "fgetxattr",
	int(unix.SYS_LISTXATTR):    "listxattr",
	int(unix.SYS_LLISTXATTR):   "llistxattr",
	int(unix.SYS_FLISTXATTR):   "flistxattr",
	int(unix.SYS_REMOVEXATTR):  "removexattr",
	int(unix.SYS_LREMOVEXATTR): "lremovexattr",
	int(unix.SYS_FREMOVEXATTR): "fremovexattr",

	// 보안
	int(unix.SYS_CAPGET):      "capget",
	int(unix.SYS_CAPSET):      "capset",
	int(unix.SYS_SECCOMP):     "seccomp",
	int(unix.SYS_KEYCTL):      "keyctl",
	int(unix.SYS_ADD_KEY):     "add_key",
	int(unix.SYS_REQUEST_KEY): "request_key",

	// 네트워크 관련
	int(unix.SYS_SENDMMSG):      "sendmmsg",
	int(unix.SYS_RECVMMSG):      "recvmmsg",
	int(unix.SYS_EPOLL_CREATE):  "epoll_create",
	int(unix.SYS_EPOLL_CREATE1): "epoll_create1",
	int(unix.SYS_EPOLL_CTL):     "epoll_ctl",
	int(unix.SYS_EPOLL_WAIT):    "epoll_wait",
	int(unix.SYS_EPOLL_PWAIT):   "epoll_pwait",

	// 프로세스/스레드 관련
	int(unix.SYS_SET_TID_ADDRESS):    "set_tid_address",
	int(unix.SYS_FUTEX):              "futex",
	int(unix.SYS_SCHED_SETSCHEDULER): "sched_setscheduler",
	int(unix.SYS_SCHED_GETSCHEDULER): "sched_getscheduler",
	int(unix.SYS_SCHED_SETPARAM):     "sched_setparam",
	int(unix.SYS_SCHED_GETPARAM):     "sched_getparam",
	int(unix.SYS_SETNS):              "setns",
	int(unix.SYS_UNSHARE):            "unshare",

	// 파일시스템 관련
	int(unix.SYS_STATFS):            "statfs",
	int(unix.SYS_FSTATFS):           "fstatfs",
	int(unix.SYS_SYNC_FILE_RANGE):   "sync_file_range",
	int(unix.SYS_FALLOCATE):         "fallocate",
	int(unix.SYS_DUP):               "dup",
	int(unix.SYS_DUP2):              "dup2",
	int(unix.SYS_DUP3):              "dup3",
	int(unix.SYS_INOTIFY_INIT):      "inotify_init",
	int(unix.SYS_INOTIFY_INIT1):     "inotify_init1",
	int(unix.SYS_INOTIFY_ADD_WATCH): "inotify_add_watch",
	int(unix.SYS_INOTIFY_RM_WATCH):  "inotify_rm_watch",

	// 시간 관련
	int(unix.SYS_TIMER_CREATE):     "timer_create",
	int(unix.SYS_TIMER_SETTIME):    "timer_settime",
	int(unix.SYS_TIMER_GETTIME):    "timer_gettime",
	int(unix.SYS_TIMER_DELETE):     "timer_delete",
	int(unix.SYS_TIMER_GETOVERRUN): "timer_getoverrun",
	int(unix.SYS_TIMERFD_CREATE):   "timerfd_create",
	int(unix.SYS_TIMERFD_GETTIME):  "timerfd_gettime",
	int(unix.SYS_TIMERFD_SETTIME):  "timerfd_settime",
	int(unix.SYS_CLOCK_ADJTIME):    "clock_adjtime",

	// 컨테이너/네임스페이스 관련
	int(unix.SYS_PIDFD_OPEN):        "pidfd_open",
	int(unix.SYS_PIDFD_SEND_SIGNAL): "pidfd_send_signal",
	int(unix.SYS_PIDFD_GETFD):       "pidfd_getfd",

	// 프로세스/스레드 관련
	int(unix.SYS_GETCPU):                 "getcpu",
	int(unix.SYS_SCHED_SETATTR):          "sched_setattr",
	int(unix.SYS_SCHED_GETATTR):          "sched_getattr",
	int(unix.SYS_SCHED_GET_PRIORITY_MAX): "sched_get_priority_max",
	int(unix.SYS_SCHED_GET_PRIORITY_MIN): "sched_get_priority_min",
	int(unix.SYS_SCHED_RR_GET_INTERVAL):  "sched_rr_get_interval",

	// 메모리 관리 관련
	int(unix.SYS_MEMFD_CREATE):  "memfd_create",
	int(unix.SYS_MLOCK2):        "mlock2",
	int(unix.SYS_PKEY_MPROTECT): "pkey_mprotect",
	int(unix.SYS_PKEY_ALLOC):    "pkey_alloc",
	int(unix.SYS_PKEY_FREE):     "pkey_free",

	// 파일시스템 관련
	int(unix.SYS_NAME_TO_HANDLE_AT): "name_to_handle_at",
	int(unix.SYS_OPEN_BY_HANDLE_AT): "open_by_handle_at",
	int(unix.SYS_SYNCFS):            "syncfs",
	int(unix.SYS_COPY_FILE_RANGE):   "copy_file_range",

	// 보안 관련
	int(unix.SYS_LANDLOCK_CREATE_RULESET): "landlock_create_ruleset",
	int(unix.SYS_LANDLOCK_ADD_RULE):       "landlock_add_rule",
	int(unix.SYS_LANDLOCK_RESTRICT_SELF):  "landlock_restrict_self",

	// 이벤트/폴링 관련
	int(unix.SYS_EVENTFD):  "eventfd",
	int(unix.SYS_EVENTFD2): "eventfd2",
	int(unix.SYS_POLL):     "poll",
	int(unix.SYS_PPOLL):    "ppoll",
	int(unix.SYS_SELECT):   "select",
	int(unix.SYS_PSELECT6): "pselect6",

	// I/O 관련
	int(unix.SYS_IO_CANCEL):    "io_cancel",
	int(unix.SYS_IO_DESTROY):   "io_destroy",
	int(unix.SYS_IO_GETEVENTS): "io_getevents",
	int(unix.SYS_IO_SETUP):     "io_setup",
	int(unix.SYS_IO_SUBMIT):    "io_submit",
	int(unix.SYS_IOPRIO_GET):   "ioprio_get",
	int(unix.SYS_IOPRIO_SET):   "ioprio_set",

	// 메모리 관련
	int(unix.SYS_MBIND):            "mbind",
	int(unix.SYS_MIGRATE_PAGES):    "migrate_pages",
	int(unix.SYS_MOVE_PAGES):       "move_pages",
	int(unix.SYS_REMAP_FILE_PAGES): "remap_file_pages",

	// 파일시스템 확장 기능
	int(unix.SYS_FSCONFIG):      "fsconfig",
	int(unix.SYS_FSMOUNT):       "fsmount",
	int(unix.SYS_FSOPEN):        "fsopen",
	int(unix.SYS_FSPICK):        "fspick",
	int(unix.SYS_MOUNT_SETATTR): "mount_setattr",
	int(unix.SYS_MOVE_MOUNT):    "move_mount",
	int(unix.SYS_OPEN_TREE):     "open_tree",

	// 소켓/네트워크
	int(unix.SYS_SENDFILE): "sendfile",

	// 시스템 제어
	int(unix.SYS_REBOOT):   "reboot",
	int(unix.SYS_ADJTIMEX): "adjtimex",
	int(unix.SYS_SWAPON):   "swapon",
	int(unix.SYS_SWAPOFF):  "swapoff",

	// 확장 파일시스템 기능
	int(unix.SYS_SPLICE):    "splice",
	int(unix.SYS_TEE):       "tee",
	int(unix.SYS_VMSPLICE):  "vmsplice",
	int(unix.SYS_READAHEAD): "readahead",
	int(unix.SYS_FADVISE64): "fadvise64",

	// 고급 IPC
	int(unix.SYS_PROCESS_VM_READV):  "process_vm_readv",
	int(unix.SYS_PROCESS_VM_WRITEV): "process_vm_writev",
	int(unix.SYS_MQ_OPEN):           "mq_open",
	int(unix.SYS_MQ_UNLINK):         "mq_unlink",
	int(unix.SYS_MQ_TIMEDSEND):      "mq_timedsend",
	int(unix.SYS_MQ_TIMEDRECEIVE):   "mq_timedreceive",
	int(unix.SYS_MQ_NOTIFY):         "mq_notify",
	int(unix.SYS_MQ_GETSETATTR):     "mq_getsetattr",

	// 네임스페이스/컨테이너
	int(unix.SYS_SETDOMAINNAME): "setdomainname",
	int(unix.SYS_SETHOSTNAME):   "sethostname",
	int(unix.SYS_BPF):           "bpf",
	int(unix.SYS_USERFAULTFD):   "userfaultfd",

	// 성능 모니터링
	int(unix.SYS_PERF_EVENT_OPEN): "perf_event_open",

	// 기타 고급 기능
	int(unix.SYS_KCMP):       "kcmp",
	int(unix.SYS_GETRANDOM):  "getrandom",
	int(unix.SYS_MEMBARRIER): "membarrier",
	int(unix.SYS_RSEQ):       "rseq",
}

// PopulateSyscallMap updates the eBPF map with (syscall_nr -> name) pairs
func PopulateSyscallMap(m *ebpf.Map) error {
	if m == nil {
		return fmt.Errorf("PopulateSyscallMap: map is nil")
	}

	// 맵 선언 시, key= int, value= char[16] 라고 가정했으므로
	// 여기서 value는 길이 16인 바이트 배열로 만들고, 이름을 복사
	for nr, name := range SyscallNameMap {
		if nr < 0 || nr > math.MaxUint32 {
			return fmt.Errorf("syscall number out of uint32 range: %d", nr)
		}
		nr32 := uint32(nr)
		// 최대 16 바이트로 가정
		var val [16]byte
		if len(name) >= 16 {
			copy(val[:], name[:16])
		} else {
			copy(val[:], name)
		}

		// cilium/ebpf v0.17.x에서 "UpdateUnsafe" 대신 "Update" 사용
		// key, value는 포인터나 값으로 전달 가능 (버전마다 다름)
		// 일반적으로 아래처럼 &nr, &val로 넘기면 됨
		if err := m.Update(&nr32, &val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("failed to update syscall_map: key=%d val=%s: %w", nr, name, err)
		}
	}
	return nil
}
