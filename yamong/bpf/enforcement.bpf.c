#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "lsm_helpers.h"

#define AF_INET 2    // IPv4
#define AF_INET6 10  // IPv6

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define FMODE_EXEC (1 << 18)

char LICENSE[] SEC("license") = "GPL";

//POLICY_AUDIT 은 lsm_hook에서 정의한 시스템콜에대해서 기존 return을 유지한 채 alert를 보내기 위한 flag 

/********************************
 *           PROCESS            *
 ********************************/
SEC("lsm/bprm_check_security")
int BPF_PROG(bprm_check_security, struct linux_binprm *bprm)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    // bpf_printk("lsm_hook: exec: bprm_check_security\n");

    if (!should_monitor(task, POLICY_PROCESS)) {
        return 0;
    }

    // bpf_printk("lsm_hook: exec: bprm_check_security!!\n");

    event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bpf_printk("Failed ringbuf_reserve");
        return 0;
    }
    
    int ret = init_context(e);
    if (ret < 0) goto clear;
    
    e->event_id = SECID_BPRM_CHECK_SECURITY;
    e->retval = 0;

    if (bpf_d_path(&bprm->file->f_path, e->data.path, sizeof(e->data.path)) < 0) {
        goto clear;
    }

    get_process_path(e->data.source, sizeof(e->data.source));
    
    __u32 policy_flags = match_policy(task, POLICY_PROCESS, e->comm);
    if (!policy_flags) goto clear;

    if (policy_flags & POLICY_PROC_EXEC){
        ret = e->retval = (policy_flags & POLICY_AUDIT) ? 0 : -1;
        bpf_ringbuf_submit(e, 0);
        return ret;
    } else {
        goto clear;
    }

    return 0;

clear:
    bpf_ringbuf_discard(e, 0);
    return ret;
}

SEC("lsm/task_fix_setuid")
int BPF_PROG(task_fix_setuid, struct cred *new, const struct cred *old,
	 int flags)
{
    bpf_printk("lsm_hook: task: task_fix_setuid\n");
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    if (!should_monitor(task,  POLICY_PROCESS)) {
        return 0;
    }

    bpf_printk("lsm_hook: task: task_fix_setuid!!\n");

    event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bpf_printk("Failed ringbuf_reserve");
        return 0;
    }
    
    int ret = init_context(e);
    if (ret < 0) goto clear;

    e->event_id = SECID_TASK_FIX_SETUID;
    e->retval = 0;

    get_process_path(e->data.source, sizeof(e->data.source));

    __u32 new_uid, old_uid;

    bpf_core_read(&new_uid, sizeof(new_uid), &new->uid.val);
    bpf_core_read(&old_uid, sizeof(old_uid), &old->uid.val);
  
    __u32 policy_flags = match_policy(task, POLICY_PROCESS, "setuid");
    if (!policy_flags) goto clear;
    
    if ((policy_flags & POLICY_PROC_SETUID) && (new_uid == 0)) {
        ret = e->retval = (policy_flags & POLICY_AUDIT) ? 0 : -1;
        bpf_ringbuf_submit(e, 0);
        return ret;
    }
    else {
        goto clear;
    }

    return 0;

clear:
    bpf_ringbuf_discard(e, 0);
    return 0;
}

/********************************
 *         FILE SYSTEM          *
 ********************************/
SEC("lsm/file_open")
    //(파일을 생성하면 파일을 생성하는 경로가 아닌 생성되는 파일의 경로이므로 /test에 대해서 파일 작업을 막으려면 /test/filename을 막아야함)
    //r => 블랙리스트
    //w => 화이트리스트, 근데 해당 경로만 허락이 되는게 아닌 recursive하게 선언하면 결국 이것도 마찬가지로 다 됨
    //e => 블랙리스트
int BPF_PROG(file_open, struct file *file)
{   
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    if (!should_monitor(task, POLICY_FILE)) {
        return 0;
    }

    bpf_printk("lsm_hook: file: file_open\n");

    event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bpf_printk("Failed ringbuf_reserve");
        return 0;
    }

    int ret = init_context(e);
    if (ret < 0) goto clear;

    e->event_id = SECID_FILE_OPEN;
    e->retval = 0;

    if (bpf_d_path(&file->f_path, e->data.path, sizeof(e->data.path)) < 0) {
        goto clear;
    }

    get_process_path(e->data.source, sizeof(e->data.source));

    __u32 policy_flags = match_policy(task, POLICY_FILE, e->data.path);
    if (!policy_flags) goto clear;

    bool is_check = false;
  
    if ((file->f_flags & (O_WRONLY | O_RDWR))) {
        ret = e->retval = -1; //파일 쓰기는 화이트 리스트 
        if(policy_flags & POLICY_FILE_WRITE){
            ret = e->retval = (policy_flags & POLICY_AUDIT) ? -1 : 0;  //AUDIT 플래그가 있으면 허용하지 않고 기존 정책대로 차단
            is_check = true;  
        }
    }
    else if ((policy_flags & POLICY_FILE_READ) && ((file->f_flags & O_WRONLY) == 0))  {
        ret = e->retval = (policy_flags & POLICY_AUDIT) ? 0 : -1; //AUDIT 플래그가 있으면 차단하지 않고 기존 정책대로 허용
        is_check = true;
    }
    else if ((policy_flags & POLICY_FILE_EXEC) && (file->f_flags & FMODE_EXEC)) {
        ret = e->retval = (policy_flags & POLICY_AUDIT) ? 0 : -1; //AUDIT 플래그가 있으면 차단하지 않고 기존 정책대로 허용
        is_check = true;
    }  

    if ( is_check ){
        bpf_ringbuf_submit(e, 0);
        return ret;
    } else {
        goto clear;
    }

    return 0;

clear:
    bpf_ringbuf_discard(e, 0);
    return ret;
}

// SEC("lsm/path_unlink")
// //삭제는 화이트리스트
// int BPF_PROG(path_unlink, struct path *path)
// {
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();

//     if (!should_monitor(task, POLICY_FILE)) {
//         return 0;
//     }

//     //bpf_printk("lsm_hook: file: path_unlink\n");

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }
    
//     int ret = init_context(e);
//     if (ret < 0) goto clear;

//     e->event_id = SECID_PATH_UNLINK;
//     e -> retval = 0;

//     get_process_path(e->data.source, sizeof(e->data.source));

//     if (bpf_d_path(path, e->data.path, sizeof(e->data.path)) < 0) {
//         goto clear;
//     }

//     __u32 policy_flags = match_policy(task, POLICY_FILE, e->data.path);
//     if (!policy_flags) goto clear;    
 
//     if (policy_flags & POLICY_FILE_DELETE) {
//         ret = e->retval = (policy_flags & POLICY_AUDIT) ? -1 : 0; //AUDIT 플래그가 있으면 허용하지 않고 기존 정책대로 차단
//         bpf_ringbuf_submit(e, 0);
//     }else{
//         ret = -1; //차단이 기본값(화이트리스트)
//         goto clear;
//     }

//     return 0;

// clear:
//     bpf_ringbuf_discard(e, 0);
//     return ret;
// }

// SEC("lsm/path_mkdir")
// //폴더 생성은 화이트 리스트
// int BPF_PROG(path_mkdir, struct path *path, umode_t mode)
// {    
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();   

//     if (!should_monitor(task, POLICY_FILE)) {
//         return 0;
//     }

//     //bpf_printk("lsm_hook: file: path_mkdir\n");

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    

//     int ret = init_context(e);
//     if (ret < 0) goto clear;

//     e -> event_id = SECID_PATH_MKDIR;
//     e -> retval = 0;

//     get_process_path(e->data.source, sizeof(e->data.source));

//     if (bpf_d_path(path, e->data.path, sizeof(e->data.path)) < 0) {
//         goto clear;
//     }

//     __u32 policy_flags = match_policy(task, POLICY_FILE,e->data.path);
//     if (!policy_flags) goto clear;

//     if (policy_flags & POLICY_FILE_APPEND) {
//         ret = e->retval = (policy_flags & POLICY_AUDIT) ? -1 : 0; //해당 경로가 선언이 되어있고, 그 플래그가 파일 생성에 대한 플래그가 있을 때
//         bpf_ringbuf_submit(e, 0);
//     }else{
//         ret = -1;
//         goto clear;
//     }

//     return 0;

// clear:
//     bpf_ringbuf_discard(e, 0);
//     return ret;
// }

// SEC("lsm/path_rename")
// //이름 변경은 화이트 리스트
// int BPF_PROG(path_rename, const struct path *old_dir, struct dentry *old_dentry,
//              const struct path *new_dir, struct dentry *new_dentry) {

//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();  

//     if (!should_monitor(task, POLICY_FILE)) {
//         return 0;
//     }

//     //bpf_printk("lsm_hook: file: path_rename\n");

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }

//     int ret = init_context(e);
//     if (ret < 0) goto clear;

//     e->event_id = SECID_PATH_RENAME;
//     e->retval = 0;
    
//     get_process_path(e->data.source, sizeof(e->data.source));

//     struct path origin_path = *old_dir;
//     if (bpf_d_path(&origin_path, e->data.path, sizeof(e->data.path)) < 0) {   
//         goto clear;
//     }
//     __u32 policy_flags = match_policy(task, POLICY_FILE, e->data.path);
//     if (!policy_flags) goto clear;

//     if (policy_flags & POLICY_FILE_RENAME) {
//         ret = e->retval = (policy_flags & POLICY_AUDIT) ? -1 : 0;
//         bpf_ringbuf_submit(e, 0);
//     }else{
//         ret = -1; 
//         goto clear;
//     }
    
//     return 0;

// clear:
//     bpf_ringbuf_discard(e, 0);
//     return ret;
// }

SEC("lsm/inode_create")
//파일 이름 기반으로 차단
//파일이름만 설정하면 모두 경로에서 적용이 됨 ex. test.txt
int BPF_PROG(inode_create, struct inode *dir, struct dentry *dentry, umode_t mode) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    if (!should_monitor(task, POLICY_FILE)) {
        return 0;
    }

    //bpf_printk("lsm_hook: file: inode_create\n");

    event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bpf_printk("Failed ringbuf_reserve");
        return 0;
    }

    int ret = init_context(e);
    if (ret < 0) goto clear;

    e->event_id = SECID_INODE_CREATE;
    e->retval = 0;

    get_process_path(e->data.source, sizeof(e->data.source));

    char file_name[256] = {0};

    if (bpf_probe_read_kernel_str(file_name, sizeof(file_name), dentry->d_name.name) < 0) {
        goto clear;
    }

    __u32 policy_flags = match_policy(task, POLICY_FILE, file_name);
    if (!policy_flags) goto clear;

    if (policy_flags & POLICY_FILE_CREATE) {
        ret = e->retval = (policy_flags & POLICY_AUDIT) ? 0 : -1;
        bpf_ringbuf_submit(e, 0);
    } else {
        ret = 0;
        goto clear;
    }

    return 0;

clear:
    bpf_ringbuf_discard(e, 0);
    return ret;
}


/********************************
 *           NETWORK            *
 ********************************/
SEC("lsm/socket_connect")
int BPF_PROG(socket_connect, struct socket *sock, struct sockaddr *address,
	 int addrlen)
{

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    if (!should_monitor(task, POLICY_NETWORK)) {
        return 0;
    }

    bpf_printk("lsm_hook: network: socket_connect\n");

    event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bpf_printk("Failed ringbuf_reserve");
        return 0;
    }    
    
    int ret = init_context(e);
    if (ret < 0) goto clear;

    e->event_id = SECID_SOCKET_CONNECT;
    e->retval = 0;
    
    get_process_path(e->data.source, sizeof(e->data.source));

    struct network_policy net = {};
    // Handle IPv4
    if (address->sa_family == AF_INET) {
        struct sockaddr_in *addr_in = (struct sockaddr_in *)address;
        net.ip = addr_in->sin_addr.s_addr;  // Extract IPv4 address (in network byte order)
        net.port = addr_in->sin_port;        // Port is in network byte order
        net.protocol = IPPROTO_TCP;          // Defaulting to TCP; change as necessary for your use case
    } 
    // Handle IPv6
    else if (address->sa_family == AF_INET6) {
        struct sockaddr_in6 *addr_in6 = (struct sockaddr_in6 *)address;
        // Set IP to 0 or handle accordingly for IPv6
        net.ip = 0;  // This could be adjusted depending on your policy handling needs
        net.port = addr_in6->sin6_port;  // Port is in network byte order
        net.protocol = IPPROTO_IPV6;      // Defaulting to IPv6; change as necessary for your use case
    }

    // Determine the protocol based on the type of socket if needed
    switch (sock->type) {
        case SOCK_STREAM:
            net.protocol = IPPROTO_TCP;  // For TCP
            break;
        case SOCK_DGRAM:
            net.protocol = IPPROTO_UDP;   // For UDP
            break;
        // Add other types as necessary, like SOCK_RAW for ICMP
        default:
            net.protocol = IPPROTO_IP;     // Default to IP
            break;
    }

    net.flags = POLICY_NET_CONNECT;

    __u32 policy_flags = match_policy(task, POLICY_NETWORK, &net);
    if (!policy_flags) goto clear;

    if (policy_flags & (POLICY_NET_CONNECT | POLICY_NET_DST)) {
        if ( policy_flags & POLICY_AUDIT ){
            ret = e->retval = 0;
            bpf_ringbuf_submit(e, 0);
            return ret;
        }
        ret = e->retval = -1;   
        bpf_ringbuf_submit(e, 0);
        return ret;
    }
    else {
        goto clear;
    }

	return 0;

clear:
    bpf_ringbuf_discard(e, 0);
    return ret;
}

// SEC("lsm/socket_recvmsg")
// int BPF_PROG(socket_recvmsg, struct socket *sock, struct msghdr *msg, int size, int flags) {
    
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();

//     if (!should_monitor(task, POLICY_NETWORK)) {
//         return 0;
//     }

//     //bpf_printk("lsm_hook: network: socket_recvmsg\n");

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) goto clear;

//     e->event_id = SECID_SOCKET_RECVMSG;
//     e->retval = 0;
    
//     get_process_path(e->data.source, sizeof(e->data.source));

//     struct network_policy net = {};
//     struct sock *sk;

//     // Get the socket from the socket structure
//     bpf_probe_read(&sk, sizeof(sk), &sock->sk);

//     // Assuming we are using sk_protocol for family detection
//     // u16 protocol = BPF_CORE_READ(sk, sk_protocol);
    
//     // Get source IP and port
//     net.ip = BPF_CORE_READ(sk, __sk_common.skc_daddr);  // Source IP address
//     net.port = BPF_CORE_READ(sk, __sk_common.skc_num);       // Source port

//     net.flags = POLICY_NET_CONNECT;

//     __u32 policy_flags = match_policy(task, POLICY_NETWORK, &net);
//     if (!policy_flags) goto clear;
    
//     if (policy_flags & (POLICY_NET_CONNECT | POLICY_NET_SRC)) {
//         if ( policy_flags & POLICY_AUDIT ) {
//             ret = e->retval = 0;
//             bpf_ringbuf_submit(e, 0);
//             return ret;
//         }
//         ret = e->retval = -1;   
//         bpf_ringbuf_submit(e, 0);
//         return ret;
//     }

//     return 0;

// clear:
//     bpf_ringbuf_discard(e, 0);
//     return ret;
// }

// SEC("lsm/capable")
// int BPF_PROG(capable, struct task_struct *task, const struct cred *cred, int cap)
// {
//     ////bpf_printk("lsm_hook: task: capable\n");
//     // struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));

//     e->event_id = SECID_CAPABLE;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }

// SEC("lsm/path_mknod")
// int BPF_PROG(path_mknod, struct path *path, umode_t mode, dev_t dev)
// {
//     ////bpf_printk("lsm_hook: fs: path_mknod\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }
    
//     get_process_path(e->data.source, sizeof(e->data.source));

//     e->event_id = SECID_PATH_MKNOD;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }

// SEC("lsm/path_rmdir")
// int BPF_PROG(path_rmdir, struct path *path)
// {
//     ////bpf_printk("lsm_hook: fs: path_rmdir\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }
    
//     get_process_path(e->data.source, sizeof(e->data.source));

//     e->event_id = SECID_PATH_RMDIR;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }

// SEC("lsm/path_symlink")
// int BPF_PROG(path_symlink, struct path *path, struct path *target)
// {
//     ////bpf_printk("lsm_hook: fs: path_symlink\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));

//     e->event_id = SECID_PATH_SYMLINK;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }
 

// SEC("lsm/path_link")
// int BPF_PROG(path_link, struct dentry *old_dentry, struct path *new_dir, struct dentry *new_dentry)
// {
//     ////bpf_printk("lsm_hook: fs: path_link\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));

//     e->event_id = SECID_PATH_LINK;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }



// SEC("lsm/path_chmod")
// int BPF_PROG(path_chmod, struct path *path, umode_t mode)
// {
//     ////bpf_printk("lsm_hook: fs: path_chmod\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));

//     e->event_id = SECID_PATH_CHMOD;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }

// SEC("lsm/path_truncate")
// int BPF_PROG(path_truncate, struct path *path, loff_t length)
// {
//     ////bpf_printk("lsm_hook: fs: path_truncate\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));
    
//     e->event_id = SECID_PATH_TRUNCATE;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }

// SEC("lsm/mmap_file")
// int BPF_PROG(mmap_file, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags)
// {
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     //bpf_printk("lsm_hook: file: mmap_file\n");
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));
    
//     e->event_id = SECID_MMAP_FILE;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }

// SEC("lsm/sb_mount")
// int BPF_PROG(sb_mount, const char *dev_name, const struct path *path,
// 	const char *type, unsigned long flags, void *data)
// {
// 	////bpf_printk("lsm_hook: fs: sb_mount\n");

// 	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));
    
//     e->event_id = SECID_SB_MOUNT;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

// 	return 0;
// }

// SEC("lsm/sb_remount")
// int BPF_PROG(sb_remount, struct super_block *sb, void *mnt_opts)
// {
// 	////bpf_printk("lsm_hook: fs: sb_remount\n");

// 	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));
    
//     e->event_id = SECID_SB_REMOUNT;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

// 	return 0;
// }

// SEC("lsm/sb_umount")
// int BPF_PROG(sb_umount, struct vfsmount *mnt, int flags)
// {
// 	////bpf_printk("lsm_hook: fs: sb_umount\n");

// 	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));
    
//     e->event_id = SECID_SB_UMOUNT;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

// 	return 0;
// }

// SEC("lsm/kernel_module_request")
// int BPF_PROG(kernel_module_request, char *kmod_name)
// {
//     ////bpf_printk("lsm_hook: kernel: kernel_module_request\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));
    
//     e->event_id = SECID_KERNEL_MODULE_REQUEST;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

// 	return 0;
// }

// SEC("lsm/kernel_read_file")
// int BPF_PROG(kernel_read_file, struct file *file, enum kernel_read_file_id id)
// {
//     ////bpf_printk("lsm_hook: kernel: kernel_read_file\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));
    
//     e->event_id = SECID_KERNEL_READ_FILE;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }

// SEC("lsm/bprm_creds_from_file")
// int BPF_PROG(bprm_creds_from_file, struct linux_binprm *bprm, struct file *file)
// {
//     ////bpf_printk("lsm_hook: exec: bprm_creds_from_file\n");
//     struct task_struct *task = (struct task_struct *)bpf_get_current_task();
//     
    
//     

//     if (!should_monitor(task)) {
//         return 0;
//     }

//     event *e;
//     e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
//     if (!e) {
//         bpf_printk("Failed ringbuf_reserve");
//         return 0;
//     }    
    
//     int ret = init_context(e);
//     if (ret < 0) {
//         bpf_ringbuf_discard(e, 0);
//         return 0;
//     }

//     get_process_path(e->data.source, sizeof(e->data.source));
    
//     e->event_id = SECID_BPRM_CREDS_FROM_FILE;
//     e->retval = 0; 
    
//     bpf_ringbuf_discard(e, 0);

//     return 0;

// }


// 306, 491 주석처리, 101 변수 초기화, 315 구조체 재선언 후 사용