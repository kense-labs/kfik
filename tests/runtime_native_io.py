"""Isolate blocking socket deadlines and the portable UDP fallback using local sockets only."""
from pathlib import Path
import re
import subprocess
import tempfile


NATIVE = Path(__file__).resolve().parents[1] / "native"
SOURCE = (NATIVE / "kgw_sys.c").read_text()


def function(name):
    start = SOURCE.index(name + "(")
    return SOURCE[SOURCE.rindex("\n", 0, start) + 1:SOURCE.index("\n}", start) + 2]


PRELUDE = r"""
#define _GNU_SOURCE
#include <sys/time.h>
#include <sys/wait.h>
#include <stdio.h>
#include <assert.h>
#include "kgw_compat.h"
typedef void *k_rref;
typedef struct { const uint8_t *data; int64_t len; } kgw_slice;
static void k_bld_append(k_rref a, const void* p, int64_t n) { memcpy(a,p,n); }

static int packet = 0;
static ssize_t receive_test(int fd, void *data, size_t n, int flags, struct sockaddr *addr, socklen_t *len) {
    if (packet >= 2) { errno = EIO; return -1; }
    struct sockaddr_in *in = (struct sockaddr_in*)addr;
    in->sin_family = AF_INET;
    in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    in->sin_port = htons(8000 + packet);
    *(char*)data = 'A' + packet++;
    return 1;
}
#define recvfrom receive_test
#undef __linux__
"""
MAIN = r"""
static volatile sig_atomic_t interrupt_seen;
static void receive_signal(int sig) { interrupt_seen = sig; }
int main(void) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    int64_t h = kgw_sock_to_handle(pair[0]);
    assert(kgw_net_set_timeout(h,100,100));
    char got = 0;
    int64_t start = kgw_monotonic_ns();
    assert(kgw_net_read(h,&got,1) == -1);
    double elapsed = (kgw_monotonic_ns()-start)/1000000.0;
    printf("Idle read timeout 100 ms took %.1f ms\n",elapsed);
    assert(elapsed >= 80 && elapsed < 600);
    uint8_t block[65536] = {0};
    while (send(pair[0],block,sizeof(block),MSG_DONTWAIT) > 0) {}
    start = kgw_monotonic_ns();
    assert(kgw_net_write(h,(kgw_slice){block,sizeof(block)}) == -1);
    elapsed = (kgw_monotonic_ns()-start)/1000000.0;
    printf("Backpressure timeout 100 ms took %.1f ms\n",elapsed);
    assert(elapsed >= 80 && elapsed < 600);

    pid_t writer = fork();
    assert(writer >= 0);
    if (!writer) { usleep(300000); assert(send(pair[1],"L",1,0)==1); _exit(0); }
    assert(kgw_net_read(h,&got,1) == -1);
    int status;
    assert(waitpid(writer,&status,0)==writer && status==0);
    assert(kgw_net_read(h,&got,1)==1 && got=='L');
    struct sigaction action = {.sa_handler=receive_signal};
    assert(sigaction(SIGALRM,&action,NULL)==0);
    assert(kgw_net_set_timeout(h,1000,100));
    writer = fork();
    assert(writer >= 0);
    if (!writer) { usleep(120000); assert(send(pair[1],"S",1,0)==1); _exit(0); }
    ualarm(20000,0);
    assert(kgw_net_read(h,&got,1)==1 && got=='S' && interrupt_seen==SIGALRM);
    assert(waitpid(writer,&status,0)==writer && status==0);
    puts("PASS late data read by next call and EINTR before timely data");

    // Repeated signals must not reset the socket timeout on every retry.
    assert(kgw_net_set_timeout(h,100,100));
    writer = fork();
    assert(writer >= 0);
    if (!writer) { usleep(400000); assert(send(pair[1],"T",1,0)==1); _exit(0); }
    ualarm(20000,20000);
    start = kgw_monotonic_ns();
    int64_t result = kgw_net_read(h,&got,1);
    elapsed = (kgw_monotonic_ns()-start)/1000000.0;
    ualarm(0,0);
    printf("Interrupted read timeout 100 ms took %.1f ms, result %lld\n",elapsed,(long long)result);
    assert(waitpid(writer,&status,0)==writer && status==0);
    assert(result == -1 && elapsed >= 80 && elapsed < 350);
    assert(kgw_net_read(h,&got,1)==1 && got=='T');

    ualarm(20000,20000);
    start = kgw_monotonic_ns();
    result = kgw_net_write(h,(kgw_slice){block,sizeof(block)});
    elapsed = (kgw_monotonic_ns()-start)/1000000.0;
    ualarm(0,0);
    printf("Interrupted backpressure timeout 100 ms took %.1f ms\n",elapsed);
    assert(result == -1 && elapsed >= 80 && elapsed < 350);
    close(pair[0]); close(pair[1]);

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    h = kgw_sock_to_handle(pair[0]);
    uint64_t batch = kgw_udp_batch_new();
    assert(kgw_udp_batch_recv(batch,h)==2);
    for (int i=0;i<2;++i) {
        uint8_t key[19];
        assert(kgw_udp_batch_key(batch,i,key));
        assert(key[0]==4 && key[1]==127 && key[4]==1 && (key[17]*256+key[18])==8000+i);
        assert(kgw_udp_batch_send(batch,i,h)==1);
        assert(recv(pair[1],&got,1,MSG_DONTWAIT)==1 && got=='A'+i);
    }
    assert(kgw_udp_batch_recv(batch,h)==-1 && !kgw_udp_batch_key(batch,0,&got));
    kgw_udp_batch_free(batch);
    close(pair[0]); close(pair[1]);
    puts("PASS portable recvfrom branch preserved two peer addresses and two payloads before EIO");
    return 0;
}
"""


def main():
    names = set(re.findall(r'= "(kgw_\w+)"', (NATIVE / "native.k").read_text()))
    header = set(re.findall(r'\b(kgw_\w+)\(', (NATIVE / "kgw_native.h").read_text()))
    assert not names - header, sorted(names - header)
    print("PASS C declarations cover", len(names), "K bindings")
    code = PRELUDE + "\n".join(function(name) for name in (
        "kgw_net_retry_ready", "kgw_net_read", "kgw_net_write", "kgw_net_set_timeout"))
    code += "\n" + SOURCE[SOURCE.index("#define KGW_UDP_BATCH_MAX"):SOURCE.index("int32_t kgw_udp_relay_reply_batch(")]
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "check"
        subprocess.run(["cc", "-std=c11", "-I", str(NATIVE), "-x", "c", "-", "-o", str(exe)],
                       input=code + MAIN, text=True, check=True)
        subprocess.run([exe], timeout=10, check=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    main()
