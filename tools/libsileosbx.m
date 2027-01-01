#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <os/log.h>
#import <stdarg.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

static const char* const kTokenNames[] = {
    "tok_root_all_rw", "tok_jb_rw", "tok_root_rw", "tok_tmp_rw", "tok_mobile_rw", "tok_jb_exec"
};

static void Append(char* buf, size_t cap, size_t* len, const char* fmt, ...) {
    if (*len >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *len, cap - *len, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t add = (size_t)n;
    if (add >= cap - *len) add = cap - *len - 1;
    *len += add;
}

__attribute__((constructor)) static void SileoBoxInitialize(void) {
    @autoreleasepool {
        NSString* home = NSHomeDirectory();
        NSString* docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (!docs.length) docs = [home stringByAppendingPathComponent:@"Documents"];
        int64_t (*consumeFn)(const char*) = (int64_t (*)(const char*))(uintptr_t)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");

        char status[8192] = {0};
        size_t statusLen = 0;
        Append(status, sizeof(status), &statusLen, "LIBSILEOSBX uid=%d euid=%d pid=%d consume_fn=%d\nhome=%s\ndocs=%s\n",
               getuid(), geteuid(), getpid(), consumeFn != NULL, home.UTF8String, docs.UTF8String);

        for (size_t i = 0; i < sizeof(kTokenNames) / sizeof(kTokenNames[0]); ++i) {
            NSString* tokenPath = [docs stringByAppendingPathComponent:[NSString stringWithUTF8String:kTokenNames[i]]];
            int fd = open(tokenPath.fileSystemRepresentation, O_RDONLY);
            if (fd < 0) {
                Append(status, sizeof(status), &statusLen, "token %s: open_errno=%d\n", kTokenNames[i], errno);
                continue;
            }
            char token[4096] = {0};
            ssize_t n = read(fd, token, sizeof(token) - 1);
            int readErrno = errno;
            close(fd);
            if (n <= 0) {
                Append(status, sizeof(status), &statusLen, "token %s: read_ret=%zd errno=%d\n", kTokenNames[i], n, readErrno);
                continue;
            }
            token[n] = '\0';
            errno = 0;
            int64_t handle = consumeFn ? consumeFn(token) : -1;
            int consumeErrno = errno;
            Append(status, sizeof(status), &statusLen, "token %s: len=%zd handle=%lld errno=%d\n",
                   kTokenNames[i], n, (long long)handle, consumeErrno);
        }

        NSString* sileoDir = [home stringByAppendingPathComponent:@"Library/Sileo"];
        NSFileManager* fm = [NSFileManager defaultManager];
        BOOL dirOk = [fm createDirectoryAtPath:sileoDir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString* linkTarget = sileoDir;
        if ([linkTarget hasPrefix:@"/var/mobile/"]) {
            linkTarget = [@"/private" stringByAppendingString:linkTarget];
        }
        unlink("/private/var/mobile/Library/Sileo");
        errno = 0;
        int symRc = symlink(linkTarget.fileSystemRepresentation, "/private/var/mobile/Library/Sileo");
        int symErrno = errno;
        Append(status, sizeof(status), &statusLen, "sileo_dir=%s dir_ok=%d symlink_rc=%d symlink_errno=%d target=%s\n",
               sileoDir.fileSystemRepresentation, dirOk, symRc, symErrno, linkTarget.fileSystemRepresentation);

        char probePath[1200] = {0};
        snprintf(probePath, sizeof(probePath), "%s/Library/Sileo/sbx_probe", home.fileSystemRepresentation);
        errno = 0;
        int pfd = open(probePath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        int probeErrno = errno;
        if (pfd >= 0) close(pfd);
        Append(status, sizeof(status), &statusLen, "library_write_probe fd=%d errno=%d\nROOT_HELPER_SILEO_DONE\n", pfd, probeErrno);

        os_log(OS_LOG_DEFAULT, "LIBSILEOSBX_STATUS %{public}s", status);
        NSString* outPath = [docs stringByAppendingPathComponent:@"sbx-status.txt"];
        int outFd = open(outPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (outFd >= 0) {
            write(outFd, status, statusLen);
            close(outFd);
        }
    }
}
