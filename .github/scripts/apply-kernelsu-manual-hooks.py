from pathlib import Path


def replace_once(source, old, new, path):
    if source.count(old) != 1:
        raise RuntimeError(f"Expected one hook insertion point in {path}")
    return source.replace(old, new, 1)


hooks = {
    "fs/exec.c": [
        (
            "int do_execve(struct filename *filename,\n",
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,\n"
            "\t\t\t\tvoid *argv, void *envp, int *flags);\n"
            "#endif\n"
            "int do_execve(struct filename *filename,\n",
        ),
        (
            "\tstruct user_arg_ptr envp = { .ptr.native = __envp };\n"
            "\treturn do_execveat_common(AT_FDCWD, filename, argv, envp, 0);",
            "\tstruct user_arg_ptr envp = { .ptr.native = __envp };\n"
            "#ifdef CONFIG_KSU\n"
            "\tksu_handle_execveat((int *)AT_FDCWD, &filename, &argv, &envp, 0);\n"
            "#endif\n"
            "\treturn do_execveat_common(AT_FDCWD, filename, argv, envp, 0);",
        ),
        (
            "\t\t.ptr.compat = __envp,\n"
            "\t};\n"
            "\treturn do_execveat_common(AT_FDCWD, filename, argv, envp, 0);",
            "\t\t.ptr.compat = __envp,\n"
            "\t};\n"
            "#ifdef CONFIG_KSU\n"
            "\tksu_handle_execveat((int *)AT_FDCWD, &filename, &argv, &envp, 0);\n"
            "#endif\n"
            "\treturn do_execveat_common(AT_FDCWD, filename, argv, envp, 0);",
        ),
    ],
    "fs/open.c": [
        (
            "SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)\n",
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,\n"
            "\t\t\t\tint *mode, int *flags);\n"
            "#endif\n"
            "SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)\n",
        ),
        (
            "\tunsigned int lookup_flags = LOOKUP_FOLLOW;\n\n"
            "\tif (mode & ~S_IRWXO)",
            "\tunsigned int lookup_flags = LOOKUP_FOLLOW;\n\n"
            "#ifdef CONFIG_KSU\n"
            "\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n"
            "#endif\n\n"
            "\tif (mode & ~S_IRWXO)",
        ),
    ],
    "fs/read_write.c": [
        (
            "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n",
            "#ifdef CONFIG_KSU\n"
            "extern bool ksu_vfs_read_hook __read_mostly;\n"
            "extern int ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr,\n"
            "\t\t\t\t       size_t *count_ptr);\n"
            "#endif\n"
            "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n",
        ),
        (
            "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n"
            "{\n"
            "\tstruct fd f = fdget_pos(fd);\n"
            "\tssize_t ret = -EBADF;\n\n"
            "\tif (f.file) {",
            "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n"
            "{\n"
            "\tstruct fd f = fdget_pos(fd);\n"
            "\tssize_t ret = -EBADF;\n\n"
            "#ifdef CONFIG_KSU\n"
            "\tif (unlikely(ksu_vfs_read_hook))\n"
            "\t\tksu_handle_sys_read(fd, &buf, &count);\n"
            "#endif\n\n"
            "\tif (f.file) {",
        ),
    ],
    "fs/stat.c": [
        (
            "#if !defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_SYS_NEWFSTATAT)\n"
            "SYSCALL_DEFINE4(newfstatat,",
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_stat(int *dfd, const char __user **filename_user,\n"
            "\t\t\t   int *flags);\n"
            "#endif\n"
            "#if !defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_SYS_NEWFSTATAT)\n"
            "SYSCALL_DEFINE4(newfstatat,",
        ),
        (
            "SYSCALL_DEFINE4(newfstatat, int, dfd, const char __user *, filename,\n"
            "\t\tstruct stat __user *, statbuf, int, flag)\n"
            "{\n"
            "\tstruct kstat stat;\n"
            "\tint error;\n\n"
            "\terror = vfs_fstatat(dfd, filename, &stat, flag);",
            "SYSCALL_DEFINE4(newfstatat, int, dfd, const char __user *, filename,\n"
            "\t\tstruct stat __user *, statbuf, int, flag)\n"
            "{\n"
            "\tstruct kstat stat;\n"
            "\tint error;\n\n"
            "#ifdef CONFIG_KSU\n"
            "\tksu_handle_stat(&dfd, &filename, &flag);\n"
            "#endif\n\n"
            "\terror = vfs_fstatat(dfd, filename, &stat, flag);",
        ),
    ],
    "kernel/reboot.c": [
        (
            "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n",
            "#ifdef CONFIG_KSU\n"
            "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,\n"
            "\t\t\t\t void __user **arg);\n"
            "#endif\n"
            "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n",
        ),
        (
            "\tchar buffer[256];\n"
            "\tint ret = 0;\n\n"
            "\t/* We only trust the superuser with rebooting the system. */",
            "\tchar buffer[256];\n"
            "\tint ret = 0;\n\n"
            "#ifdef CONFIG_KSU\n"
            "\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n"
            "#endif\n\n"
            "\t/* We only trust the superuser with rebooting the system. */",
        ),
    ],
}

updated = {}
for path, replacements in hooks.items():
    contents = Path(path).read_text()
    for old, new in replacements:
        contents = replace_once(contents, old, new, path)
    updated[path] = contents

for path, contents in updated.items():
    Path(path).write_text(contents)
