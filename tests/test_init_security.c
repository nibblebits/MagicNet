#include "init.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdbool.h>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <direct.h>

static void check_private(const char *path, bool directory)
{
    (void)directory;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PACL acl = NULL;
    PSID owner = NULL;
    assert(GetNamedSecurityInfoA((LPSTR)path, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
        &owner, NULL, &acl, NULL, &descriptor) == ERROR_SUCCESS);
    assert(acl && acl->AceCount == 1);
    ACCESS_ALLOWED_ACE *ace = NULL;
    assert(GetAce(acl, 0, (void **)&ace));
    assert(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE);
    assert(EqualSid(owner, &ace->SidStart));
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision;
    assert(GetSecurityDescriptorControl(descriptor, &control, &revision));
    assert(control & SE_DACL_PROTECTED);
    LocalFree(descriptor);
}
#else
static void check_private(const char *path, bool directory)
{
    struct stat st;
    assert(lstat(path, &st) == 0);
    assert((directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)) && st.st_uid == geteuid());
    assert((st.st_mode & 0777) == (directory ? 0700 : 0600));
}
#endif

int main(void)
{
    const char *home = getenv("HOME");
    char *old_home = home ? strdup(home) : NULL;
#ifdef _WIN32
    const char *profile = getenv("USERPROFILE");
    char *old_profile = profile ? strdup(profile) : NULL;
    char temporary[MAX_PATH], root[MAX_PATH];
    assert(GetTempPathA(sizeof(root), root));
    assert(GetTempFileNameA(root, "mnt", 0, temporary));
    assert(DeleteFileA(temporary));
    assert(_mkdir(temporary) == 0);
    assert(_putenv_s("HOME", "") == 0);
    assert(_putenv_s("USERPROFILE", temporary) == 0);
#else
    char temporary[] = "/tmp/magicnet-init-XXXXXX";
    assert(mkdtemp(temporary));
    assert(setenv("HOME", temporary, 1) == 0);
#endif
    assert(magicnet_create_files() == 0);
    assert(magicnet_create_files() == 0);
    char directory[1024], blocks[1024];
    assert(snprintf(directory, sizeof(directory), "%s/.magicnet", temporary) > 0);
    assert(snprintf(blocks, sizeof(blocks), "%s/.magicnet/blocks", temporary) > 0);
    check_private(directory, true);
    check_private(blocks, true);
    char private_file[1024];
    assert(snprintf(private_file, sizeof(private_file), "%s/private.db", directory) > 0);
    FILE *file = fopen(private_file, "wb");
    assert(file && fclose(file) == 0);
    assert(magicnet_private_file(private_file) == 0);
    check_private(private_file, false);
    assert(unlink(private_file) == 0);
#ifndef _WIN32
    assert(symlink(temporary, private_file) == 0);
    assert(magicnet_private_file(private_file) < 0);
    assert(unlink(private_file) == 0);
#endif
    assert(rmdir(blocks) == 0);
    assert(rmdir(directory) == 0);
#ifndef _WIN32
    assert(symlink(temporary, directory) == 0);
    assert(magicnet_create_files() < 0);
    assert(unlink(directory) == 0);
#endif
    assert(rmdir(temporary) == 0);
#ifdef _WIN32
    assert(_putenv_s("HOME", old_home ? old_home : "") == 0);
    assert(_putenv_s("USERPROFILE", old_profile ? old_profile : "") == 0);
    free(old_profile);
#else
    if (old_home) assert(setenv("HOME", old_home, 1) == 0);
    else assert(unsetenv("HOME") == 0);
#endif
    free(old_home);
    puts("Private directory security tests passed");
    return 0;
}
