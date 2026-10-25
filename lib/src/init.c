
#include "init.h"
#include "magicnet.h"
#include "log.h"
#include <assert.h>
#include <sys/stat.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#else
#include <unistd.h>
#include <fcntl.h>
#endif
#include "database.h"
#include "misc.h"

static int magicnet_private_path(const char *path, bool directory)
{
#ifdef _WIN32
    int result = -1;
    HANDLE token = NULL;
    HANDLE file = INVALID_HANDLE_VALUE;
    TOKEN_USER *user = NULL;
    PACL acl = NULL;
    PSECURITY_DESCRIPTOR existing = NULL;
    DWORD size = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        goto out;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    if (!size || !(user = malloc(size)) ||
        !GetTokenInformation(token, TokenUser, user, size, &size))
        goto out;
    EXPLICIT_ACCESSA access = {0};
    access.grfAccessPermissions = FILE_ALL_ACCESS;
    access.grfAccessMode = SET_ACCESS;
    access.grfInheritance = directory ? SUB_CONTAINERS_AND_OBJECTS_INHERIT : NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_USER;
    access.Trustee.ptstrName = (LPSTR)user->User.Sid;
    if (SetEntriesInAclA(1, &access, NULL, &acl) != ERROR_SUCCESS)
        goto out;
    SECURITY_DESCRIPTOR descriptor;
    if (!InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
        goto out;
    SECURITY_ATTRIBUTES attributes = {sizeof(attributes), &descriptor, FALSE};
    if (directory && !CreateDirectoryA(path, &attributes) && GetLastError() != ERROR_ALREADY_EXISTS)
        goto out;
    file = CreateFileA(path, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING,
                       FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), NULL);
    BY_HANDLE_FILE_INFORMATION information;
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, &information) ||
        !!(information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != directory ||
        (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        goto out;
    PSID owner = NULL;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                        &owner, NULL, NULL, NULL, &existing) != ERROR_SUCCESS ||
        !EqualSid(owner, user->User.Sid))
        goto out;
    if (SetSecurityInfo(file, SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        NULL, NULL, acl, NULL) != ERROR_SUCCESS)
        goto out;
    result = 0;
out:
    if (existing) LocalFree(existing);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (acl) LocalFree(acl);
    free(user);
    if (token) CloseHandle(token);
    return result;
#else
    struct stat st;
    if (directory && mkdir(path, 0700) < 0 && errno != EEXIST)
        return -1;
    int flags = O_RDONLY;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_DIRECTORY
    if (directory)
        flags |= O_DIRECTORY;
#endif
    int descriptor = open(path, flags);
    if (descriptor < 0)
        return -1;
    int result = -1;
    if (fstat(descriptor, &st) == 0 && st.st_uid == geteuid() &&
        (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)))
        result = fchmod(descriptor, directory ? 0700 : 0600);
    close(descriptor);
    return result;
#endif
}

int magicnet_private_file(const char *path)
{
    return path ? magicnet_private_path(path, false) : -1;
}

int magicnet_create_files()
{
    const char *home_directory = magicnet_home_directory();
    char data_directory[PATH_MAX];
    if (!home_directory || !*home_directory)
        return -1;
    int len = snprintf(data_directory, sizeof(data_directory), "%s/%s", home_directory, MAGICNET_DATA_BASE);
    if (len < 0 || len >= sizeof(data_directory) || magicnet_private_path(data_directory, true) < 0)
        return -1;
    len = snprintf(data_directory, sizeof(data_directory), "%s/%s%s", home_directory, MAGICNET_DATA_BASE, MAGICNET_BLOCK_DIRECTORY);
    if (len < 0 || len >= sizeof(data_directory) || magicnet_private_path(data_directory, true) < 0)
        return -1;
    return 0;
}

int magicnet_server_init()
{
    int res = 0;
    // We should setup the seeder for when we use random.

    struct timespec time_seed;
    // CLOCK_MONOTONIC: absolute elapsed wall-clock time since // an arbitrary point in the past.
    clock_gettime(CLOCK_MONOTONIC, &time_seed);
    // use nanoseconds to seed RNG.
    srand((time_t)time_seed.tv_nsec);

    res = magicnet_create_files();
    if (res < 0)
    {
        goto out;
    }
    magicnet_log_initialize();
    res = magicnet_database_load();
    if (res < 0)
    {
        goto out;
    }

    MAGICNET_load_keypair();

    res = blockchain_init();
    if (res < 0)
    {
        goto out;
    }

    // Initialize the council
    res = magicnet_council_init();
    if (res < 0)
    {
        goto out;
    }

out:
    return res;
}
