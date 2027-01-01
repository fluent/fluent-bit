/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2026 The Fluent Bit Authors
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

#ifndef FLB_CALYPTIA_CACHE_WIN32_H
#define FLB_CALYPTIA_CACHE_WIN32_H

#include <windows.h>
#include <aclapi.h>
#include <errno.h>
#include <io.h>
#include <sddl.h>
#include <stdio.h>

union calyptia_token_user {
    TOKEN_USER info;
    BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
};

static inline PSID calyptia_process_sid(union calyptia_token_user *user)
{
    HANDLE token;
    DWORD size;
    BOOL ok;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return NULL;
    }
    ok = GetTokenInformation(token, TokenUser, user, sizeof(*user), &size);
    CloseHandle(token);
    return ok ? user->info.User.Sid : NULL;
}

/* Install a protected DACL at creation so a permissive ancestor cannot
 * grant access to the new directory. Files and subdirectories inherit the
 * same grants for the agent account, LocalSystem and Administrators. */
static inline PSECURITY_DESCRIPTOR calyptia_cache_create_sd(void)
{
    union calyptia_token_user user;
    PSECURITY_DESCRIPTOR descriptor;
    PSID sid;
    char *account;
    char sddl[256];
    int len;

    sid = calyptia_process_sid(&user);
    if (!sid || !ConvertSidToStringSidA(sid, &account)) {
        return NULL;
    }
    len = snprintf(sddl, sizeof(sddl), "D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
                   account);
    LocalFree(account);
    if (len < 0 || (size_t) len >= sizeof(sddl) ||
        !ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1,
                                                               &descriptor, NULL)) {
        return NULL;
    }
    return descriptor;
}

/* System directories can also be controlled by NT SERVICE\TrustedInstaller.
 * Keep the narrower account policy for cache directories and files. */
static inline int calyptia_trusted_sid(PSID sid, PSID user, int ancestor)
{
    static const struct {
        BYTE revision;
        BYTE count;
        SID_IDENTIFIER_AUTHORITY authority;
        DWORD sub_authority[6];
    } installer = {
        SID_REVISION, 6, {SECURITY_NT_AUTHORITY},
        {SECURITY_SERVICE_ID_BASE_RID, SECURITY_TRUSTED_INSTALLER_RID1,
         SECURITY_TRUSTED_INSTALLER_RID2, SECURITY_TRUSTED_INSTALLER_RID3,
         SECURITY_TRUSTED_INSTALLER_RID4, SECURITY_TRUSTED_INSTALLER_RID5}
    };

    return sid && IsValidSid(sid) &&
           (EqualSid(sid, user) || IsWellKnownSid(sid, WinLocalSystemSid) ||
            IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
            (ancestor && EqualSid(sid, (PSID) &installer)));
}

static inline int calyptia_trusted_acl(PSID owner, PACL acl, PSID user, int ancestor)
{
    ACCESS_MASK modify = GENERIC_ALL | WRITE_DAC | WRITE_OWNER | DELETE | FILE_DELETE_CHILD;
    ACCESS_ALLOWED_ACE *ace;
    DWORD index;

    /* An owner can change the DACL even without an explicit write grant. */
    if (!calyptia_trusted_sid(owner, user, ancestor) || !acl || !IsValidAcl(acl)) {
        return 0;
    }

    /* Creating siblings in a parent does not authorize replacing a held
     * child. The cache itself must additionally prohibit untrusted writes. */
    if (!ancestor) {
        modify |= GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA |
                  FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
    }
    for (index = 0; index < acl->AceCount; index++) {
        if (!GetAce(acl, index, (void **) &ace)) {
            return 0;
        }
        if ((ace->Header.AceFlags & INHERIT_ONLY_ACE) ||
            ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) {
            continue;
        }

        /* Reject unfamiliar ACE layouts and any untrusted write grant,
         * regardless of whether an earlier deny ACE might mask it. */
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ((ace->Mask & modify) && !calyptia_trusted_sid(&ace->SidStart, user, ancestor))) {
            return 0;
        }
    }
    return 1;
}

static inline int calyptia_cache_handle(HANDLE handle, int ancestor)
{
    union calyptia_token_user user;
    PSID sid;
    DWORD status;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PSID owner = NULL;
    PACL acl = NULL;
    int trusted = 0;

    sid = calyptia_process_sid(&user);
    if (sid) {
        status = GetSecurityInfo(handle, SE_FILE_OBJECT,
                                 OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                 &owner, NULL, &acl, NULL, &descriptor);
        if (status == ERROR_SUCCESS) {
            trusted = calyptia_trusted_acl(owner, acl, sid, ancestor);
            LocalFree(descriptor);
        }
    }

    if (!trusted) {
        errno = EACCES;
        return -1;
    }
    return 0;
}

static inline int calyptia_cache_ancestor(HANDLE directory)
{
    return calyptia_cache_handle(directory, 1);
}

static inline int calyptia_cache_file(int fd)
{
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE handle;

    handle = (HANDLE) _get_osfhandle(fd);
    if (handle == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(handle, &info) ||
        info.nNumberOfLinks != 1) {
        errno = EACCES;
        return -1;
    }
    return calyptia_cache_handle(handle, 0);
}

#endif
