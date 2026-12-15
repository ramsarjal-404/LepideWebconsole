# GT-03's oracle (core-collection.md §10.2): Windows' own access check, the calls behind Explorer's "Effective Access" tab. For one
# identity (by SID) and one security descriptor, AuthzInitializeContextFromSid builds the identity's context, with its groups as Windows
# resolves them on this file server, and AuthzAccessCheck with MAXIMUM_ALLOWED returns the granted mask. The share's descriptor is read
# with NetShareGetInfo level 502. No rule of the product is used here.
#
# Runs on fs01 only (the scripts that import it call Assert-InsideLab first). It is never run on the build machine, which is joined to a
# real company domain.

Set-StrictMode -Version Latest

if (-not ('LepideLab.AccessCheck' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace LepideLab
{
    public sealed class AccessCheck : IDisposable
    {
        private const uint MaximumAllowed = 0x02000000;
        private const uint NoAudit = 0x1;
        private IntPtr manager;

        [StructLayout(LayoutKind.Sequential)]
        private struct Luid { public uint Low; public int High; }

        [StructLayout(LayoutKind.Sequential)]
        private struct AccessRequest
        {
            public uint DesiredAccess;
            public IntPtr PrincipalSelfSid;
            public IntPtr ObjectTypeList;
            public uint ObjectTypeListLength;
            public IntPtr OptionalArguments;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct AccessReply
        {
            public uint ResultListLength;
            public IntPtr GrantedAccessMask;
            public IntPtr SaclEvaluationResults;
            public IntPtr Error;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ShareInfo502
        {
            public string Name;
            public uint Type;
            public string Remark;
            public uint Permissions;
            public uint MaxUses;
            public uint CurrentUses;
            public string Path;
            public string Password;
            public uint Reserved;
            public IntPtr SecurityDescriptor;
        }

        [DllImport("authz.dll", SetLastError = true)]
        private static extern bool AuthzInitializeResourceManager(uint flags, IntPtr access, IntPtr computeDynamic, IntPtr freeDynamic, string name, out IntPtr manager);

        [DllImport("authz.dll", SetLastError = true)]
        private static extern bool AuthzInitializeContextFromSid(uint flags, byte[] sid, IntPtr manager, IntPtr expiration, Luid identifier, IntPtr dynamicGroups, out IntPtr context);

        [DllImport("authz.dll", SetLastError = true)]
        private static extern bool AuthzAccessCheck(uint flags, IntPtr context, ref AccessRequest request, IntPtr auditEvent, byte[] descriptor, IntPtr optional, uint optionalCount,
            ref AccessReply reply, IntPtr results);

        [DllImport("authz.dll")]
        private static extern bool AuthzFreeContext(IntPtr context);

        [DllImport("authz.dll")]
        private static extern bool AuthzFreeResourceManager(IntPtr manager);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetShareGetInfo(string server, string share, int level, out IntPtr buffer);

        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);

        public AccessCheck()
        {
            if (!AuthzInitializeResourceManager(NoAudit, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, null, out manager))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "AuthzInitializeResourceManager failed");
            }
        }

        /// <summary>The access mask Windows grants the identity against a self-relative security descriptor (MAXIMUM_ALLOWED).</summary>
        public uint Granted(byte[] sid, byte[] descriptor)
        {
            IntPtr context;
            if (!AuthzInitializeContextFromSid(0, sid, manager, IntPtr.Zero, new Luid(), IntPtr.Zero, out context))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "AuthzInitializeContextFromSid failed");
            }

            IntPtr mask = Marshal.AllocHGlobal(4), error = Marshal.AllocHGlobal(4);
            try
            {
                var request = new AccessRequest { DesiredAccess = MaximumAllowed };
                var reply = new AccessReply { ResultListLength = 1, GrantedAccessMask = mask, Error = error };
                if (!AuthzAccessCheck(0, context, ref request, IntPtr.Zero, descriptor, IntPtr.Zero, 0, ref reply, IntPtr.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "AuthzAccessCheck failed");
                }

                // An access-denied result for MAXIMUM_ALLOWED means nothing is granted.
                return Marshal.ReadInt32(error) == 0 ? (uint)Marshal.ReadInt32(mask) : 0u;
            }
            finally
            {
                Marshal.FreeHGlobal(mask);
                Marshal.FreeHGlobal(error);
                AuthzFreeContext(context);
            }
        }

        /// <summary>The share's security descriptor (level 502), or null when the share has none, which grants everyone full control.</summary>
        public static byte[] ShareDescriptor(string share)
        {
            IntPtr buffer;
            var status = NetShareGetInfo(null, share, 502, out buffer);
            if (status != 0)
            {
                throw new Win32Exception(status, "NetShareGetInfo failed for " + share);
            }

            try
            {
                var info = (ShareInfo502)Marshal.PtrToStructure(buffer, typeof(ShareInfo502));
                if (info.SecurityDescriptor == IntPtr.Zero)
                {
                    return null;
                }

                var bytes = new byte[GetSecurityDescriptorLength(info.SecurityDescriptor)];
                Marshal.Copy(info.SecurityDescriptor, bytes, 0, bytes.Length);
                return bytes;
            }
            finally
            {
                NetApiBufferFree(buffer);
            }
        }

        public void Dispose()
        {
            if (manager != IntPtr.Zero)
            {
                AuthzFreeResourceManager(manager);
                manager = IntPtr.Zero;
            }
        }
    }
}
'@
}

function Get-SidBytes([string] $Sid) {
    $value = [Security.Principal.SecurityIdentifier]::new($Sid)
    $bytes = [byte[]]::new($value.BinaryLength)
    $value.GetBinaryForm($bytes, 0)
    return , $bytes
}

function Get-EffectiveMask {
    <#
    .SYNOPSIS The mask Windows grants $Sid on $FolderPath through $ShareName: the folder's granted mask intersected with the share's.
    #>
    param(
        [Parameter(Mandatory)] [LepideLab.AccessCheck] $Check,
        [Parameter(Mandatory)] [string] $Sid,
        [Parameter(Mandatory)] [string] $FolderPath,
        [Parameter(Mandatory)] [string] $ShareName
    )

    $sidBytes = Get-SidBytes $Sid
    $folder = (Get-Acl -LiteralPath $FolderPath).GetSecurityDescriptorBinaryForm()
    $folderMask = [int64] $Check.Granted($sidBytes, $folder)
    $share = [LepideLab.AccessCheck]::ShareDescriptor($ShareName)
    $shareMask = if ($null -eq $share) { [int64] 0x1F01FF } else { [int64] $Check.Granted($sidBytes, $share) }
    return $folderMask -band $shareMask
}

function Get-ManifestGrants([string] $FolderPath) {
    <#
    .SYNOPSIS The folder's DACL as Get-Acl reads it, in order: SID, type, mask, inheritance and propagation flags, inherited.
    #>
    $acl = Get-Acl -LiteralPath $FolderPath
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        [ordered]@{
            sid              = $rule.IdentityReference.Value
            allow            = $rule.AccessControlType -eq 'Allow'
            mask             = ([int64] [int] $rule.FileSystemRights) -band [int64] 4294967295
            inheritanceFlags = [int] $rule.InheritanceFlags
            propagationFlags = [int] $rule.PropagationFlags
            inherited        = $rule.IsInherited
        }
    }
}

Export-ModuleMember -Function Get-SidBytes, Get-EffectiveMask, Get-ManifestGrants
