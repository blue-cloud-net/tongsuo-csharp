using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    public static partial class TongsuoCryptoNative
    {
        #region X509_REVOKED Functions

        [LibraryImport(LibraryName)]
        public static partial void X509_REVOKED_free(IntPtr r);

        [LibraryImport(LibraryName)]
        public static partial int X509_REVOKED_set_serialNumber(IntPtr r, IntPtr serial);

        [LibraryImport(LibraryName)]
        public static partial int X509_REVOKED_set_revocationDate(IntPtr r, IntPtr tm);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_REVOKED_get_serialNumber(IntPtr r);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_REVOKED_get_revocationDate(IntPtr r);

        #endregion
    }
}
