using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL初始化和清理部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL初始化和清理

        [LibraryImport(LibraryName)]
        public static partial int OPENSSL_init_ssl(ulong opts, IntPtr settings);

        [LibraryImport(LibraryName)]
        public static partial void OPENSSL_cleanup();

        [LibraryImport(LibraryName)]
        public static partial IntPtr OpenSSL_version(int type);

        [LibraryImport(LibraryName)]
        public static partial ulong OpenSSL_version_num();

        [LibraryImport(LibraryName)]
        public static partial void SSL_load_error_strings();

        [LibraryImport(LibraryName)]
        public static partial int SSL_library_init();

        #endregion
    }
}
