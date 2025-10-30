using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL加密算法和名称部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL加密算法和名称

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_cipher_name(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_CIPHER_get_name(IntPtr cipher);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_CIPHER_get_version(IntPtr cipher);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CIPHER_get_bits(IntPtr cipher, out int algBits);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_CIPHER_description(IntPtr cipher, IntPtr buf, int size);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_cipher_list(IntPtr ssl, int n);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_ciphers(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_client_ciphers(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get1_supported_ciphers(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_shared_ciphers(IntPtr ssl, IntPtr buf, int size);

        #endregion
    }
}
