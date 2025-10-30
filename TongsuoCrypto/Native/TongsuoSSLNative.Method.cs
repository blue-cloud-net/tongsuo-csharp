using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL方法和版本部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL方法和版本

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLS_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLS_server_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLS_client_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr DTLS_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr DTLS_server_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr DTLS_client_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSLv23_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSLv23_server_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSLv23_client_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_server_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_client_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_1_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_1_server_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_1_client_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_2_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_2_server_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_2_client_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_3_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_3_server_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr TLSv1_3_client_method();

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_version(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_version(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_cipher(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_current_cipher(IntPtr ssl);

        #endregion
    }
}
