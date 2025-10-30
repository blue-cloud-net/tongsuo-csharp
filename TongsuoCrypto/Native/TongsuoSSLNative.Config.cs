using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL配置和选项部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL配置和选项

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_cipher_list(IntPtr ctx, [MarshalAs(UnmanagedType.LPUTF8Str)] string str);

        [LibraryImport(LibraryName)]
        public static partial int SSL_set_cipher_list(IntPtr ssl, [MarshalAs(UnmanagedType.LPUTF8Str)] string str);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_ciphersuites(IntPtr ctx, [MarshalAs(UnmanagedType.LPUTF8Str)] string str);

        [LibraryImport(LibraryName)]
        public static partial int SSL_set_ciphersuites(IntPtr ssl, [MarshalAs(UnmanagedType.LPUTF8Str)] string str);

        [LibraryImport(LibraryName)]
        public static partial long SSL_CTX_set_options(IntPtr ctx, long options);

        [LibraryImport(LibraryName)]
        public static partial long SSL_set_options(IntPtr ssl, long options);

        [LibraryImport(LibraryName)]
        public static partial long SSL_CTX_clear_options(IntPtr ctx, long options);

        [LibraryImport(LibraryName)]
        public static partial long SSL_clear_options(IntPtr ssl, long options);

        [LibraryImport(LibraryName)]
        public static partial long SSL_CTX_get_options(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial long SSL_get_options(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_min_proto_version(IntPtr ctx, int version);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_max_proto_version(IntPtr ctx, int version);

        [LibraryImport(LibraryName)]
        public static partial int SSL_set_min_proto_version(IntPtr ssl, int version);

        [LibraryImport(LibraryName)]
        public static partial int SSL_set_max_proto_version(IntPtr ssl, int version);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_get_min_proto_version(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_get_max_proto_version(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int SSL_get_min_proto_version(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_get_max_proto_version(IntPtr ssl);

        #endregion
    }
}
