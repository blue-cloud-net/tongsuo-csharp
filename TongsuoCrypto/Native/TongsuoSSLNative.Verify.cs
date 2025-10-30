using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL证书验证部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL证书验证

        [LibraryImport(LibraryName)]
        public static partial void SSL_CTX_set_verify(IntPtr ctx, int mode, IntPtr callback);

        [LibraryImport(LibraryName)]
        public static partial void SSL_set_verify(IntPtr ssl, int mode, IntPtr callback);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_load_verify_locations(IntPtr ctx, 
            [MarshalAs(UnmanagedType.LPUTF8Str)] string? cAfile, 
            [MarshalAs(UnmanagedType.LPUTF8Str)] string? cApath);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_default_verify_paths(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_use_certificate_file(IntPtr ctx, [MarshalAs(UnmanagedType.LPUTF8Str)] string file, int type);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_use_PrivateKey_file(IntPtr ctx, [MarshalAs(UnmanagedType.LPUTF8Str)] string file, int type);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_check_private_key(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int SSL_use_certificate_file(IntPtr ssl, [MarshalAs(UnmanagedType.LPUTF8Str)] string file, int type);

        [LibraryImport(LibraryName)]
        public static partial int SSL_use_PrivateKey_file(IntPtr ssl, [MarshalAs(UnmanagedType.LPUTF8Str)] string file, int type);

        [LibraryImport(LibraryName)]
        public static partial int SSL_check_private_key(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_use_certificate(IntPtr ctx, IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_use_PrivateKey(IntPtr ctx, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int SSL_use_certificate(IntPtr ssl, IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial int SSL_use_PrivateKey(IntPtr ssl, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_CTX_get_cert_store(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int SSL_get_verify_mode(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_get_verify_mode(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int SSL_get_verify_result(IntPtr ssl);

        #endregion
    }
}
