using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL上下文和连接管理部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL上下文和连接管理

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_CTX_new(IntPtr method);

        [LibraryImport(LibraryName)]
        public static partial void SSL_CTX_free(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_new(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial void SSL_free(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_connect(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_accept(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_shutdown(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial void SSL_set_bio(IntPtr ssl, IntPtr rbio, IntPtr wbio);

        [LibraryImport(LibraryName)]
        public static partial int SSL_get_error(IntPtr ssl, int ret);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_peer_certificate(IntPtr ssl);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int SSL_set_tlsext_host_name(IntPtr ssl, [MarshalAs(UnmanagedType.LPUTF8Str)] string name);

        [LibraryImport(LibraryName)]
        public static partial void SSL_set_connect_state(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial void SSL_set_accept_state(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_CTX_new_ex(IntPtr libctx, IntPtr propq, IntPtr method);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_up_ref(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_CTX_dup(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_peer_cert_chain(IntPtr ssl);

        #endregion
    }
}
