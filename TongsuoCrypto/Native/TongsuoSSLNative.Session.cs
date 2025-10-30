using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL会话管理部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL会话管理

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_session(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_set_session(IntPtr ssl, IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial void SSL_SESSION_free(IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_SESSION_dup(IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial int SSL_SESSION_up_ref(IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial long SSL_SESSION_get_time(IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial long SSL_SESSION_set_time(IntPtr session, long t);

        [LibraryImport(LibraryName)]
        public static partial long SSL_SESSION_get_timeout(IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial long SSL_SESSION_set_timeout(IntPtr session, long t);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_SESSION_get_id(IntPtr session, out uint len);

        [LibraryImport(LibraryName)]
        public static partial uint SSL_SESSION_get_compress_id(IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial int SSL_SESSION_print(IntPtr bp, IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial int SSL_SESSION_print_fp(IntPtr fp, IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial int SSL_SESSION_is_resumable(IntPtr session);

        [LibraryImport(LibraryName)]
        public static partial void SSL_CTX_set_session_cache_mode(IntPtr ctx, long mode);

        [LibraryImport(LibraryName)]
        public static partial long SSL_CTX_get_session_cache_mode(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_session_id_context(IntPtr ctx, IntPtr sidCtx, uint sidCtxLen);

        [LibraryImport(LibraryName)]
        public static partial int SSL_set_session_id_context(IntPtr ssl, IntPtr sidCtx, uint sidCtxLen);

        #endregion
    }
}
