using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL扩展功能部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL扩展功能

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_alpn_protos(IntPtr ctx, IntPtr protos, uint protosLen);

        [LibraryImport(LibraryName)]
        public static partial int SSL_set_alpn_protos(IntPtr ssl, IntPtr protos, uint protosLen);

        [LibraryImport(LibraryName)]
        public static partial void SSL_CTX_set_alpn_select_cb(IntPtr ctx, IntPtr cb, IntPtr arg);

        [LibraryImport(LibraryName)]
        public static partial void SSL_get0_alpn_selected(IntPtr ssl, out IntPtr data, out uint len);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_next_protos_advertised_cb(IntPtr ctx, IntPtr cb, IntPtr arg);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_next_proto_select_cb(IntPtr ctx, IntPtr cb, IntPtr arg);

        [LibraryImport(LibraryName)]
        public static partial void SSL_get0_next_proto_negotiated(IntPtr ssl, out IntPtr data, out uint len);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_srp_username(IntPtr ctx, [MarshalAs(UnmanagedType.LPUTF8Str)] string name);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_set_srp_password(IntPtr ctx, [MarshalAs(UnmanagedType.LPUTF8Str)] string password);

        [LibraryImport(LibraryName)]
        public static partial int SSL_set_srp_server_param(IntPtr ssl, IntPtr n, IntPtr g, IntPtr sa, IntPtr v, [MarshalAs(UnmanagedType.LPUTF8Str)] string info);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_srp_g(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_srp_N(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_srp_username(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_srp_userinfo(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_CTX_use_psk_identity_hint(IntPtr ctx, [MarshalAs(UnmanagedType.LPUTF8Str)] string identityHint);

        [LibraryImport(LibraryName)]
        public static partial int SSL_use_psk_identity_hint(IntPtr ssl, [MarshalAs(UnmanagedType.LPUTF8Str)] string identityHint);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_psk_identity_hint(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr SSL_get_psk_identity(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial void SSL_CTX_set_psk_client_callback(IntPtr ctx, IntPtr callback);

        [LibraryImport(LibraryName)]
        public static partial void SSL_set_psk_client_callback(IntPtr ssl, IntPtr callback);

        [LibraryImport(LibraryName)]
        public static partial void SSL_CTX_set_psk_server_callback(IntPtr ctx, IntPtr callback);

        [LibraryImport(LibraryName)]
        public static partial void SSL_set_psk_server_callback(IntPtr ssl, IntPtr callback);

        #endregion
    }
}
