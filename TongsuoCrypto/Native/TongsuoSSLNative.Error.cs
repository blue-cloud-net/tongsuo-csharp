using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - 错误处理部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region 错误处理

        [LibraryImport(LibraryName)]
        public static partial ulong ERR_get_error();

        [LibraryImport(LibraryName)]
        public static partial void ERR_clear_error();

        [LibraryImport(LibraryName)]
        public static partial void ERR_error_string_n(ulong e, IntPtr buf, uint len);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ERR_error_string(ulong e, IntPtr buf);

        [LibraryImport(LibraryName)]
        public static partial void ERR_print_errors(IntPtr bio);

        [LibraryImport(LibraryName)]
        public static partial void ERR_print_errors_fp(IntPtr fp);

        [LibraryImport(LibraryName)]
        public static partial ulong ERR_peek_error();

        [LibraryImport(LibraryName)]
        public static partial ulong ERR_peek_last_error();

        [LibraryImport(LibraryName)]
        public static partial int ERR_GET_LIB(ulong err);

        [LibraryImport(LibraryName)]
        public static partial int ERR_GET_FUNC(ulong err);

        [LibraryImport(LibraryName)]
        public static partial int ERR_GET_REASON(ulong err);

        #endregion
    }
}
