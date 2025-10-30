using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - SSL读写操作部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL读写操作

        [LibraryImport(LibraryName)]
        public static partial int SSL_read(IntPtr ssl, IntPtr buf, int num);

        [LibraryImport(LibraryName)]
        public static partial int SSL_write(IntPtr ssl, IntPtr buf, int num);

        [LibraryImport(LibraryName)]
        public static partial int SSL_pending(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_has_pending(IntPtr ssl);

        [LibraryImport(LibraryName)]
        public static partial int SSL_read_ex(IntPtr ssl, IntPtr buf, uint num, out uint readbytes);

        [LibraryImport(LibraryName)]
        public static partial int SSL_write_ex(IntPtr ssl, IntPtr buf, uint num, out uint written);

        [LibraryImport(LibraryName)]
        public static partial int SSL_peek(IntPtr ssl, IntPtr buf, int num);

        [LibraryImport(LibraryName)]
        public static partial int SSL_peek_ex(IntPtr ssl, IntPtr buf, uint num, out uint readbytes);

        #endregion
    }
}
