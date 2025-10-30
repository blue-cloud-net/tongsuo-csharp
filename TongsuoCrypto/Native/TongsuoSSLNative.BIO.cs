using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - BIO操作部分
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region BIO操作

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_new(IntPtr type);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_new_connect([MarshalAs(UnmanagedType.LPUTF8Str)] string name);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_s_mem();

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_s_file();

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_s_socket();

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_s_connect();

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_s_accept();

        [LibraryImport(LibraryName)]
        public static partial void BIO_free(IntPtr bio);

        [LibraryImport(LibraryName)]
        public static partial int BIO_read(IntPtr bio, IntPtr buf, int len);

        [LibraryImport(LibraryName)]
        public static partial int BIO_write(IntPtr bio, IntPtr buf, int len);

        [LibraryImport(LibraryName)]
        public static partial int BIO_puts(IntPtr bio, [MarshalAs(UnmanagedType.LPUTF8Str)] string str);

        [LibraryImport(LibraryName)]
        public static partial int BIO_gets(IntPtr bio, IntPtr buf, int size);

        [LibraryImport(LibraryName)]
        public static partial long BIO_ctrl(IntPtr bio, int cmd, long larg, IntPtr parg);

        [LibraryImport(LibraryName)]
        public static partial int BIO_flush(IntPtr bio);

        [LibraryImport(LibraryName)]
        public static partial int BIO_reset(IntPtr bio);

        [LibraryImport(LibraryName)]
        public static partial int BIO_seek(IntPtr bio, int ofs);

        [LibraryImport(LibraryName)]
        public static partial int BIO_tell(IntPtr bio);

        [LibraryImport(LibraryName)]
        public static partial int BIO_pending(IntPtr bio);

        [LibraryImport(LibraryName)]
        public static partial int BIO_do_connect(IntPtr bio);

        [LibraryImport(LibraryName)]
        public static partial int BIO_do_accept(IntPtr bio);

        [LibraryImport(LibraryName)]
        public static partial int BIO_do_handshake(IntPtr bio);

        #endregion
    }
}
