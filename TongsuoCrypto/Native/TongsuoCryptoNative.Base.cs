using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) 密码学相关的P/Invoke接口定义 - 基础操作部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region 基础操作和初始化

        [LibraryImport(LibraryName)]
        public static partial int OPENSSL_init_crypto(ulong opts, IntPtr settings);

        [LibraryImport(LibraryName)]
        public static partial void OPENSSL_cleanup();

        [LibraryImport(LibraryName)]
        public static partial IntPtr OpenSSL_version(int type);

        [LibraryImport(LibraryName)]
        public static partial ulong OpenSSL_version_num();

        [LibraryImport(LibraryName)]
        public static partial int RAND_bytes(IntPtr buf, int num);

        [LibraryImport(LibraryName)]
        public static partial int RAND_bytes(byte[] buf, int num);

        [LibraryImport(LibraryName)]
        public static partial int RAND_pseudo_bytes(IntPtr buf, int num);

        [LibraryImport(LibraryName)]
        public static partial void RAND_seed(IntPtr buf, int num);

        [LibraryImport(LibraryName)]
        public static partial int RAND_status();

        #endregion
    }
}