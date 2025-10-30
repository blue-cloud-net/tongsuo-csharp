using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - 大数运算部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region 大数运算 (BIGNUM)

        [LibraryImport(LibraryName)]
        public static partial IntPtr BN_new();

        [LibraryImport(LibraryName)]
        public static partial void BN_free(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial void BN_clear_free(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BN_copy(IntPtr a, IntPtr b);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BN_dup(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial int BN_set_word(IntPtr a, ulong w);

        [LibraryImport(LibraryName)]
        public static partial ulong BN_get_word(IntPtr a);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int BN_hex2bn(ref IntPtr a, string str);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int BN_dec2bn(ref IntPtr a, string str);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BN_bn2hex(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BN_bn2dec(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial int BN_bn2bin(IntPtr a, byte[] to);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BN_bin2bn(byte[] s, int len, IntPtr ret);

        [LibraryImport(LibraryName)]
        public static partial int BN_num_bits(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial int BN_num_bytes(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial int BN_cmp(IntPtr a, IntPtr b);

        [LibraryImport(LibraryName)]
        public static partial int BN_add(IntPtr r, IntPtr a, IntPtr b);

        [LibraryImport(LibraryName)]
        public static partial int BN_sub(IntPtr r, IntPtr a, IntPtr b);

        [LibraryImport(LibraryName)]
        public static partial int BN_mul(IntPtr r, IntPtr a, IntPtr b, IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int BN_div(IntPtr dv, IntPtr rem, IntPtr a, IntPtr d, IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int BN_mod(IntPtr rem, IntPtr a, IntPtr m, IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int BN_mod_exp(IntPtr r, IntPtr a, IntPtr p, IntPtr m, IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BN_CTX_new();

        [LibraryImport(LibraryName)]
        public static partial void BN_CTX_free(IntPtr c);

        #endregion
    }
}
