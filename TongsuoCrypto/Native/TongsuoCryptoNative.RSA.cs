using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - RSA算法部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region RSA 算法相关 (RSA)

        [LibraryImport(LibraryName)]
        public static partial IntPtr RSA_new();

        [LibraryImport(LibraryName)]
        public static partial void RSA_free(IntPtr rsa);

        [LibraryImport(LibraryName)]
        public static partial int RSA_generate_key_ex(IntPtr rsa, int bits, IntPtr e, IntPtr cb);

        [LibraryImport(LibraryName)]
        public static partial int RSA_size(IntPtr rsa);

        [LibraryImport(LibraryName)]
        public static partial int RSA_public_encrypt(int flen, IntPtr from, IntPtr to, IntPtr rsa, int padding);

        [LibraryImport(LibraryName)]
        public static partial int RSA_private_decrypt(int flen, IntPtr from, IntPtr to, IntPtr rsa, int padding);

        [LibraryImport(LibraryName)]
        public static partial int RSA_private_encrypt(int flen, IntPtr from, IntPtr to, IntPtr rsa, int padding);

        [LibraryImport(LibraryName)]
        public static partial int RSA_public_decrypt(int flen, IntPtr from, IntPtr to, IntPtr rsa, int padding);

        [LibraryImport(LibraryName)]
        public static partial int RSA_sign(int type, IntPtr m, uint mLength, IntPtr sigret, out uint siglen, IntPtr rsa);

        [LibraryImport(LibraryName)]
        public static partial int RSA_verify(int type, IntPtr m, uint mLength, IntPtr sigbuf, uint siglen, IntPtr rsa);

        [LibraryImport(LibraryName)]
        public static partial void RSA_get0_key(IntPtr r, out IntPtr n, out IntPtr e, out IntPtr d);

        [LibraryImport(LibraryName)]
        public static partial int RSA_set0_key(IntPtr r, IntPtr n, IntPtr e, IntPtr d);

        [LibraryImport(LibraryName)]
        public static partial void RSA_get0_factors(IntPtr r, out IntPtr p, out IntPtr q);

        [LibraryImport(LibraryName)]
        public static partial int RSA_set0_factors(IntPtr r, IntPtr p, IntPtr q);

        [LibraryImport(LibraryName)]
        public static partial void RSA_get0_crt_params(IntPtr r, out IntPtr dmp1, out IntPtr dmq1, out IntPtr iqmp);

        [LibraryImport(LibraryName)]
        public static partial int RSA_set0_crt_params(IntPtr r, IntPtr dmp1, IntPtr dmq1, IntPtr iqmp);

        [LibraryImport(LibraryName)]
        public static partial IntPtr d2i_RSAPrivateKey(ref IntPtr rsa, ref IntPtr inp, long len);

        [LibraryImport(LibraryName)]
        public static partial int i2d_RSAPrivateKey(IntPtr rsa, ref IntPtr outp);

        [LibraryImport(LibraryName)]
        public static partial IntPtr d2i_RSAPublicKey(ref IntPtr rsa, ref IntPtr inp, long len);

        [LibraryImport(LibraryName)]
        public static partial int i2d_RSAPublicKey(IntPtr rsa, ref IntPtr outp);

        #endregion
    }
}
