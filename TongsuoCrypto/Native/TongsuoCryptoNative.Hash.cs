using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - 哈希算法部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region 哈希算法 (Hash)

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_MD_CTX_new();

        [LibraryImport(LibraryName)]
        public static partial void EVP_MD_CTX_free(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestInit_ex(IntPtr ctx, IntPtr type, IntPtr impl);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestUpdate(IntPtr ctx, byte[] d, nuint cnt);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestUpdate(IntPtr ctx, IntPtr d, nuint cnt);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestFinal_ex(IntPtr ctx, byte[] md, out uint s);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestFinal_ex(IntPtr ctx, IntPtr md, ref uint s);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sha1();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sha224();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sha256();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sha384();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sha512();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_md5();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sm3();

        [LibraryImport(LibraryName)]
        public static partial int EVP_MD_size(IntPtr md);

        [LibraryImport(LibraryName)]
        public static partial int EVP_MD_block_size(IntPtr md);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_MD_CTX_md(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_MD_CTX_size(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_MD_CTX_block_size(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int SM3_Init(IntPtr c);

        [LibraryImport(LibraryName)]
        public static partial int SM3_Update(IntPtr c, IntPtr data, nuint len);

        [LibraryImport(LibraryName)]
        public static partial int SM3_Final(IntPtr md, IntPtr c);

        // DigestSign/DigestVerify 系列函数
        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestSignInit(IntPtr ctx, IntPtr pctx, IntPtr type, IntPtr e, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestSignUpdate(IntPtr ctx, IntPtr d, nuint cnt);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestSignFinal(IntPtr ctx, IntPtr sigret, ref nuint siglen);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestVerifyInit(IntPtr ctx, IntPtr pctx, IntPtr type, IntPtr e, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestVerifyUpdate(IntPtr ctx, IntPtr d, nuint cnt);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DigestVerifyFinal(IntPtr ctx, IntPtr sig, nuint siglen);

        #endregion
    }
}
