using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - EVP公钥算法部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region EVP 公钥算法 (EVP_PKEY)

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_PKEY_new();

        [LibraryImport(LibraryName)]
        public static partial void EVP_PKEY_free(IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_PKEY_dup(IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_assign(IntPtr pkey, int type, IntPtr key);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_PKEY_get1_RSA(IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_PKEY_get1_EC_KEY(IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_set1_RSA(IntPtr pkey, IntPtr key);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_set1_EC_KEY(IntPtr pkey, IntPtr key);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_id(IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_base_id(IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_size(IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_bits(IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_PKEY_CTX_new(IntPtr pkey, IntPtr e);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_PKEY_CTX_new_id(int id, IntPtr e);

        [LibraryImport(LibraryName)]
        public static partial void EVP_PKEY_CTX_free(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_keygen_init(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_keygen(IntPtr ctx, ref IntPtr ppkey);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_encrypt_init(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_encrypt(IntPtr ctx, IntPtr @out, ref nuint outlen, IntPtr @in, nuint inlen);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_decrypt_init(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_decrypt(IntPtr ctx, IntPtr @out, ref nuint outlen, IntPtr @in, nuint inlen);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_sign_init(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_sign(IntPtr ctx, IntPtr sig, ref nuint siglen, IntPtr tbs, nuint tbslen);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_verify_init(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_verify(IntPtr ctx, IntPtr sig, nuint siglen, IntPtr tbs, nuint tbslen);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_CTX_ctrl(IntPtr ctx, int keytype, int optype, int cmd, int p1, IntPtr p2);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_CTX_set_rsa_padding(IntPtr ctx, int pad);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_CTX_set_rsa_mgf1_md(IntPtr ctx, IntPtr md);

        [LibraryImport(LibraryName)]
        public static partial int EVP_PKEY_CTX_set_rsa_oaep_md(IntPtr ctx, IntPtr md);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int EVP_PKEY_CTX_set1_id(IntPtr ctx, string id, int len);

        #endregion
    }
}
