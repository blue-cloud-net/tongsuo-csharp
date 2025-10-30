using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - 对称加密算法部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region 对称加密算法 (EVP Cipher)

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_CIPHER_CTX_new();

        [LibraryImport(LibraryName)]
        public static partial void EVP_CIPHER_CTX_free(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_EncryptInit_ex(IntPtr ctx, IntPtr cipher, IntPtr impl, IntPtr key, IntPtr iv);

        [LibraryImport(LibraryName)]
        public static partial int EVP_EncryptUpdate(IntPtr ctx, IntPtr @out, ref int outl, IntPtr @in, int inl);

        [LibraryImport(LibraryName)]
        public static partial int EVP_EncryptFinal_ex(IntPtr ctx, IntPtr @out, ref int outl);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DecryptInit_ex(IntPtr ctx, IntPtr cipher, IntPtr impl, IntPtr key, IntPtr iv);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DecryptUpdate(IntPtr ctx, IntPtr @out, ref int outl, IntPtr @in, int inl);

        [LibraryImport(LibraryName)]
        public static partial int EVP_DecryptFinal_ex(IntPtr ctx, IntPtr @out, ref int outl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_128_ecb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_128_cbc();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_128_cfb128();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_128_cfb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_128_ofb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_128_gcm();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_128_ctr();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_192_ecb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_192_cbc();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_192_cfb128();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_192_cfb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_192_ofb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_192_gcm();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_192_ctr();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_256_ecb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_256_cbc();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_256_cfb128();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_256_cfb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_256_ofb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_256_gcm();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_aes_256_ctr();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_des_ecb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_des_cbc();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_des_ede3_ecb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_des_ede3_cbc();

        [LibraryImport(LibraryName)]
        public static partial int EVP_CIPHER_CTX_set_padding(IntPtr ctx, int pad);

        [LibraryImport(LibraryName)]
        public static partial int EVP_CIPHER_CTX_key_length(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_CIPHER_CTX_iv_length(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_CIPHER_CTX_block_size(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EVP_CIPHER_key_length(IntPtr cipher);

        [LibraryImport(LibraryName)]
        public static partial int EVP_CIPHER_iv_length(IntPtr cipher);

        [LibraryImport(LibraryName)]
        public static partial int EVP_CIPHER_block_size(IntPtr cipher);

        #endregion
    }
}
