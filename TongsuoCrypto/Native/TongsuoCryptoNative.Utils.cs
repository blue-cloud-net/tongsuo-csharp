using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - 内存管理和错误处理部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region 内存管理 (Memory)

        [LibraryImport(LibraryName)]
        public static partial IntPtr OPENSSL_malloc(nuint num);

        [LibraryImport(LibraryName)]
        public static partial void OPENSSL_free(IntPtr ptr);

        [LibraryImport(LibraryName)]
        public static partial IntPtr OPENSSL_realloc(IntPtr addr, nuint num);

        [LibraryImport(LibraryName)]
        public static partial void OPENSSL_cleanse(IntPtr ptr, nuint len);

        [LibraryImport(LibraryName)]
        public static partial IntPtr OPENSSL_secure_malloc(nuint num);

        [LibraryImport(LibraryName)]
        public static partial void OPENSSL_secure_free(IntPtr ptr);

        [LibraryImport(LibraryName)]
        public static partial void OPENSSL_secure_clear_free(IntPtr ptr, nuint num);

        #endregion

        #region 错误处理 (Error)

        [LibraryImport(LibraryName)]
        public static partial ulong ERR_get_error();

        [LibraryImport(LibraryName)]
        public static partial ulong ERR_peek_error();

        [LibraryImport(LibraryName)]
        public static partial ulong ERR_peek_last_error();

        [LibraryImport(LibraryName)]
        public static partial void ERR_clear_error();

        [LibraryImport(LibraryName)]
        public static partial IntPtr ERR_error_string(ulong e, IntPtr buf);

        [LibraryImport(LibraryName)]
        public static partial void ERR_error_string_n(ulong e, IntPtr buf, nuint len);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ERR_lib_error_string(ulong e);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ERR_func_error_string(ulong e);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ERR_reason_error_string(ulong e);

        [LibraryImport(LibraryName)]
        public static partial void ERR_print_errors_fp(IntPtr fp);

        [LibraryImport(LibraryName)]
        public static partial void ERR_load_crypto_strings();

        [LibraryImport(LibraryName)]
        public static partial void ERR_free_strings();

        #endregion

        #region BIO 相关 (BIO)

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_new(IntPtr type);

        [LibraryImport(LibraryName)]
        public static partial void BIO_free(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_s_mem();

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_s_file();

        [LibraryImport(LibraryName)]
        public static partial int BIO_read(IntPtr b, byte[] data, int len);

        [LibraryImport(LibraryName)]
        public static partial int BIO_read(IntPtr b, IntPtr data, int len);

        [LibraryImport(LibraryName)]
        public static partial int BIO_write(IntPtr b, byte[] data, int len);

        [LibraryImport(LibraryName)]
        public static partial int BIO_write(IntPtr b, IntPtr data, int len);

        [LibraryImport(LibraryName)]
        public static partial int BIO_puts(IntPtr bp, IntPtr buf);

        [LibraryImport(LibraryName)]
        public static partial int BIO_gets(IntPtr bp, IntPtr buf, int size);

        [LibraryImport(LibraryName)]
        public static partial long BIO_ctrl(IntPtr bp, int cmd, long larg, IntPtr parg);

        [LibraryImport(LibraryName)]
        public static partial int BIO_pending(IntPtr b);

        [LibraryImport(LibraryName)]
        public static partial int BIO_get_mem_data(IntPtr b, out IntPtr pp);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BIO_new_mem_buf(byte[] buf, int len);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial IntPtr BIO_new_file(string filename, string mode);

        #endregion

        #region PEM 相关 (PEM)

        [LibraryImport(LibraryName)]
        public static partial IntPtr PEM_read_bio_X509(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial int PEM_write_bio_X509(IntPtr bp, IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial IntPtr PEM_read_bio_PrivateKey(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial int PEM_write_bio_PrivateKey(IntPtr bp, IntPtr x, IntPtr enc, IntPtr kstr, int klen, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial IntPtr PEM_read_bio_PUBKEY(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial int PEM_write_bio_PUBKEY(IntPtr bp, IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial IntPtr PEM_read_bio_RSAPrivateKey(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial int PEM_write_bio_RSAPrivateKey(IntPtr bp, IntPtr x, IntPtr enc, IntPtr kstr, int klen, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial IntPtr PEM_read_bio_RSAPublicKey(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial int PEM_write_bio_RSAPublicKey(IntPtr bp, IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial IntPtr PEM_read_bio_ECPrivateKey(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial int PEM_write_bio_ECPrivateKey(IntPtr bp, IntPtr x, IntPtr enc, IntPtr kstr, int klen, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial IntPtr PEM_read_bio_X509_CRL(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

        [LibraryImport(LibraryName)]
        public static partial int PEM_write_bio_X509_CRL(IntPtr bp, IntPtr x);

        #endregion

        #region DER 编码/解码 (DER)

        [LibraryImport(LibraryName)]
        public static partial int i2d_PUBKEY(IntPtr a, out IntPtr pp);

        [LibraryImport(LibraryName)]
        public static partial int i2d_PrivateKey(IntPtr a, out IntPtr pp);

        [LibraryImport(LibraryName)]
        public static partial IntPtr d2i_PUBKEY(IntPtr a, ref IntPtr pp, long length);

        [LibraryImport(LibraryName)]
        public static partial IntPtr d2i_PrivateKey(int type, IntPtr a, ref IntPtr pp, long length);

        #endregion
    }
}
