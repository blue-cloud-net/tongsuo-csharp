using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - X.509证书部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region X.509 证书相关 (X509)

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_new();

        [LibraryImport(LibraryName)]
        public static partial void X509_free(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_NAME_new();

        [LibraryImport(LibraryName)]
        public static partial void X509_NAME_free(IntPtr name);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_NAME_get_entry(IntPtr name, int loc);

        [LibraryImport(LibraryName)]
        public static partial int X509_NAME_entry_count(IntPtr name);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_NAME_ENTRY_get_object(IntPtr ne);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_NAME_ENTRY_get_data(IntPtr ne);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_get_subject_name(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_get_issuer_name(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial int X509_set_subject_name(IntPtr x, IntPtr name);

        [LibraryImport(LibraryName)]
        public static partial int X509_set_issuer_name(IntPtr x, IntPtr name);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_get_pubkey(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial int X509_set_pubkey(IntPtr x, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int X509_sign(IntPtr x, IntPtr pkey, IntPtr md);

        [LibraryImport(LibraryName)]
        public static partial int X509_verify(IntPtr x, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_get_version(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial int X509_set_version(IntPtr x, long version);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_get_serialNumber(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial int X509_set_serialNumber(IntPtr x, IntPtr serial);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_get_notBefore(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_get_notAfter(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial int X509_set_notBefore(IntPtr x, IntPtr tm);

        [LibraryImport(LibraryName)]
        public static partial int X509_set_notAfter(IntPtr x, IntPtr tm);

        [LibraryImport(LibraryName)]
        public static partial IntPtr d2i_X509(IntPtr x, IntPtr inp, long len);

        [LibraryImport(LibraryName)]
        public static partial int i2d_X509(IntPtr x, out IntPtr outp);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_CRL_new();

        [LibraryImport(LibraryName)]
        public static partial void X509_CRL_free(IntPtr crl);

        [LibraryImport(LibraryName)]
        public static partial int X509_CRL_sign(IntPtr crl, IntPtr pkey, IntPtr md);

        [LibraryImport(LibraryName)]
        public static partial int X509_CRL_verify(IntPtr crl, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_CRL_get_issuer(IntPtr crl);

        [LibraryImport(LibraryName)]
        public static partial int X509_CRL_set_issuer_name(IntPtr crl, IntPtr name);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_CRL_get_lastUpdate(IntPtr crl);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_CRL_get_nextUpdate(IntPtr crl);

        [LibraryImport(LibraryName)]
        public static partial int X509_CRL_set_lastUpdate(IntPtr crl, IntPtr tm);

        [LibraryImport(LibraryName)]
        public static partial int X509_CRL_set_nextUpdate(IntPtr crl, IntPtr tm);

        [LibraryImport(LibraryName)]
        public static partial IntPtr d2i_X509_CRL(IntPtr crl, IntPtr inp, long len);

        [LibraryImport(LibraryName)]
        public static partial int i2d_X509_CRL(IntPtr crl, out IntPtr outp);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_CRL_get_REVOKED(IntPtr crl);

        [LibraryImport(LibraryName)]
        public static partial int X509_CRL_set_version(IntPtr x, long version);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_REVOKED_new();

        [LibraryImport(LibraryName)]
        public static partial int X509_CRL_add0_revoked(IntPtr crl, IntPtr rev);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int X509_NAME_add_entry_by_txt(IntPtr name, string field, int type, string bytes, int len, int loc, int set);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_NAME_oneline(IntPtr a, IntPtr buf, int size);

        #endregion

        #region X509 扩展 (X509V3)

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_EXTENSION_new();

        [LibraryImport(LibraryName)]
        public static partial void X509_EXTENSION_free(IntPtr ex);

        [LibraryImport(LibraryName)]
        public static partial int X509_add_ext(IntPtr x, IntPtr ex, int loc);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_get_ext(IntPtr x, int loc);

        [LibraryImport(LibraryName)]
        public static partial int X509_get_ext_count(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_delete_ext(IntPtr x, int loc);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_EXTENSION_get_object(IntPtr ex);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_EXTENSION_get_data(IntPtr ex);

        [LibraryImport(LibraryName)]
        public static partial int X509_EXTENSION_get_critical(IntPtr ex);

        [LibraryImport(LibraryName)]
        public static partial int X509_EXTENSION_set_critical(IntPtr ex, int crit);

        [LibraryImport(LibraryName)]
        public static partial int X509_EXTENSION_set_object(IntPtr ex, IntPtr obj);

        [LibraryImport(LibraryName)]
        public static partial int X509_EXTENSION_set_data(IntPtr ex, IntPtr data);

        [LibraryImport(LibraryName)]
        public static partial int X509_digest(IntPtr data, IntPtr type, IntPtr md, ref uint len);

        [LibraryImport(LibraryName)]
        public static partial int X509_NAME_print_ex(IntPtr @out, IntPtr nm, int indent, uint flags);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_STORE_new();

        [LibraryImport(LibraryName)]
        public static partial void X509_STORE_free(IntPtr v);

        [LibraryImport(LibraryName)]
        public static partial int X509_STORE_load_locations(IntPtr ctx, 
            [MarshalAs(UnmanagedType.LPUTF8Str)] string? file, 
            [MarshalAs(UnmanagedType.LPUTF8Str)] string? dir);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_STORE_CTX_new();

        [LibraryImport(LibraryName)]
        public static partial void X509_STORE_CTX_free(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int X509_STORE_CTX_init(IntPtr ctx, IntPtr store, IntPtr x509, IntPtr chain);

        [LibraryImport(LibraryName)]
        public static partial int X509_verify_cert(IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int sk_X509_num(IntPtr sk);

        [LibraryImport(LibraryName)]
        public static partial IntPtr sk_X509_value(IntPtr sk, int i);

        #endregion
    }
}
