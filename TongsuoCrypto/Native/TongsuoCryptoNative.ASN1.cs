using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - ASN.1和时间处理部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region ASN.1 相关 (ASN1)

        [LibraryImport(LibraryName)]
        public static partial IntPtr ASN1_TIME_new();

        [LibraryImport(LibraryName)]
        public static partial void ASN1_TIME_free(IntPtr tm);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int ASN1_TIME_set_string(IntPtr s, string str);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ASN1_TIME_set(IntPtr s, long t);

        [LibraryImport(LibraryName)]
        public static partial int X509_gmtime_adj(IntPtr s, long adj);

        [LibraryImport(LibraryName)]
        public static partial int ASN1_TIME_print(IntPtr fp, IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial int i2a_ASN1_INTEGER(IntPtr bp, IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ASN1_INTEGER_new();

        [LibraryImport(LibraryName)]
        public static partial void ASN1_INTEGER_free(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial int ASN1_INTEGER_set(IntPtr a, long v);

        [LibraryImport(LibraryName)]
        public static partial long ASN1_INTEGER_get(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial IntPtr BN_to_ASN1_INTEGER(IntPtr bn, IntPtr ai);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ASN1_INTEGER_to_BN(IntPtr ai, IntPtr bn);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ASN1_STRING_new();

        [LibraryImport(LibraryName)]
        public static partial void ASN1_STRING_free(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial int ASN1_STRING_set(IntPtr str, byte[] data, int len);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ASN1_STRING_data(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial int ASN1_STRING_length(IntPtr x);

        [LibraryImport(LibraryName)]
        public static partial IntPtr ASN1_OCTET_STRING_new();

        [LibraryImport(LibraryName)]
        public static partial void ASN1_OCTET_STRING_free(IntPtr a);

        [LibraryImport(LibraryName)]
        public static partial int ASN1_OCTET_STRING_set(IntPtr str, byte[] data, int len);

        #endregion

        #region 对象标识符 (OBJ)

        [LibraryImport(LibraryName)]
        public static partial IntPtr OBJ_nid2obj(int n);

        [LibraryImport(LibraryName)]
        public static partial int OBJ_obj2nid(IntPtr o);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial IntPtr OBJ_txt2obj(string s, int noName);

        [LibraryImport(LibraryName)]
        public static partial IntPtr OBJ_obj2txt(IntPtr buf, int bufLen, IntPtr a, int noName);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int OBJ_txt2nid(string s);

        [LibraryImport(LibraryName)]
        public static partial IntPtr OBJ_nid2sn(int n);

        [LibraryImport(LibraryName)]
        public static partial IntPtr OBJ_nid2ln(int n);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int OBJ_sn2nid(string s);

        [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int OBJ_ln2nid(string s);

        #endregion
    }
}
