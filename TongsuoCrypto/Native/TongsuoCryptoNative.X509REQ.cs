using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    public static partial class TongsuoCryptoNative
    {
        #region X509_REQ Functions

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_REQ_new();

        [LibraryImport(LibraryName)]
        public static partial void X509_REQ_free(IntPtr req);

        [LibraryImport(LibraryName)]
        public static partial int X509_REQ_sign(IntPtr req, IntPtr pkey, IntPtr md);

        [LibraryImport(LibraryName)]
        public static partial int X509_REQ_verify(IntPtr req, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_REQ_get_subject_name(IntPtr req);

        [LibraryImport(LibraryName)]
        public static partial IntPtr X509_REQ_get_pubkey(IntPtr req);

        [LibraryImport(LibraryName)]
        public static partial int X509_REQ_set_subject_name(IntPtr req, IntPtr name);

        [LibraryImport(LibraryName)]
        public static partial int X509_REQ_set_pubkey(IntPtr req, IntPtr pkey);

        [LibraryImport(LibraryName)]
        public static partial int X509_REQ_set_version(IntPtr req, long version);

        [LibraryImport(LibraryName)]
        public static partial IntPtr d2i_X509_REQ(IntPtr req, IntPtr inp, long len);

        [LibraryImport(LibraryName)]
        public static partial int i2d_X509_REQ(IntPtr req, out IntPtr outp);

        [LibraryImport(LibraryName)]
        public static partial int PEM_write_bio_X509_REQ(IntPtr bp, IntPtr req);

        [LibraryImport(LibraryName)]
        public static partial IntPtr PEM_read_bio_X509_REQ(IntPtr bp, IntPtr req, IntPtr cb, IntPtr u);

        #endregion
    }
}
